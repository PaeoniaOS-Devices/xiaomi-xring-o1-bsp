/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_sensor_bridge.cpp — Cross-runtime SOCK_SEQPACKET Sensor Bridge Server
 *   (/vendor/bin/dijun_sensor_bridge, Bionic [vendor] PIE + host ASan/UBSan test target).
 *
 * (2026-11-20):
 *   1. Fixed ID 260/261 collision: PEDOMETER_DETECTION=265, PEDOMETER=266,
 *      MAGNETIC_FIELD_UNCALIBRATED=261 (strictly matching .115 libsensor_service.z.so).
 *   2. Expanded catalog from 9 -> 22 sensors covering all XRING SensorHub fusion &
 *      uncalibrated sensors: ORIENTATION(256), GRAVITY(257), LINEAR_ACCELERATION(258),
 *      ROTATION_VECTOR(259), MAG_UNCAL(261), GAME_ROTATION_VECTOR(262),
 *      GYRO_UNCAL(263), SIGNIFICANT_MOTION(264), PEDOMETER_DETECTION(265),
 *      PEDOMETER(266), GEOMAGNETIC_ROTATION_VECTOR(277), DEVICE_ORIENTATION(279),
 *      ACCEL_UNCAL(281), COLOR(14), SAR(15).
 *   3. Fixed SetBatch 1ms clamp defect: now clamps strictly to per-sensor min_delay_ns
 *      (and max_delay_ns ceiling when valid).
 *   4. Audited TCS3720 ALS channels (Light=5, LightStrm=33171007, LightBoled=33171111,
 *      BackLight=33171055, Cct=33171088): floors abnormal ALS maxRange (<=1000 -> 65535.0f)
 *      and writes capped 128 KiB diagnostics to /data/vendor/sensor_bridge_diag.log.
 *   5. Ref-counted alias routing for GEOMAGNETIC_ROTATION_VECTOR(277) -> Rotv(11) when
 *      xr_sensor_hal.so does not register standalone Android type 20.
 */
#include "dijun_sensor_wire.h"
#include "dijun_als_cwb_roi.h"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <mutex>
#include <new>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern "C" char **environ;

namespace {

constexpr const char *kBridgeBuildTag = "r10-shub-pickup-prewarm-20261228";
constexpr const char *kDefaultSubHalPath = "/vendor/lib64/hw/xr_sensor_hal.so";
constexpr const char *kDefaultBridgeLogPath = "/data/vendor/sensor_bridge_diag.log";
constexpr const char *kMirrorBridgeLogPath = "/data/vendor/dijun/sensor_bridge_diag.log";
constexpr off_t kMaxBridgeLogBytes = 128 * 1024;
constexpr size_t kSensorCount = DIJUN_SENSOR_CATALOG_COUNT;
static_assert(kSensorCount == 21U, "dijun R4-A3 bridge catalog must contain exactly 21 real sensors");
constexpr size_t kMaxClients = 16U;
constexpr uint32_t kSubHal21VersionMajorMask = 0xFFFF0000U;
constexpr uint32_t kSubHal21ExpectedMajor = 0x02010000U;

/* XRING / Xiaomi custom Android sensor types verified from xr_sensor_hal.so .init_array */
constexpr int32_t kXrTypeProxCustom    = 33171005;
constexpr int32_t kXrTypeLightStrm     = 33171007;
constexpr int32_t kXrTypeLightBoled    = 33171111;
constexpr int32_t kXrTypeBackLight     = 33171055;
constexpr int32_t kXrTypeFlicker       = 33171056; /* 0x01FA2670 xiaomi.sensor.flicker (sip2326, MSS=8) */
constexpr int32_t kXrTypeBackCctStrm   = 33171057; /* 0x01FA2671 xiaomi.sensor.back_cct_strm (MSS=9) */
constexpr int32_t kXrTypeBackCct       = 33171058; /* 0x01FA2672 xiaomi.sensor.back_cct */
constexpr int32_t kXrTypeBackLightStrm = 33171085;
constexpr int32_t kXrTypeCct           = 33171088;
constexpr int32_t kXrTypeSar           = 33171015;
constexpr int32_t kXrTypeNonUi         = 33171027; /* 0x01FA2653 xiaomi.sensor.nonui */
constexpr int32_t kXrTypePickup        = 33171036; /* 0x01FA265C xiaomi.sensor.pickup (HW Wakeup pickup) */
constexpr int32_t kXrTypeScreenDown    = 33171037; /* 0x01FA265D xiaomi.sensor.screen_down */
constexpr int32_t kXrTypePocketMode    = 33171095; /* 0x01FA2697 xiaomi.sensor.pocket_mode */
constexpr int32_t kXrTypeDigitalHall   = 33171101;
constexpr int32_t kXrTypeHall          = 33171131;
constexpr int32_t kAndroidTypeSigMotion = 17;      /* android.sensor.significant_motion */
constexpr int32_t kAndroidTypeTilt      = 22;      /* android.sensor.tilt_detector */
constexpr int32_t kAndroidTypePickUp    = 25;      /* android.sensor.pick_up_gesture */
constexpr int64_t kShubPickupCooldownNs = 1500000000LL; /* 1500ms server-side anti-storm throttle */
constexpr int64_t kShubPickupDefaultBatchNs = 20000000LL;

constexpr const char *kDefaultFlickerHzPath         = "/data/vendor/dijun/flicker_hz";
constexpr const char *kDefaultCameraActivePath      = "/data/vendor/dijun/camera_active.state";
constexpr const char *kDefaultAmbientCctDijunPath   = "/data/vendor/dijun/ambient_cct.state";
constexpr const char *kDefaultAmbientCctDisplayPath = "/data/vendor/display/ambient_cct.state";
constexpr const char *kDefaultMiDispPolicyDijunPath = "/data/vendor/dijun/mi_disp_policy.conf";
constexpr const char *kDefaultMiDispPolicyDispPath  = "/data/vendor/display/mi_disp_policy.conf";
constexpr uint32_t kAmbientCctMinK                  = 2500U;
constexpr uint32_t kAmbientCctMaxK                  = 8500U;
constexpr int64_t kAmbientCctBatchDelayNs           = 300000000LL; /* 300ms (~3.3Hz) */
constexpr int64_t kAmbientCctMinWriteIntervalNs     = 200000000LL; /* 200ms min write spacing */
constexpr int64_t kAmbientCctPolicyCacheNs          = 1000000000LL; /* 1s policy TTL cache */
constexpr size_t kAmbientCctMaxPayloadBytes         = 192U;
constexpr int64_t kFlickerBatchDelayNs              = 200000000LL;  /* 200ms (5Hz; SCP computes 50-120Hz internally) */
constexpr int64_t kFlickerWriteMinIntervalNs   = 500000000LL;  /* 500ms write throttle */
constexpr int64_t kFlickerRefreshIntervalNs    = 2000000000LL; /* 2.0s steady timestamp refresh */
constexpr int64_t kFlickerCamCacheTtlNs        = 500000000LL;  /* 500ms camera_active.state cache */
constexpr int64_t kFlickerCctFreshNs           = 5000000000LL; /* 5.0s BackCct freshness window */
constexpr uint32_t kFlickerDebounceCount       = 2U;           /* 2 consecutive samples to flip 50<->60Hz */
constexpr size_t kFlickerMaxPayloadBytes       = 31U;          /* fits os4_hal_bridge char buf[32] + NUL */

constexpr int64_t kAlsPrimaryFreshNs      = 1500000000LL; /* 1.5s */
constexpr int64_t kAlsPrimaryCrossfadeNs  = 1000000000LL; /* 1.0s..1.5s C1 cross-fade to aux */
constexpr int64_t kAlsAuxFreshNs          = 2500000000LL; /* 2.5s */
constexpr int64_t kAlsHeartbeatNs         = 500000000LL;  /* 500ms (< 3s DisplayPowerBrightness timeout) */
constexpr int64_t kAlsAuxMinEmitNs        = 40000000LL;   /* 40ms smooth frame cadence */
constexpr int64_t kAlsAuxMaxEmitNs        = 200000000LL;  /* 200ms */
constexpr int64_t kAlsColorStandaloneWaitNs = 120000000LL;/* 120ms wait before standalone COLOR(14) without ALS(5) */
constexpr int64_t kAlsWarmupZeroIgnoreNs    = 150000000LL;/* 150ms ignore warmup 0.0 flush sentinel on ENABLE(5) */
constexpr float kAlsDefaultColdStartLux   = 18.0f;        /* Conservative indoor default only before any real front sample */

/* LightBoled (front under-display raw ALS, type=33171111, h=200) anti-leakage ceiling +
 * cross-confirmed outdoor boost + debounced Schmitt occlusion + C1 soft-knee.
 * Grounded in OS4 lightSensorConfig.json (PWM data_w=27506 @ 5460, DC data_w=30600 @ 2047,
 * coef_lux/C ~= 0.0355 lux/count) and R2 live sensor_bridge_diag.log (max indoor white HBM
 * OLED leakage 44,829.5 @ back=17.8 lux; direct front flashlight 442,272..694,000 raw). */
constexpr size_t kAuxSlotLightStrm      = 0U;
constexpr size_t kAuxSlotBackLightStrm  = 1U;
constexpr size_t kAuxSlotBackLight      = 2U;
constexpr size_t kAuxSlotLightBoled     = 3U;

constexpr float kBoledFloorDarkMin         = 600.0f;   /* R4-A3: bri=0 dark OLED base floor (piecewise LUT min) */
constexpr float kBoledBoostStartLux        = 49500.0f; /* R4-A3: bri=1.0 HBM white OLED leakage ceil (+10.4% over 44,829.5) */
constexpr float kBoledBoostExitLux         = 45000.0f; /* Schmitt exit hysteresis for cross-confirmed high boost */
constexpr float kBoledBoostFullLux         = 72000.0f; /* C1 cross-confirmed boost full-weight raw threshold */
constexpr float kBoledExtremeDirectStartRaw = 76000.0f; /* 1.70x max HBM white leakage: direct front light onset */
constexpr float kBoledExtremeDirectExitRaw  = 66000.0f; /* Schmitt exit hysteresis for extreme direct front light */
constexpr float kBoledExtremeDirectRampEndRaw = 96000.0f;/* Full C1 weight for unconfirmed direct front flashlight */
constexpr float kBoledExtremeDirectFullRaw  = 120000.0f;/* 2.68x max HBM white leakage: immediate 0ms takeover */
constexpr float kBoledLuxPerCount          = 0.045f;   /* Calibrated TCS3720 raw-count -> lux slope (OS4 ~0.036..0.045) */
constexpr float kBoledIndoorMarginRaw      = 350.0f;   /* R4-A3: Indoor LightBoled net-above-floor noise deadband */
constexpr int64_t kBoledIndoorEnterDebounceNs = 120000000LL; /* R4P8-S1: 120ms (>100ms HW period -> >=3 consecutive frames) */
constexpr int64_t kBoledIndoorRiseHoldNs      = 250000000LL; /* R4P8-S1: 250ms guard right after backlight step-up */
constexpr float   kBoledIndoorExitMarginRatio = 0.25f;       /* R4P8-S1: Schmitt exit margin = 25% of enter margin */
constexpr int64_t kBoledIndoorExitDebounceNs  = 400000000LL; /* R4P8-S1: 400ms continuous below-exit before releasing latch */
constexpr float   kBoledIndoorEmaTauMs        = 220.0f;      /* R4P8-S1: Indoor LightBoled low-pass tau against UI jitter */
constexpr float   kIndoorSrcSwitchMarginRatio = 1.35f;       /* R4P8-S1: Indoor LightBoled <-> BackLight ratio hysteresis */
constexpr float   kIndoorSrcSwitchMarginAbsLux = 5.0f;       /* R4P8-S1: Indoor source-switch absolute lux deadband */
constexpr int64_t kIndoorSrcSwitchConfirmNs   = 400000000LL; /* R4P8-S1: 400ms continuous dominance to switch indoor source */
constexpr int64_t kIndoorSrcMinDwellNs        = 600000000LL; /* R4P8-S1: 600ms minimum dwell after strong indoor source switch */
constexpr float   kIndoorSrcSwitchMarginRatioCalm = 1.80f;   /* R8-r7: Calm indoor LightBoled <-> BackLight ratio hysteresis */
constexpr float   kIndoorSrcSwitchMarginAbsLuxCalm = 12.0f;  /* R8-r7: Calm indoor source-switch absolute lux deadband */
constexpr int64_t kIndoorSrcSwitchConfirmCalmNs = 1000000000LL; /* R8-r7: 1.0s continuous dominance in calm indoor light */
constexpr int64_t kIndoorSrcMinDwellCalmNs      = 2500000000LL; /* R8-r7: 2.5s minimum dwell in calm indoor light */
constexpr int64_t kIndoorSrcDropoutHoldNs       = 800000000LL;  /* R8-r7: 800ms single-sided dropout hold against <1s ping-pong */
constexpr int64_t kAlsFirstFrameWindowNs      = 800000000LL; /* R4P8-S1: 800ms screen-on first-frame safe-seed window */
constexpr int64_t kAlsFirstFrameZeroDeferNs   = 350000000LL; /* R4P8-S1: 350ms defer 0.0 first frame while BackLight warms up */
constexpr float   kAlsFirstFrameBackMinLux    = 0.25f;       /* R4P8-S1: Non-zero BackLight floor for screen-on first-frame seed */
constexpr float   kAlsFirstFrameBoledSeedCapLux = 30.0f;     /* R4P8-S1: Conservative cap for marginal first-frame LightBoled seed */
constexpr float   kAlsFirstFrameWakeMinFloorRaw = 1450.0f;   /* R4P8-S1 R2: Guard DBV=0..31 sysfs lag against OLED wake self-excitation */
constexpr float   kAlsFirstFrameWakeDbvGuard    = 32.0f;     /* R4P8-S1 R2: DBV below this uses DBV=32 floor during wake seed window */
constexpr int64_t kAlsSrcSwitchSmoothWindowNs = 500000000LL; /* R4P8-S1: 500ms gentle ramp window after indoor source switch */
constexpr float   kAlsSmoothTauSrcSwitchMs    = 260.0f;      /* R4P8-S1: Gentle indoor source-switch smoothing time constant */
constexpr float   kAlsMaxSrcSwitchLogStepPer50Ms = 0.35f;    /* R4P8-S1: Bounded indoor source-switch log step per 50ms */
constexpr size_t kBoledDbvLutMaxPoints     = 32U;      /* External als_dbv_floor_lut.conf point cap */
constexpr int64_t kBoledDbvLutPollTtlNs    = 5000000000LL; /* 5s stat() hot-reload TTL for DBV floor LUT */
constexpr const char *kDefaultAlsDbvLutPath = "/vendor/etc/dijun/als_dbv_floor_lut.conf";
constexpr float kBoledRawPhysicalMax       = 1000000.0f;/* Physical raw ceiling for TCS3720 LightBoled */
constexpr float kBoledCompensatedMaxLux    = 40000.0f; /* Physical lux upper clamp for compensated LightBoled */
constexpr float kBoledUnconfirmedSpikeRaw  = 700000.0f;/* Unconfirmed single-frame overflow spike gate (above 694k real torch) */
constexpr int64_t kBoledSpikeWindowNs      = 2500000000LL;/* 2.5s sliding window for median-3 spike rejection */
constexpr float kBoledSpikeJumpRatio       = 6.0f;     /* Unconfirmed single-frame jump outlier ratio */
constexpr size_t kBoledHistCap             = 3U;       /* 3-sample sliding median ring capacity */
constexpr float kBoledBoostCalibGateLux    = 1200.0f;  /* Require calibrated front ALS >= 1200 lux for mid boost */
constexpr float kBoledBoostCalibExitLux    = 900.0f;   /* Schmitt exit hysteresis for calibrated front cross-confirm */
constexpr float kBoledBackConfirmLux       = 400.0f;   /* Or rear sip2326lr1n >= 400 lux cross-confirmation */
constexpr float kBoledBackConfirmExitLux   = 300.0f;   /* Schmitt exit hysteresis for rear ALS cross-confirmation */
constexpr float kAlsProxBrightExemptLux    = 200.0f;   /* Exempt direct front flashlight from prox occlusion */
constexpr float kAlsSoftKneeStartLux       = 24000.0f; /* 1:1 below 24k, C1 soft knee above */
constexpr float kAlsSoftKneeSpanLux        = 12000.0f; /* Asymptote 36000 (< .115 40k deadzone) */
constexpr float kBoledBaselineMinLux       = 14000.0f; /* High-brightness OLED leakage baseline floor */
constexpr float kBoledDynamicBaseMin       = 350.0f;   /* Low/mid-brightness LightBoled dynamic baseline floor */
constexpr float kBoledOcclEnterMaxLux      = 11600.0f; /* Optical occlusion entry ceiling */
constexpr float kBoledOcclEnterRatio       = 0.56f;    /* <=56% of leakage baseline for optical occlusion */
constexpr float kBoledOcclExitMinLux       = 14800.0f; /* Schmitt hysteresis high-bri exit floor */
constexpr float kBoledOcclExitRatio        = 0.74f;    /* >=74% of leakage baseline exits optical occlusion */
constexpr float kOcclOpticalMinBaseFrontLux = 30.0f;   /* Require prior lit calibrated front baseline */
constexpr float kOcclOpticalMaxFrontLux    = 10.0f;    /* Calibrated front must itself drop <= 10 lux */
constexpr float kOcclLowLightMinBaseFrontLux = 2.0f;   /* Dim indoor front baseline eligible for optical occlusion */
constexpr float kOcclLowLightMaxFrontLux   = 0.5f;     /* Dim indoor occluded front ceiling */
constexpr float kOcclColdBoledBaseMinRaw   = 800.0f;   /* Cold stalled-front LightBoled baseline floor for cover detect */
constexpr float kOcclColdBoledDarkMaxRaw   = 600.0f;   /* R4-A3: Cold stalled-front cover ceiling (below indoor baseline) */
constexpr float kOcclColdBoledDropRatio    = 0.35f;    /* <=35% of baseline required for cold cover latch */
constexpr float kOcclFrontUnlockMinLux     = 15.0f;    /* Minimum calibrated front rise to immediately unlock */
constexpr float kOcclFrontHardUnlockLux    = 30.0f;    /* Unconditional non-prox unlock for real room/lamp light */
constexpr float kBackHandoverEnterLux      = 3.0f;     /* R4-A3: Unlock indoor rear BackLight fallback (>= 3.0 lux) when front==0 */
constexpr float kBackHandoverExitLux       = 2.0f;     /* R4-A3: Indoor rear fallback Schmitt exit (< 2.0 lux) */
constexpr float kBackHandoverAfterAliveEnterLux = 3.0f; /* R4-A3: Post-alive stalled-zero indoor rear fallback entry */
constexpr float kBackHandoverAfterAliveExitLux  = 2.0f; /* R4-A3: Post-alive stalled-zero indoor rear fallback exit */
constexpr int64_t kIndoorBackEnterDebounceNs = 150000000LL; /* R4-A3: 150ms confirm for indoor rear fallback */
constexpr int64_t kGravityPostureFreshNs   = 5000000000LL; /* 5s gravity freshness for face-down posture guard */
constexpr float kPostureFaceDownMaxNz      = -0.75f;   /* cos(~138 deg): face-down on desk (suppress rear lift) */
constexpr float kOptProxBoledDarkMaxRaw    = 120.0f;   /* Pre-HW-prox optical dark threshold (immune to OLED floor) */
constexpr float kOptProxBoledClearMinRaw   = 300.0f;   /* Pre-HW-prox optical clear hysteresis threshold */
constexpr float kOcclusionScale            = 0.05f;    /* Occlusion attenuation scale */
constexpr float kOcclusionMaxLux           = 0.5f;     /* Occlusion dark cap */

/* P1-3 + R3 debounce/hysteresis timers */
constexpr int64_t kAlsFrontStallHandoverNs   = 2000000000LL; /* 2.0s continuous 0 -> BackLight handover */
constexpr int64_t kAlsBackWarmupDeferNs      = 500000000LL;  /* 500ms wait for rear ALS (covers 397..412ms cold boot) */
constexpr int64_t kBacklightCacheTtlNs       = 20000000LL;   /* 20ms backlight sysfs cache (anti-dimming lag) */
constexpr int64_t kBacklightPeakHoldNs       = 350000000LL;  /* 350ms decaying peak backlight hold */
constexpr int64_t kOcclBriStepSuppressNs     = 1000000000LL; /* 1.0s suppress optical occl after backlight dimming */
constexpr int64_t kOcclProxEnterDebounceNs   = 100000000LL;  /* 100ms debounce for proximity occlusion entry */
constexpr int64_t kOcclProxExitDebounceNs    = 120000000LL;  /* 120ms debounce for proximity exit in dim room */
constexpr int64_t kOcclOpticalEnterDebounceNs = 400000000LL; /* 400ms debounce for optical-only occlusion entry */
constexpr int64_t kOcclExitDebounceNs        = 150000000LL;  /* 150ms debounce for marginal hysteresis exit */
constexpr int64_t kBoledBoostEnterDebounceNs = 150000000LL;  /* 150ms debounce for cross-confirmed LightBoled boost */
constexpr int64_t kBoledExtremeEnterDebounceNs = 120000000LL;/* 120ms debounce for 76k..120k direct front boost */
constexpr int64_t kTorchPollTtlNs            = 50000000LL;   /* 50ms torch state cache */
constexpr int64_t kTorchCooldownNs         = 2500000000LL; /* 2.5s post-off anti-rebound window */
constexpr float   kDefaultBacklightMax     = 16383.0f;     /* dijun panel0-backlight max_brightness */
constexpr const char *kDefaultActualBacklightPath = "/sys/class/backlight/panel0-backlight/actual_brightness";
constexpr const char *kDefaultBacklightPath    = "/sys/class/backlight/panel0-backlight/brightness";
constexpr const char *kDefaultBacklightMaxPath = "/sys/class/backlight/panel0-backlight/max_brightness";
constexpr const char *kDefaultTorchExtPowerStatePath = "/data/vendor/dijun/torch_ext_power.state";
constexpr const char *kDefaultTorchHwStatePath       = "/data/vendor/dijun/torch_hw.state";
constexpr const char *kDefaultTorchBootIdPath        = "/proc/sys/kernel/random/boot_id";
constexpr const char *kDefaultTorchStatePath         = "/data/vendor/torch_state";
constexpr const char *kDefaultTorchDiagLogPath       = "/data/vendor/torch_diag.log";
constexpr const char *kDefaultBaroAltPath      = "/data/vendor/gnss/baro_alt_m.txt";
constexpr int64_t kBaroBgPollPeriodNs          = 60000000000LL; /* 60s screen-on one-shot altitude refresh */
constexpr int64_t kBaroBgSampleTimeoutNs       = 2000000000LL;  /* 2s max wait per one-shot sample */

/* R3.5.6 Dual-ALS strong-backlight contract (aligned with OS4 / .115 threshDeltaPoints):
 * Front under-display TCS3720 + LightBoled (33171111) dominate across normal indoor/dim scenes;
 * Rear sip2326lr1n (33171055/33171085) provides debounced C1 one-way upward assist ONLY under
 * genuine strong backlight (back >= 350.0 lux && back >= 4.0 * max(front, 1.0)), with Schmitt
 * exit hysteresis (< 250.0 lux || < 3.0 * max(front, 1.0)) to eliminate dim-room scatter lift. */
constexpr float kDualAlsBackBrightLux        = 350.0f;  /* Strong backlight assist entry (>= 350 lux) */
constexpr float kDualAlsBackExitLux          = 250.0f;  /* Strong backlight assist Schmitt exit (< 250 lux) */
constexpr float kDualAlsBackFullLux          = 700.0f;  /* C1 smooth onset completion lux (350..700 lux) */
constexpr float kDualAlsBackRatioThresh      = 4.0f;    /* Ratio entry gate: back >= 4.0 * max(front, 1.0) */
constexpr float kDualAlsBackRatioExitThresh  = 3.0f;    /* Ratio exit hysteresis gate */
constexpr int64_t kDualAlsBackEnterDebounceNs = 200000000LL; /* 200ms entry debounce against transient scatter */
constexpr float kDualAlsBackAssistGain       = 0.24f;   /* One-way upward lift on excess backLux */
constexpr float kDualAlsColorAssistGain      = 0.26f;   /* values[10] (+0x28) lift for .115 UpdateMultipleLuxBuffer */
constexpr float kDualAlsBackMaxAddLux        = 480.0f;  /* Absolute additive lift ceiling */
constexpr const char *kDefaultBriUserOffsetPath = "/data/vendor/dijun/brightness_user_offset.conf";
constexpr const char *kDefaultSensorRotationConfPath = "/data/vendor/dijun/sensor_rotation.conf";
constexpr const char *kDefaultAudioSockPath = "/dev/unix/socket/dijun/audio.v1";
constexpr int64_t kAudioGravRotHoldNs = 150000000LL; /* 150ms gravity hysteresis for landscape L/R audio swap */

/* 24B audio.v1 SEQPACKET header + 64B profile cfg (matching dijun_sidecar_protocol.h) */
struct AudioScHdr24 {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));
static_assert(sizeof(AudioScHdr24) == 24, "AudioScHdr24 must be 24 bytes");

struct AudioProfileCfg64 {
    uint32_t speaker_full_power;
    uint32_t outdoor_boost_200;
    uint32_t sound_mode;
    uint32_t auto_rotate_lr;
    uint32_t rotation_deg;
    uint32_t usb_dac_bit_perfect;
    uint32_t usb_dac_dop_dsd;
    uint32_t headset_mute_ramp_ms;
    uint32_t spatial_dap_engine_state;
    uint32_t active_b_amp_gain;
    uint32_t active_t_amp_gain;
    uint32_t active_b_dig_vol;
    uint32_t active_t_dig_vol;
    uint32_t calr_valid;
    uint32_t lr_swapped_active;
    uint32_t reserved;
} __attribute__((packed));
static_assert(sizeof(AudioProfileCfg64) == 64, "AudioProfileCfg64 must be 64 bytes");

static int32_t MapDevOrientValToAudioDeg(float raw_val) noexcept
{
    if (!std::isfinite(raw_val)) return -1;
    const int32_t code = static_cast<int32_t>(std::lround(raw_val));
    if (code >= 0 && code <= 3) {
        return code * 90;
    }
    int32_t deg = ((code % 360) + 360) % 360;
    if (deg == 0 || deg == 90 || deg == 180 || deg == 270) {
        return deg;
    }
    return -1;
}

/* Normalize Android SubHAL TYPE_DEVICE_ORIENTATION(27) discrete quadrant to {0,1,2,3}.
 * Rejects non-finite values and unknown sentinel codes (e.g. 4) so DMS never sees
 * "unknown displayOrientation 4". */
static bool NormalizeRawDevOrientCode(float raw_val, int32_t *out_code) noexcept
{
    if (out_code == nullptr || !std::isfinite(raw_val) || raw_val < -1000.0f || raw_val > 1000.0f) {
        return false;
    }
    const int32_t code = static_cast<int32_t>(std::lround(raw_val));
    if (code < 0 || code > 3) {
        return false;
    }
    *out_code = code;
    return true;
}

/* Map Android SubHAL TYPE_DEVICE_ORIENTATION(27) (1=90 CCW left-earpiece, 3=270 CW right-earpiece)
 * to HarmonyOS DMS/WMS ROTATION_* (1=90 right-earpiece cutout=[170,769], 3=270 left-earpiece
 * cutout=[170,11]). Swap 1<->3 by default; preserve 0 and 2; clamp any invalid code to 0.
 * Strictly NEVER applied to ACCEL(1)/GYRO(2)/MAG(6)/GRAVITY(257)/ROTV(259) or audio L/R mapping. */
static int32_t MapDevOrientCodeForOhos(int32_t raw_code, bool swap_90_270) noexcept
{
    if (raw_code < 0 || raw_code > 3) {
        return 0;
    }
    if (!swap_90_270) {
        return raw_code;
    }
    if (raw_code == 1) {
        return 3;
    }
    if (raw_code == 3) {
        return 1;
    }
    return raw_code;
}

static int32_t ComputeHysteresisRotationFromGravity(float x, float y, float z, int32_t cur_deg) noexcept
{
    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) {
        return cur_deg;
    }
    const float az = std::fabs(z);
    const float ax = std::fabs(x);
    const float ay = std::fabs(y);
    const float xy = std::sqrt(x * x + y * y);
    /* Flat deadzone: preserve current rotation without jitter */
    if (az >= 7.8f || xy < 3.5f) {
        return cur_deg;
    }
    /* Hysteresis band: dominant axis must exceed 5.0 m/s^2 and lead the other axis by >= 1.5 m/s^2 */
    if (ax >= 5.0f && ax > (ay + 1.5f)) {
        return (x > 0.0f) ? 90 : 270;
    }
    if (ay >= 5.0f && ay > (ax + 1.5f)) {
        return (y > 0.0f) ? 0 : 180;
    }
    return cur_deg;
}
/* DEVICE_ORIENTATION(279) Schmitt-trigger flat deadzone (MOD07 B4; zero sign negation on IMU). */
constexpr int64_t kDevOrientGravFreshNs      = 1000000000LL; /* 1000 ms gravity freshness TTL */
constexpr float   kDevOrientFlatEnterZ       = 8.5f;         /* |z| > 8.5 m/s^2 flat entry */
constexpr float   kDevOrientFlatEnterMinNorm = 1.0f;         /* norm > 1.0 m/s^2 guard */
constexpr float   kDevOrientFlatEnterCos     = 0.866f;       /* |z|/norm > cos(30 deg) */
constexpr int64_t kDevOrientFlatEnterHoldNs  = 120000000LL;  /* >= 120 ms flat dwell to latch */
constexpr float   kDevOrientFlatExitZ        = 7.8f;         /* |z| < 7.8 m/s^2 hysteresis exit */
constexpr int64_t kDevOrientFlatExitHoldNs   = 250000000LL;  /* >= 250 ms new discrete stable */
constexpr int64_t kDevOrientCompanionDelayNs = 200000000LL;  /* 200 ms (5 Hz) companion poll */
constexpr int64_t kSensorRotationConfPollNs  = 500000000LL;  /* 500 ms hot-config stat poll */
constexpr int64_t kDualAlsBackMaxHoldNs  = 2500000000LL; /* Bounded 2.5s rear sample freshness (matches 1Hz strm) */
constexpr float kAlsSmoothTauUpMs              = 80.0f;   /* Log-domain brighten time constant */
constexpr float kAlsSmoothTauDownMs            = 240.0f;  /* Log-domain normal darken time constant */
constexpr float kAlsSmoothTauFastDownMs        = 110.0f;  /* Confirmed strong-to-dark step-down time constant */
constexpr float kAlsSmoothTauOcclMs            = 65.0f;   /* Occlusion rapid darken time constant */
constexpr float kAlsMaxLogStepPer50Ms          = 1.30f;   /* Brighten max log step per 50ms */
constexpr float kAlsMaxDownLogStepPer50Ms      = 0.45f;   /* Normal darken smooth log step per 50ms */
constexpr float kAlsMaxFastDownLogStepPer50Ms  = 1.05f;   /* Confirmed strong-to-dark max log step per 50ms */
constexpr int64_t kAlsFastDropConfirmNs        = 120000000LL; /* 120ms continuous dark drop confirmation (rejects 1-frame glitch) */
constexpr float kAlsFastDropEnterLogDiff       = 1.50f;   /* >=4.5x downward drop starts fast-drop confirmation */
constexpr float kAlsFastDropKeepLogDiff        = 0.40f;   /* Keep fast-drop active until within ~1.5x of dark target */
constexpr float kAlsFastDropResetUpLogDiff     = 0.08f;   /* R8-r7: Tolerate <=+8% micro noise without resetting fast-drop */
constexpr int64_t kAlsFastDropResetHoldNs      = 250000000LL; /* R8-r7: 250ms transient jitter hold before clearing fast-drop */

/* lsm6dsvq320x 200Hz Back-Tap detector (morphology + pre/post motion silence):
 *   1. Pre-150ms & Post-80ms strict freeze: |gyro| > 0.85 rad/s OR gravity tilt > 12 deg -> 100% freeze
 *   2. Crisp impulse morphology: HPF Z peak >= 5.2 m/s^2, FWHM <= 25.0 ms, Z-energy >= 68%, kurtosis >= 4.2
 *   3. Exact cadence: NO [75ms, 112ms) blind spot; inter-peak [115ms, 420ms], 260ms double/triple window, 1200ms cooldown */
constexpr float kBackTapHpAlpha          = 0.85f;      /* 200Hz 1st-order HPF removing gravity */
constexpr float kBackTapGravLpAlpha      = 0.94f;      /* 200Hz gravity LPF (tau ~80ms) */
constexpr float kBackTapPulseEnterThresh = 2.0f;       /* Pulse envelope entry (< 0.5 * 5.2) for sub-5ms FWHM */
constexpr float kBackTapPeakThresh       = 5.2f;       /* Crisp Z-axis HPF main peak >= 5.2 m/s^2 */
constexpr float kBackTapMinFwhmMs        = 1.5f;       /* Minimum valid FWHM (reject glitch) */
constexpr float kBackTapMaxFwhmMs        = 25.0f;      /* Maximum crisp impulse FWHM <= 25.0 ms */
constexpr float kBackTapZEnergyMinRatio  = 0.68f;      /* Z-axis HF energy / 3-axis HF energy >= 68% */
constexpr float kBackTapKurtosisMin      = 4.2f;       /* 90ms local kurtosis >= 4.2 (sharp knock vs broad wave/typing) */
constexpr float kBackTapGyroMaxRadS      = 0.85f;      /* |gyro| > 0.85 rad/s -> 100% freeze */
constexpr float kBackTapGyroMaxSq        = kBackTapGyroMaxRadS * kBackTapGyroMaxRadS; /* 0.7225 rad^2/s^2 */
constexpr float kBackTapTiltCosMin       = 0.9781476f; /* cos(12 deg): rapid gravity tilt -> 100% freeze */
constexpr int64_t kBackTapPreMotionNs    = 150000000LL;/* Pre-tap 150ms motion silence window */
constexpr int64_t kBackTapPostMotionNs   = 80000000LL; /* Post-tap 80ms motion silence window */
constexpr int64_t kBackTapRefractoryNs   = 75000000LL; /* 75ms single-tap bipolar rebound merge */
constexpr int64_t kBackTapMinGapNs       = 115000000LL;/* Natural double/triple min inter-peak gap 115ms */
constexpr int64_t kBackTapMaxGapNs       = 420000000LL;/* Natural double/triple max inter-peak gap 420ms */
constexpr int64_t kBackTapConfirmNs      = 260000000LL;/* Post-2nd-tap 260ms observation window (double vs triple) */
constexpr int64_t kBackTapTriggerCoolNs  = 1200000000LL;/* 1200ms clean post-trigger cooldown */
constexpr int64_t kScreenCacheTtlNs      = 500000000LL;/* 500ms screen-on state cache */
constexpr int64_t kBackTapAccelDelayNs   = 5000000LL;  /* 200Hz (5ms) hardware accel keepalive */
constexpr int64_t kBackTapGyroDelayNs    = 10000000LL; /* 100Hz (10ms) hardware gyro keepalive */
constexpr int64_t kBackTapFifoReportLatencyNs = 40000000LL; /* 40ms hardware FIFO batching when BackTap enabled */
constexpr int kRunLoopPollScreenOnMs     = 2000;       /* 2000ms idle poll while screen ON */
constexpr int kRunLoopPollScreenOffMs    = 10000;      /* 10000ms idle poll while screen OFF */
constexpr const char *kDefaultBackTapEvtPath = "/data/vendor/dijun_backtap.evt";
constexpr const char *kDefaultBackTapConfPath = "/data/vendor/backtap_action.conf";
constexpr const char *kDefaultScreenStatePath = "/sys/class/drm/card0-DSI-1/enabled";
constexpr const char *kDefaultScreenDpmsPath = "/sys/class/drm/card0-DSI-1/dpms";
constexpr const char *kDefaultPanelDcModePath = "/sys/class/mi_display/disp-DSI-0/disp_param";
constexpr int64_t kPanelDcModeCacheTtlNs = 2000000000LL;

enum class BackTapAction : uint8_t {
    kNone = 0,
    kScreenshot = 1,    /* KEY_VOLUMEDOWN + KEY_POWER -> OHOS shortcut_key_screenshot */
    kNotification = 2,  /* KEY_LEFTMETA + KEY_N -> OHOS system_hotkeys Notification Center */
    kCamera = 3,        /* KEY_CAMERA */
    kHome = 4,          /* KEY_HOMEPAGE */
};

/* XRING app_router_hal ioctl magic 0x7A (shub_app_router_hal_entry.c:30-54) */
#define XR_SHUB_ROUTER_MAGIC 0x7A
#define XR_SHUB_GET_CLIENT_LEFT _IO(XR_SHUB_ROUTER_MAGIC, 1)

enum class PostureMode : int {
    kCycle = 0,
    kPortrait = 1,
    kLandscape = 2,
};

struct BridgeConfig {
    const char *sock_path = DIJUN_SENSOR_SOCK_DEFAULT;
    const char *subhal_path = kDefaultSubHalPath;
    const char *ready_file = nullptr;
    int requested_backend = 0; /* 0=auto, 1=sim, 2=subhal */
    PostureMode posture = PostureMode::kPortrait;
    uint32_t switch_frames = 50U;
    bool quiet = false;
};

struct RuntimeSensor {
    struct dijun_sensor_meta_wire meta;
    bool enabled;
    bool screen_off_suspended;
    bool has_subhal;
    bool alias_uses_rotv;   /* true for GEOMAGNETIC_ROTATION_VECTOR(277) when SubHAL lacks type 20 */
    bool derived_from_rotv; /* true for ORIENTATION(256) derived from ROTATION_VECTOR(259) */
    bool derived_from_accmag; /* true for ORIENTATION(256) derived from ACCEL(1)+MAG(6) */
    bool first_event_logged;
    bool als_nonzero_logged;
    bool baro_valid_logged;
    int32_t subhal_handle;
    int32_t android_type;
    uint32_t subhal_flags;
    int64_t sampling_ns;
    int64_t report_ns;
    int32_t mode;
    uint32_t option;
    int64_t next_due_mono_ns;
    int64_t last_client_emit_mono_ns;
    uint64_t emitted_count;
};

constexpr size_t kAlsAuxSlotCount = 4U;

enum class AlsSampleState : uint8_t {
    kUnseen = 0,
    kValidZero = 1,
    kValidPos = 2,
    kInvalid = 3,
    kStale = 4,
};

struct AlsAuxChannel {
    int32_t android_type = 0;
    const char *label = "";
    int32_t handle = -1;
    uint32_t flags = 0U;
    int64_t min_delay_ns = 50000000LL;
    int64_t max_delay_ns = 1000000000LL;
    bool activated = false;
    bool has_sample = false;
    float last_lux = 0.0f;
    int64_t last_mono_ns = 0LL;
    bool nonzero_logged = false;
    AlsSampleState sample_state = AlsSampleState::kUnseen;
    uint64_t sample_gen = 0ULL;
    int64_t last_event_ts_ns = 0LL;
};

struct AlsAuxHandles {
    AlsAuxChannel channels[kAlsAuxSlotCount] {
        {kXrTypeLightStrm,     "LightStrm",     -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false, AlsSampleState::kUnseen, 0ULL, 0LL},
        {kXrTypeBackLightStrm, "BackLightStrm", -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false, AlsSampleState::kUnseen, 0ULL, 0LL},
        {kXrTypeBackLight,     "BackLight",     -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false, AlsSampleState::kUnseen, 0ULL, 0LL},
        {kXrTypeLightBoled,    "LightBoled",    -1, 0U, 50000000LL, 1000000000LL, false, false, 0.0f, 0LL, false, AlsSampleState::kUnseen, 0ULL, 0LL},
    };
    int32_t cct_handle = -1;
    bool fallback_enabled = true;
    float last_cct_kelvin = 5200.0f;
    float last_back_lux = 0.0f;
    bool has_back_lux = false;
    int64_t last_back_mono_ns = 0LL;
    int64_t last_color_emit_mono_ns = 0LL;
    float last_color_front_lux = -1.0f;
    float last_color_back_lux = -1.0f;
    bool front_emitted_in_session = false;
    bool color_deferred_until_front = false;
    int64_t color_enable_mono_ns = 0LL;
    bool persistent_front_valid = false;
    float persistent_front_lux = kAlsDefaultColdStartLux;
    float persistent_front_cct = 5200.0f;
    int64_t persistent_front_mono_ns = 0LL;
    int64_t als_disable_mono_ns = 0LL;
    bool bootstrap_awaiting_real_hw = false;
    bool stale_bootstrap = false;
    bool color_force_override = false;
    bool primary_has_sample = false;
    int64_t primary_last_mono_ns = 0LL;
    float primary_last_lux = 0.0f;
    int64_t primary_last_nonzero_mono_ns = 0LL;
    /* P1-3: sliding-window front stall handover (replaces permanent latch) */
    int64_t front_calib_last_nonzero_mono_ns = 0LL;
    int64_t front_calib_zero_since_mono_ns = 0LL;
    bool front_handover_logged = false;
    /* Cached OLED backlight brightness for LightBoled bottom-noise subtraction */
    int64_t backlight_cache_mono_ns = 0LL;
    bool backlight_cache_valid = false;
    float backlight_cache_norm = 1.0f;
    float backlight_max_cached = kDefaultBacklightMax;
    float backlight_peak_norm = 0.0f;
    int64_t backlight_peak_mono_ns = 0LL;
    float backlight_prev_norm = -1.0f;
    int64_t backlight_anchor_mono_ns = 0LL;
    int64_t backlight_drop_mono_ns = 0LL;
    int64_t backlight_rise_mono_ns = 0LL;
    /* Torch / xrisp_flash mutual-exclusion & post-off anti-rebound cooldown state */
    int64_t torch_poll_mono_ns = 0LL;
    bool torch_boot_id_loaded = false;
    char torch_boot_id[64] {};
    bool torch_ext_obs_valid = false;
    bool torch_ext_obs_powered = false;
    int64_t torch_ext_obs_mono_ns = 0LL;
    bool torch_hw_obs_valid = false;
    bool torch_hw_obs_powered = false;
    int64_t torch_hw_obs_mono_ns = 0LL;
    off_t torch_diag_last_size = -1;
    time_t torch_diag_last_mtime = 0;
    bool torch_diag_active = false;
    int64_t torch_diag_off_mono_ns = 0LL;
    bool torch_active = false;
    bool torch_cooling = false;
    int64_t torch_last_active_mono_ns = 0LL;
    float torch_pre_lux = kAlsDefaultColdStartLux;
    bool torch_logged_active = false;
    bool torch_logged_cooling = false;
    /* Barometer ISA altitude snapshot throttle & screen-on background refresh for compass/NLP */
    int64_t baro_export_mono_ns = 0LL;
    float baro_export_last_hpa = 0.0f;
    uint32_t baro_export_seq = 0U;
    bool baro_bg_active = false;
    bool baro_bg_need_deact = false;
    int64_t baro_bg_start_mono_ns = 0LL;
    int64_t baro_bg_last_poll_mono_ns = 0LL;
    bool last_cct_lux_valid = false;
    float last_cct_lux = 0.0f;
    int64_t last_cct_lux_mono_ns = 0LL;
    int64_t enable_mono_ns = 0LL;
    int64_t aux_activate_mono_ns = 0LL;
    float boled_baseline_lux = 0.0f;
    float boled_baseline_bri_norm = -1.0f;
    float front_cal_baseline_lux = 0.0f;
    float back_cal_baseline_lux = 0.0f;
    int64_t occl_enter_cand_mono_ns = 0LL;
    int64_t occl_exit_cand_mono_ns = 0LL;
    bool occl_entered_by_prox = false;
    bool occl_entered_by_low_light = false;
    float occl_enter_front_lux = 0.0f;
    float occl_enter_boled_raw = 0.0f;
    float occl_enter_back_lux = 0.0f;
    bool boled_boost_latched = false;
    bool boled_cross_confirmed_latched = false;
    int64_t boled_boost_cand_mono_ns = 0LL;
    bool boled_indoor_latched = false;
    int64_t boled_indoor_cand_mono_ns = 0LL;
    int64_t boled_indoor_exit_cand_mono_ns = 0LL;
    int64_t boled_indoor_ema_mono_ns = 0LL;
    float boled_indoor_ema_lux = 0.0f;
    bool indoor_src_initialized = false;
    bool indoor_src_is_back = false;
    int64_t indoor_src_switch_cand_mono_ns = 0LL;
    int64_t indoor_src_last_switch_mono_ns = 0LL;
    int64_t indoor_src_dropout_cand_mono_ns = 0LL;
    float indoor_src_last_front_lux = 0.0f;
    float indoor_src_last_back_lux = 0.0f;
    bool indoor_back_fallback_active = false;
    int64_t last_src_change_mono_ns = 0LL;
    const AlsAuxChannel *last_picked_src_ch = nullptr;
    /* External-overridable piecewise DBV -> LightBoled OLED self-leakage LUT */
    struct BoledDbvPoint {
        float dbv = 0.0f;
        float floor_raw = 0.0f;
    };
    BoledDbvPoint dbv_lut_pts[kBoledDbvLutMaxPoints] {};
    size_t dbv_lut_count = 0U;
    float dbv_lut_lux_per_count = kBoledLuxPerCount;
    float dbv_lut_indoor_margin = kBoledIndoorMarginRaw;
    float dbv_lut_back_min_lux = kBackHandoverEnterLux;
    float dbv_lut_back_exit_lux = kBackHandoverExitLux;
    bool dbv_lut_4ch_matrix_enable = false;
    int dbv_lut_panel_dc_mode = 0; /* 0=auto disp_param, 1=force PWM, 2=force DC */
    bool dbv_lut_loaded_external = false;
    int64_t dbv_lut_poll_mono_ns = 0LL;
    time_t dbv_lut_mtime = 0;
    long dbv_lut_mtime_nsec = 0L;
    ino_t dbv_lut_ino = 0;
    off_t dbv_lut_size = -1;
    /* R8-r10 Stage 1D: (821, 230) ALS CWB/ROI 64-byte seqlock shared memory consumer */
    const struct dijun_als_cwb_roi_v1 *roi_shm_ptr = nullptr;
    size_t roi_shm_len = 0U;
    ino_t roi_shm_ino = 0;
    int64_t roi_open_try_mono_ns = 0LL;
    char roi_mapped_path[256] {};
    uint64_t roi_hit_count = 0ULL;
    uint64_t roi_fallback_count = 0ULL;
    float roi_last_leak_frac = 1.0f;
    float boled_hist_raw[kBoledHistCap] {};
    int64_t boled_hist_mono_ns[kBoledHistCap] {};
    size_t boled_hist_count = 0U;
    size_t boled_hist_head = 0U;
    int64_t boled_last_recorded_mono_ns = 0LL;
    float boled_last_recorded_raw = -1.0f;
    bool back_handover_latched = false;
    int64_t back_handover_cand_mono_ns = 0LL;
    bool strong_backlight_latched = false;
    int64_t strong_backlight_cand_mono_ns = 0LL;
    int64_t fast_drop_since_mono_ns = 0LL;
    int64_t fast_drop_noise_since_mono_ns = 0LL;
    bool cct_raw_logged = false;
    bool boled_4ch_valid = false;
    float boled_last_4ch[4] {};
    float boled_4ch_lux = 0.0f;
    bool panel_dc_mode = false;
    int64_t panel_dc_cache_mono_ns = 0LL;
    bool hw_prox_has_event = false;
    bool hw_prox_near = false;
    bool opt_prox_near = false;
    bool prox_had_clear = false;
    bool prox_near = false;
    bool has_emitted = false;
    float last_emitted_lux = 0.0f;
    int64_t last_emit_mono_ns = 0LL;
    float smooth_lux = 0.0f;
    float target_lux = 0.0f;
    int64_t last_smooth_mono_ns = 0LL;
    int64_t last_hev_ts_ns = 0LL;
    bool smooth_pending = false;
    const AlsAuxChannel *last_src_ch = nullptr;
    uint64_t aux_emit_count = 0ULL;
    bool sim_aux_exhausted = false;
    bool sim_steady_hb_armed = false;
    bool aux_fused_logged = false;
    bool front_boost_active = false;
    bool front_occluded_active = false;
    bool dual_als_active = false;
    bool occl_latched = false;
    bool prox_initialized = false;
    int64_t prox_last_change_mono_ns = 0LL;
    int64_t user_offset_poll_mono_ns = 0LL;
    time_t user_offset_mtime = 0;
    off_t user_offset_size = -1;
    float user_offset_scale = 1.0f;
    float user_offset_bias_lux = 0.0f;
    uint64_t enable_gen = 0ULL;
    AlsSampleState primary_sample_state = AlsSampleState::kUnseen;
    uint64_t primary_sample_gen = 0ULL;
    int64_t primary_last_event_ts_ns = 0LL;
    bool last_screen_on_known = false;
    bool last_screen_on = true;
    int64_t last_screen_off_mono_ns = 0LL;
    int64_t last_screen_on_mono_ns = 0LL;
};

static constexpr size_t kBackTapAccRingCap  = 64U; /* 320ms @ 200Hz */
static constexpr size_t kBackTapGyroRingCap = 64U; /* 640ms @ 100Hz */
static constexpr size_t kBackTapPulseCap    = 32U; /* 160ms max single pulse envelope */

struct BackTapAccSample {
    int64_t ts_ns = 0LL;
    float hp_x = 0.0f;
    float hp_y = 0.0f;
    float hp_z = 0.0f;
    float gx = 0.0f;
    float gy = 0.0f;
    float gz = 0.0f;
};

struct BackTapGyroSample {
    int64_t ts_ns = 0LL;
    float norm_sq = 0.0f;
};

struct BackTapPulsePoint {
    int64_t ts_ns = 0LL;
    float abs_z = 0.0f;
};

struct BackTapCandidate {
    bool active = false;
    int64_t peak_ts_ns = 0LL;
    int64_t confirm_at_ts_ns = 0LL;
    float peak_z = 0.0f;
    float ref_gx = 0.0f;
    float ref_gy = 0.0f;
    float ref_gz = 0.0f;
};

struct BackTapState {
    bool initialized = false;
    float prev_ax = 0.0f;
    float prev_ay = 0.0f;
    float prev_az = 0.0f;
    float hp_x = 0.0f;
    float hp_y = 0.0f;
    float hp_z = 0.0f;
    float grav_x = 0.0f;
    float grav_y = 0.0f;
    float grav_z = 9.81f;
    float prev_abs_z = 0.0f;
    int64_t prev_sample_ts_ns = 0LL;
    int64_t last_sample_ts_ns = 0LL;
    int64_t last_sample_mono_ns = 0LL;

    BackTapAccSample acc_ring[kBackTapAccRingCap] {};
    size_t acc_ring_head = 0U;
    size_t acc_ring_count = 0U;

    BackTapGyroSample gyro_ring[kBackTapGyroRingCap] {};
    size_t gyro_ring_head = 0U;
    size_t gyro_ring_count = 0U;
    int64_t last_motion_freeze_ts_ns = 0LL;

    bool in_pulse = false;
    BackTapPulsePoint pulse_pts[kBackTapPulseCap] {};
    size_t pulse_count = 0U;
    size_t pulse_peak_idx = 0U;
    float cur_pulse_peak_z = 0.0f;
    int64_t cur_pulse_start_ts_ns = 0LL;
    float cur_pulse_start_gx = 0.0f;
    float cur_pulse_start_gy = 0.0f;
    float cur_pulse_start_gz = 0.0f;

    BackTapCandidate pending_cand {};
    int64_t last_accepted_peak_ts_ns = 0LL;
    int64_t last_valid_tap_ts_ns = 0LL;
    int64_t trigger_cool_until_ts_ns = 0LL;
    uint32_t tap_count = 0U;
    float pending_peak_z = 0.0f;
    int64_t pending_boot_ts_ns = 0LL;
    uint64_t total_double_taps = 0ULL;
    uint64_t total_triple_taps = 0ULL;
    uint64_t total_suppressed = 0ULL;
    uint64_t total_motion_frozen = 0ULL;
    uint64_t total_morph_rejected = 0ULL;
    bool cached_screen_on = true;
    int64_t screen_cache_mono_ns = 0LL;
    bool internal_accel_active = false;
    bool internal_accel_batched = false;
    bool internal_gyro_active = false;
    bool internal_gyro_batched = false;
    bool action_enabled = false;
    BackTapAction double_action = BackTapAction::kScreenshot;
    BackTapAction triple_action = BackTapAction::kNotification;
    int64_t conf_cache_mono_ns = 0LL;
    bool pending_triple_fire = false;
    float pending_triple_peak_z = 0.0f;
    int64_t pending_triple_boot_ts_ns = 0LL;
};

struct OrientationFusionState {
    bool has_mag_accuracy = false;
    uint32_t last_mag_accuracy = 3U;
    bool has_acc = false;
    int64_t last_acc_ts_ns = 0LL;
    int64_t last_acc_mono_ns = 0LL;
    float last_acc[3] {0.0f, 0.0f, 9.80665f};
    bool has_gyro = false;
    int64_t last_gyro_ts_ns = 0LL;
    int64_t last_gyro_mono_ns = 0LL;
    float last_gyro[3] {0.0f, 0.0f, 0.0f};
    bool has_mag = false;
    int64_t last_mag_ts_ns = 0LL;
    int64_t last_mag_mono_ns = 0LL;
    float last_mag[3] {0.0f, 25.0f, -40.0f};
    bool has_rotv = false;
    int64_t last_native_rotv_mono_ns = 0LL;
    int64_t last_native_gamerotv_mono_ns = 0LL;
    int64_t last_native_grav_mono_ns = 0LL;
    int64_t last_native_linacc_mono_ns = 0LL;
    float last_quat[4] {0.0f, 0.0f, 0.0f, 1.0f};
    /* Real-hardware 6-DoF & 9-DoF Mahony quaternion fusion (Fail-Closed until real Accel arrives) */
    bool mahony6_init = false;
    float q6[4] {0.0f, 0.0f, 0.0f, 1.0f};
    float err_int6[3] {0.0f, 0.0f, 0.0f};
    bool mahony9_init = false;
    bool mahony9_mag_aligned = false;
    float q9[4] {0.0f, 0.0f, 0.0f, 1.0f};
    float err_int9[3] {0.0f, 0.0f, 0.0f};
    int64_t mahony_last_ts_ns = 0LL;
    bool internal_rotv_active = false;
    bool internal_acc_active = false;
    bool internal_gyro_active = false;
    bool internal_mag_active = false;
    bool internal_grav_active = false;
    int64_t internal_acc_delay_ns = 0LL;
    int64_t internal_acc_req_ns = 0LL;
    int64_t internal_grav_delay_ns = 0LL;
};

struct PedometerBaselineState {
    bool has_baseline = false;
    uint64_t last_raw_steps = 0ULL;
    uint64_t step_offset = 0ULL;
    uint64_t max_emitted_steps = 0ULL;
};

struct ShubPickupSubState {
    bool available = false;
    int32_t handle = -1;
    int32_t android_type = 0;
    uint32_t flags = 0U;
    int32_t priority = 0;
    int64_t min_delay_ns = 0LL;
    int64_t max_delay_ns = 0LL;
    char name[48] {};
    char type_as_str[48] {};
    bool activated = false;
    bool prox_internal_active = false;
    bool has_emitted = false;
    int64_t last_emit_mono_ns = 0LL;
    uint64_t emitted_cnt = 0ULL;
    uint64_t suppressed_prox_cnt = 0ULL;
    uint64_t suppressed_screen_on_cnt = 0ULL;
    uint64_t suppressed_throttle_cnt = 0ULL;
    uint64_t ignored_value_cnt = 0ULL;
    uint64_t dropped_sub_cnt = 0ULL;
};

struct FlickerSubState {
    int32_t flicker_handle = -1;
    uint32_t flicker_flags = 0U;
    int64_t flicker_min_delay_ns = kFlickerBatchDelayNs;
    int64_t flicker_max_delay_ns = 1000000000LL;
    bool flicker_activated = false;

    int32_t back_cct_handle = -1;
    int32_t back_cct_type = 0;
    uint32_t back_cct_flags = 0U;
    int64_t back_cct_min_delay_ns = kFlickerBatchDelayNs;
    int64_t back_cct_max_delay_ns = 1000000000LL;
    bool back_cct_activated = false;

    uint32_t committed_hz = 0U;
    uint32_t pending_hz = 0U;
    uint32_t pending_streak = 0U;
    uint32_t last_cct_k = 0U;
    int64_t last_cct_mono_ns = 0LL;
    uint32_t last_written_hz = 0U;
    uint32_t last_written_cct_k = 0U;
    int64_t last_write_mono_ns = 0LL;
    uint32_t raw_log_count = 0U;
    bool valid_logged = false;

    int64_t cam_cache_mono_ns = 0LL;
    bool cam_marker_present = false;
    bool cam_marker_active = false;
    uint32_t write_seq = 0U;
    uint32_t last_committed_seq = 0U;
    bool has_committed_write = false;
};

struct PendingFlickerWrite {
    char line[32] {};
    size_t len = 0U;
    uint32_t seq = 0U;
    uint32_t hz = 0U;
    uint32_t cct_k = 0U;
    int64_t mono_ns = 0LL;
};

struct AmbientCctPubState {
    bool front_cct_activated = false;
    bool back_cct_activated = false;
    int64_t policy_cache_mono_ns = 0LL;
    bool policy_truetone_enabled = false;
    bool has_smooth = false;
    uint32_t smooth_cct_k = 0U;
    uint32_t last_written_cct_k = 0U;
    int64_t last_write_mono_ns = 0LL;
    uint32_t write_seq = 0U;
    uint32_t last_committed_seq = 0U;
    bool has_committed_write = false;
    bool valid_logged = false;
};

struct PendingAmbientCctWrite {
    char payload[kAmbientCctMaxPayloadBytes] {};
    size_t len = 0U;
    uint32_t seq = 0U;
    uint32_t cct_k = 0U;
    int64_t mono_ns = 0LL;
};

/* Strictly monotonic piecewise OLED under-display transmittance compensation for TCS3720.
 * Recovers ~43% low-lux glass attenuation (0.62 -> 1.08, 1.13 -> 1.97) while keeping 0.0 -> 0.0
 * and converging smoothly to 1.0x pass-through above 120 lux (min slope = 0.9185 > 0 everywhere). */
float CalibrateFrontUnderDisplayLux(float raw_lux) noexcept
{
    if (raw_lux <= 0.01f) {
        return (raw_lux > 0.0f) ? raw_lux : 0.0f;
    }
    if (raw_lux <= 5.0f) {
        return 0.01f + (raw_lux - 0.01f) * 1.75f;
    }
    if (raw_lux <= 25.0f) {
        return 8.7425f + (raw_lux - 5.0f) * 1.20f;
    }
    if (raw_lux <= 120.0f) {
        return 32.7425f + (raw_lux - 25.0f) * 0.9185f;
    }
    return raw_lux;
}

/* Gentle one-way strong-backlight assist ONLY when rear sip2326lr1n sees genuine strong backlight:
 *   Entry  (!latched): !prox_near && back_lux >= 350.0 lux && back_lux >= 4.0 * max(front_lux, 1.0)
 *   Hold   ( latched): !prox_near && back_lux >= 250.0 lux && back_lux >= 3.0 * max(front_lux, 1.0)
 * Never pulls brightness down and has 0.0% effect in normal/dim indoor rooms (back < 350 lux). */
float SmoothStep(float e0, float e1, float x) noexcept;

float ComputeStrongBacklightAssist(float front_lux, float back_lux, bool prox_near,
                                   float gain, bool *out_assisted, bool latched = false) noexcept
{
    if (out_assisted != nullptr) {
        *out_assisted = false;
    }
    const float safe_front = (std::isfinite(front_lux) && front_lux > 0.0f) ? front_lux : 0.0f;
    if (prox_near || !std::isfinite(back_lux) || back_lux <= 0.0f || !std::isfinite(gain) || gain <= 0.0f) {
        return safe_front;
    }
    const float eff_front = (safe_front > 1.0f) ? safe_front : 1.0f;
    const float onset_lux = latched ? kDualAlsBackExitLux : kDualAlsBackBrightLux;
    const float ratio_thresh = latched ? kDualAlsBackRatioExitThresh : kDualAlsBackRatioThresh;
    const float gate_lux = ratio_thresh * eff_front;
    if (back_lux < onset_lux || back_lux < gate_lux) {
        return safe_front;
    }
    const float w_abs = SmoothStep(kDualAlsBackExitLux, kDualAlsBackFullLux, back_lux);
    const float w_rat = SmoothStep(gate_lux, gate_lux + eff_front + 50.0f, back_lux);
    const float base_ref = (kDualAlsBackExitLux > gate_lux) ? kDualAlsBackExitLux : gate_lux;
    const float excess = back_lux - base_ref;
    if (excess <= 0.0f) {
        return safe_front;
    }
    float add = excess * gain * w_abs * w_rat;
    const float rel_cap = safe_front * 2.2f + 65.0f;
    const float max_add = (rel_cap < kDualAlsBackMaxAddLux) ? rel_cap : kDualAlsBackMaxAddLux;
    if (add > max_add) {
        add = max_add;
    }
    if (add <= 0.02f) {
        return safe_front;
    }
    if (out_assisted != nullptr) {
        *out_assisted = true;
    }
    return safe_front + add;
}

float SmoothStep(float e0, float e1, float x) noexcept
{
    if (e1 <= e0) {
        return (x >= e1) ? 1.0f : 0.0f;
    }
    float t = (x - e0) / (e1 - e0);
    if (t <= 0.0f) {
        return 0.0f;
    }
    if (t >= 1.0f) {
        return 1.0f;
    }
    return t * t * (3.0f - 2.0f * t);
}

float CompressHighLux(float lux) noexcept
{
    if (lux <= kAlsSoftKneeStartLux) {
        return (lux > 0.0f) ? lux : 0.0f;
    }
    const float excess = lux - kAlsSoftKneeStartLux;
    return kAlsSoftKneeStartLux + (kAlsSoftKneeSpanLux * excess) / (excess + kAlsSoftKneeSpanLux);
}

/* Pure float ISA pressure->altitude (meters, P0=1013.25 hPa) with zero libm dependency */
float InlineLogf(float x) noexcept
{
    if (x <= 0.0f) {
        return 0.0f;
    }
    int k = 0;
    float m = x;
    constexpr float kSqrt2 = 1.41421356f;
    constexpr float kInvSqrt2 = 0.70710678f;
    while (m > kSqrt2 && k < 32) {
        m *= 0.5f;
        ++k;
    }
    while (m < kInvSqrt2 && k > -32) {
        m *= 2.0f;
        --k;
    }
    const float u = (m - 1.0f) / (m + 1.0f);
    const float u2 = u * u;
    const float sum = 1.0f + u2 * (1.0f / 3.0f + u2 * (1.0f / 5.0f + u2 * (1.0f / 7.0f + u2 / 9.0f)));
    return static_cast<float>(k) * 0.69314718f + 2.0f * u * sum;
}

float InlineExpf(float z) noexcept
{
    if (z > 20.0f) {
        z = 20.0f;
    } else if (z < -20.0f) {
        z = -20.0f;
    }
    constexpr float kLn2 = 0.69314718f;
    constexpr float kInvLn2 = 1.44269504f;
    const int k = static_cast<int>(z * kInvLn2 + (z >= 0.0f ? 0.5f : -0.5f));
    const float r = z - static_cast<float>(k) * kLn2;
    float term = 1.0f;
    float acc = 1.0f;
    for (int n = 1; n <= 8; ++n) {
        term *= r / static_cast<float>(n);
        acc += term;
    }
    if (k > 0) {
        for (int i = 0; i < k; ++i) {
            acc *= 2.0f;
        }
    } else if (k < 0) {
        for (int i = 0; i < -k; ++i) {
            acc *= 0.5f;
        }
    }
    return acc;
}

float ComputeIsaAltitudeMeters(float hpa) noexcept
{
    if (hpa < 200.0f || hpa > 1200.0f) {
        return 0.0f;
    }
    const float ratio = hpa / 1013.25f;
    const float pow_val = InlineExpf(0.19026324f * InlineLogf(ratio));
    return 44330.77f * (1.0f - pow_val);
}

/*
 * ABI-exact Android HIDL Sensors V2.1 / libstdc++ (__1) shims verified by disassembly of
 * OS4.0.5.0 xr_sensor_hal.so, android.hardware.sensors@2.0-ScopedWakelock.so, and libutils.so.
 */
struct HidlStringAbi {
    const char *mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    uint8_t pad[3];
};
static_assert(sizeof(HidlStringAbi) == 16, "HidlStringAbi must match hidl_string (16B)");

struct SensorInfo2_1Abi {
    int32_t sensorHandle;
    uint32_t pad0;
    HidlStringAbi name;
    HidlStringAbi vendor;
    int32_t version;
    int32_t type;
    HidlStringAbi typeAsString;
    float maxRange;
    float resolution;
    float power;
    int32_t minDelay;
    uint32_t fifoReservedEventCount;
    uint32_t fifoMaxEventCount;
    HidlStringAbi requiredPermission;
    int32_t maxDelay;
    uint32_t flags;
};
static_assert(sizeof(SensorInfo2_1Abi) == 0x70, "SensorInfo2_1Abi must be 112 bytes");
static_assert(offsetof(SensorInfo2_1Abi, name) == 0x08, "name offset");
static_assert(offsetof(SensorInfo2_1Abi, vendor) == 0x18, "vendor offset");
static_assert(offsetof(SensorInfo2_1Abi, version) == 0x28, "version offset");
static_assert(offsetof(SensorInfo2_1Abi, type) == 0x2c, "type offset");
static_assert(offsetof(SensorInfo2_1Abi, typeAsString) == 0x30, "typeAsString offset");
static_assert(offsetof(SensorInfo2_1Abi, maxRange) == 0x40, "maxRange offset");
static_assert(offsetof(SensorInfo2_1Abi, minDelay) == 0x4c, "minDelay offset");
static_assert(offsetof(SensorInfo2_1Abi, requiredPermission) == 0x58, "requiredPermission offset");
static_assert(offsetof(SensorInfo2_1Abi, maxDelay) == 0x68, "maxDelay offset");
static_assert(offsetof(SensorInfo2_1Abi, flags) == 0x6c, "flags offset");

template <typename T>
struct HidlVecAbi {
    const T *mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    uint8_t pad[3];
};
static_assert(sizeof(HidlVecAbi<SensorInfo2_1Abi>) == 16, "hidl_vec must be 16 bytes");

struct Event2_1Abi {
    int64_t timestamp;
    int32_t sensorHandle;
    int32_t sensorType;
    alignas(8) uint8_t payload[64];
};
static_assert(sizeof(Event2_1Abi) == 0x50, "V2_1::Event must be 80 bytes");

struct Libcxx1VectorSpan {
    const Event2_1Abi *begin;
    const Event2_1Abi *end;
    const Event2_1Abi *end_cap;
};

struct HidlReturnResult {
    alignas(8) uint8_t raw[32];
    uint8_t is_ok;
    int32_t val;
    HidlReturnResult() noexcept : raw{}, is_ok(0), val(0) {}
    ~HidlReturnResult() noexcept {}
};
static_assert(sizeof(HidlReturnResult) == 40, "Return<Result> must be 40 bytes");

struct HidlReturnVoid {
    alignas(8) uint8_t raw[32];
    uint8_t is_ok;
    uint8_t pad[7];
    HidlReturnVoid() noexcept : raw{}, is_ok(0), pad{} {}
    ~HidlReturnVoid() noexcept {}
};
static_assert(sizeof(HidlReturnVoid) == 40, "Return<void> must be 40 bytes");

struct ScopedWakelockAbi {
    void *vptr;
    void *ref_counter;
    int64_t token;
    uint8_t locked;
    uint8_t pad[7];
};
static_assert(sizeof(ScopedWakelockAbi) == 32, "ScopedWakelock must be 32 bytes");

struct HidlSensorListCallable {
    void **vptr;
    std::vector<SensorInfo2_1Abi> *out_sensors;
    std::vector<char> *string_arena;
};

struct Libcxx1FuncSensorList {
    alignas(16) uint8_t buf[32];
    HidlSensorListCallable *f_ptr;
    uint8_t pad[8];
    ~Libcxx1FuncSensorList() noexcept {}
};
static_assert(offsetof(Libcxx1FuncSensorList, f_ptr) == 0x20, "libc++1 __f_ offset must be 0x20");

class SensorBridgeServer;

struct LibutilsRefBaseFns {
    void *utils_dl = nullptr;
    void *wakelock_dl = nullptr;
    void (*refbase_ctor)(void *) = nullptr;
    void (*refbase_dtor)(void *) = nullptr;
    void (*refbase_inc_strong)(const void *, const void *) = nullptr;
    void (*refbase_dec_strong)(const void *, const void *) = nullptr;
    void (*wakelock_ctor)(void *, void *, bool) = nullptr;
};

struct BridgeCallbackVtableBlock {
    int64_t vbase_offset;
    int64_t top_offset;
    void *rtti;
    void *slots[20];
};

struct BridgeCallbackObject {
    void **vptr;
    SensorBridgeServer *server;
    LibutilsRefBaseFns ref_fns;
    std::atomic<int32_t> fallback_strong{0};
    alignas(16) uint8_t refbase_storage[64];
};

struct RefBaseVtableBlock {
    void *slots[6];
};

std::atomic<bool> g_sig_stop{false};
std::atomic<int> g_sig_wake_efd{-1};
pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_diag_capped = false;
bool g_diag_mirror_capped = false;

static const char *ResolveMirrorBridgeLogPath(const char *primary_path) noexcept
{
    const char *mirror_env = ::getenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG");
    if (mirror_env != nullptr) {
        return (mirror_env[0] != '\0') ? mirror_env : nullptr;
    }
    const char *primary_env = ::getenv("DIJUN_SENSOR_BRIDGE_LOG");
    if (primary_env != nullptr && primary_env[0] != '\0') {
        return nullptr; /* Host unit tests overriding DIJUN_SENSOR_BRIDGE_LOG stay isolated */
    }
    if (primary_path != nullptr && std::strcmp(primary_path, kMirrorBridgeLogPath) == 0) {
        return nullptr;
    }
    return kMirrorBridgeLogPath;
}

static void RotateSingleDiagFileLocked(const char *path) noexcept
{
    if (path == nullptr || path[0] == '\0') {
        return;
    }
    struct stat st {};
    if (::lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= kMaxBridgeLogBytes) {
        int fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0) {
            ::close(fd);
        }
    }
}

static void AppendSingleDiagLineLocked(const char *path, bool *capped_flag,
                                       const char *buf, size_t total) noexcept
{
    if (path == nullptr || path[0] == '\0' || capped_flag == nullptr || *capped_flag) {
        return;
    }
    int fd = ::open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return;
    }
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        if (st.st_size >= kMaxBridgeLogBytes) {
            const char cap[] = "[sensor-bridge] capped=1 (128KiB limit reached)\n";
            (void)::write(fd, cap, sizeof(cap) - 1U);
            *capped_flag = true;
        } else {
            (void)::write(fd, buf, total);
        }
    }
    ::close(fd);
}

void RotateBridgeDiagLogIfCapped() noexcept
{
    const char *path = ::getenv("DIJUN_SENSOR_BRIDGE_LOG");
    if (path == nullptr || path[0] == '\0') {
        path = kDefaultBridgeLogPath;
    }
    const char *mirror = ResolveMirrorBridgeLogPath(path);
    ::pthread_mutex_lock(&g_diag_mu);
    RotateSingleDiagFileLocked(path);
    if (mirror != nullptr) {
        RotateSingleDiagFileLocked(mirror);
    }
    g_diag_capped = false;
    g_diag_mirror_capped = false;
    ::pthread_mutex_unlock(&g_diag_mu);
}

void BridgeDiagLog(const char *fmt, ...) noexcept
{
    const char *path = ::getenv("DIJUN_SENSOR_BRIDGE_LOG");
    if (path == nullptr || path[0] == '\0') {
        path = kDefaultBridgeLogPath;
    }
    const char *mirror = ResolveMirrorBridgeLogPath(path);
    ::pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped && (mirror == nullptr || g_diag_mirror_capped)) {
        ::pthread_mutex_unlock(&g_diag_mu);
        return;
    }
    struct timespec ts {};
    (void)::clock_gettime(CLOCK_BOOTTIME, &ts);
    char buf[512];
    int pfx = ::snprintf(buf, sizeof(buf), "[%lld.%06ld] ",
                         static_cast<long long>(ts.tv_sec),
                         static_cast<long>(ts.tv_nsec / 1000L));
    if (pfx < 0) {
        pfx = 0;
    } else if (static_cast<size_t>(pfx) >= sizeof(buf)) {
        pfx = static_cast<int>(sizeof(buf) - 1U);
    }
    va_list ap;
    va_start(ap, fmt);
    int body = ::vsnprintf(buf + pfx, sizeof(buf) - static_cast<size_t>(pfx), fmt, ap);
    va_end(ap);
    size_t total = static_cast<size_t>(pfx) + (body > 0 ? static_cast<size_t>(body) : 0U);
    if (total >= sizeof(buf) - 1U) {
        total = sizeof(buf) - 2U;
    }
    buf[total++] = '\n';

    AppendSingleDiagLineLocked(path, &g_diag_capped, buf, total);
    if (mirror != nullptr) {
        AppendSingleDiagLineLocked(mirror, &g_diag_mirror_capped, buf, total);
    }
    ::pthread_mutex_unlock(&g_diag_mu);
}

using AndroidLogPrintFn = int (*)(int, const char *, const char *, ...);
AndroidLogPrintFn g_alog_fn = nullptr;
int g_alog_probed = 0;
uint64_t g_warn_last_ns = 0ULL;
uint32_t g_warn_suppressed = 0U;

void BridgeWarnLog(uint32_t min_interval_ms, const char *fmt, ...) noexcept
{
    if (fmt == nullptr) {
        return;
    }
    const int saved_errno = errno;
    struct timespec ts {};
    uint64_t now_ns = 0ULL;
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        now_ns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }
    const uint64_t min_ns = static_cast<uint64_t>(min_interval_ms) * 1000000ULL;
    uint32_t sup = 0U;
    if (min_ns > 0ULL) {
        const uint64_t prev_ns = __atomic_load_n(&g_warn_last_ns, __ATOMIC_RELAXED);
        if (now_ns != 0ULL && prev_ns != 0ULL && now_ns >= prev_ns && (now_ns - prev_ns) < min_ns) {
            (void)__atomic_fetch_add(&g_warn_suppressed, 1U, __ATOMIC_RELAXED);
            errno = saved_errno;
            return;
        }
        if (now_ns != 0ULL) {
            __atomic_store_n(&g_warn_last_ns, now_ns, __ATOMIC_RELAXED);
        }
        sup = __atomic_exchange_n(&g_warn_suppressed, 0U, __ATOMIC_RELAXED);
    }
    char msg[384];
    va_list ap;
    va_start(ap, fmt);
    (void)::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (sup > 0U) {
        BridgeDiagLog("[WARN] %s (suppressed=%u)", msg, static_cast<unsigned>(sup));
    } else {
        BridgeDiagLog("[WARN] %s", msg);
    }
    if (__atomic_load_n(&g_alog_probed, __ATOMIC_ACQUIRE) == 0) {
        void *sym = ::dlsym(RTLD_DEFAULT, "__android_log_print");
        bool done = true;
#if defined(__ANDROID__)
        if (sym == nullptr) {
            /* SubHAL loads liblog.so asynchronously (possibly RTLD_LOCAL); probe RTLD_NOLOAD without adding DT_NEEDED. */
            void *lh = ::dlopen("liblog.so", RTLD_LAZY | RTLD_NOLOAD);
            if (lh != nullptr) {
                sym = ::dlsym(lh, "__android_log_print");
                if (sym == nullptr) {
                    (void)::dlclose(lh);
                }
            } else {
                done = false;
            }
        }
#endif
        if (sym != nullptr) {
            AndroidLogPrintFn resolved = nullptr;
            ::memcpy(&resolved, &sym, sizeof(sym));
            __atomic_store_n(&g_alog_fn, resolved, __ATOMIC_RELEASE);
        }
        if (done) {
            __atomic_store_n(&g_alog_probed, 1, __ATOMIC_RELEASE);
        }
    }
    AndroidLogPrintFn fn = __atomic_load_n(&g_alog_fn, __ATOMIC_RELAXED);
    if (fn != nullptr) {
        (void)fn(5 /* ANDROID_LOG_WARN */, "DIJUN_SENSOR_BRIDGE", "%s", msg);
    }
    errno = saved_errno;
}

#if !defined(DIJUN_SENSOR_BRIDGE_NO_MAIN)
void OnSignal(int)
{
    g_sig_stop.store(true, std::memory_order_release);
    const int wfd = g_sig_wake_efd.load(std::memory_order_acquire);
    if (wfd >= 0) {
        uint64_t one = 1U;
        (void)::write(wfd, &one, sizeof(one));
    }
}
#endif

/* -nostdlib++-safe CLOCK_MONOTONIC condition variable backed directly by pthread_cond_t */
class MonotonicCondVar {
public:
    MonotonicCondVar() noexcept
    {
        pthread_condattr_t attr;
        if (::pthread_condattr_init(&attr) == 0) {
            (void)::pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
            if (::pthread_cond_init(&cond_, &attr) == 0) {
                inited_ = true;
            }
            (void)::pthread_condattr_destroy(&attr);
        }
        if (!inited_ && ::pthread_cond_init(&cond_, nullptr) == 0) {
            inited_ = true;
            use_monotonic_ = false;
        }
    }

    ~MonotonicCondVar() noexcept
    {
        if (inited_) {
            (void)::pthread_cond_destroy(&cond_);
            inited_ = false;
        }
    }

    MonotonicCondVar(const MonotonicCondVar &) = delete;
    MonotonicCondVar &operator=(const MonotonicCondVar &) = delete;

    void Wait(std::mutex &mu) noexcept
    {
        if (!inited_) {
            return;
        }
        (void)::pthread_cond_wait(&cond_, mu.native_handle());
    }

    void WaitForNs(std::mutex &mu, int64_t rel_ns) noexcept
    {
        if (!inited_ || rel_ns <= 0LL) {
            return;
        }
        struct timespec ts {};
        const clockid_t clk = use_monotonic_ ? CLOCK_MONOTONIC : CLOCK_REALTIME;
        if (::clock_gettime(clk, &ts) != 0) {
            return;
        }
        const int64_t add_sec = rel_ns / 1000000000LL;
        const int64_t add_nsec = rel_ns % 1000000000LL;
        ts.tv_sec += static_cast<time_t>(add_sec);
        ts.tv_nsec += static_cast<long>(add_nsec);
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)::pthread_cond_timedwait(&cond_, mu.native_handle(), &ts);
    }

    void NotifyAll() noexcept
    {
        if (inited_) {
            (void)::pthread_cond_broadcast(&cond_);
        }
    }

private:
    pthread_cond_t cond_ {};
    bool inited_ = false;
    bool use_monotonic_ = true;
};

int64_t NowNs(clockid_t clk) noexcept
{
    struct timespec ts {};
    if (::clock_gettime(clk, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

void CopyStr(char *dst, size_t cap, const char *src) noexcept
{
    if (cap == 0U) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t n = ::strlen(src);
    if (n >= cap) {
        n = cap - 1U;
    }
    ::memcpy(dst, src, n);
    dst[n] = '\0';
}

bool ContainsAsciiNoCase(const char *hay, const char *needle) noexcept
{
    if (hay == nullptr || needle == nullptr || needle[0] == '\0') {
        return false;
    }
    const size_t nlen = ::strlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] != '\0' &&
               std::tolower(static_cast<unsigned char>(hay[i + j])) ==
                   std::tolower(static_cast<unsigned char>(needle[j]))) {
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

bool IsFiniteFloat(float v) noexcept
{
    uint32_t bits = 0U;
    std::memcpy(&bits, &v, sizeof(bits));
    return (bits & 0x7f800000U) != 0x7f800000U;
}

void NormalizeSubHalQuaternion(const uint8_t payload[64], float out_q[4]) noexcept
{
    float raw[4] {};
    std::memcpy(raw, payload, sizeof(raw));
    float x = IsFiniteFloat(raw[0]) ? raw[0] : 0.0f;
    float y = IsFiniteFloat(raw[1]) ? raw[1] : 0.0f;
    float z = IsFiniteFloat(raw[2]) ? raw[2] : 0.0f;
    float w = IsFiniteFloat(raw[3]) ? raw[3] : 0.0f;
    const float xyz_sq = x * x + y * y + z * z;
    if (std::fabs(w) <= 1e-6f) {
        w = (xyz_sq < 1.0f) ? std::sqrt(1.0f - xyz_sq) : 0.0f;
    }
    const float norm_sq = xyz_sq + w * w;
    if (norm_sq > 1e-12f) {
        const float inv = 1.0f / std::sqrt(norm_sq);
        out_q[0] = x * inv;
        out_q[1] = y * inv;
        out_q[2] = z * inv;
        out_q[3] = w * inv;
    } else {
        out_q[0] = 0.0f;
        out_q[1] = 0.0f;
        out_q[2] = 0.0f;
        out_q[3] = 1.0f;
    }
}

void MatrixToOrientationDeg(const float R[9], float out_deg[3]) noexcept
{
    constexpr float kRadToDeg = 57.29577951308232f;
    const float horiz_sq = R[1] * R[1] + R[4] * R[4];
    float az_rad = (horiz_sq >= 1e-4f) ? std::atan2(R[1], R[4]) : std::atan2(-R[2], -R[5]);
    float az_deg = std::fmod(az_rad * kRadToDeg + 360.0f, 360.0f);
    if (az_deg < 0.0f) {
        az_deg += 360.0f;
    } else if (az_deg >= 360.0f) {
        az_deg -= 360.0f;
    }
    float pitch_deg = std::atan2(-R[7], R[8]) * kRadToDeg;
    float neg_r6 = -R[6];
    if (neg_r6 < -1.0f) {
        neg_r6 = -1.0f;
    } else if (neg_r6 > 1.0f) {
        neg_r6 = 1.0f;
    }
    float roll_deg = std::asin(neg_r6) * kRadToDeg;
    out_deg[0] = az_deg;
    out_deg[1] = pitch_deg;
    out_deg[2] = roll_deg;
}

void QuaternionToOrientationDeg(const float q[4], float out_deg[3]) noexcept
{
    const float qx = q[0];
    const float qy = q[1];
    const float qz = q[2];
    const float qw = q[3];
    float R[9];
    R[0] = 1.0f - 2.0f * (qy * qy + qz * qz);
    R[1] = 2.0f * (qx * qy - qz * qw);
    R[2] = 2.0f * (qx * qz + qy * qw);
    R[3] = 2.0f * (qx * qy + qz * qw);
    R[4] = 1.0f - 2.0f * (qx * qx + qz * qz);
    R[5] = 2.0f * (qy * qz - qx * qw);
    R[6] = 2.0f * (qx * qz - qy * qw);
    R[7] = 2.0f * (qy * qz + qx * qw);
    R[8] = 1.0f - 2.0f * (qx * qx + qy * qy);
    MatrixToOrientationDeg(R, out_deg);
}

bool BuildEnuRotationMatrixFromAccelMag(const float acc[3], const float mag[3], float R[9]) noexcept
{
    float ax = acc[0], ay = acc[1], az = acc[2];
    const float mx = mag[0], my = mag[1], mz = mag[2];
    const float a_sq = ax * ax + ay * ay + az * az;
    if (a_sq < 1e-4f) {
        return false;
    }
    float ex = my * az - mz * ay;
    float ey = mz * ax - mx * az;
    float ez = mx * ay - my * ax;
    const float e_sq = ex * ex + ey * ey + ez * ez;
    if (e_sq < 1e-6f) {
        return false;
    }
    const float inv_e = 1.0f / std::sqrt(e_sq);
    ex *= inv_e;
    ey *= inv_e;
    ez *= inv_e;
    const float inv_a = 1.0f / std::sqrt(a_sq);
    ax *= inv_a;
    ay *= inv_a;
    az *= inv_a;
    const float nx = ay * ez - az * ey;
    const float ny = az * ex - ax * ez;
    const float nz = ax * ey - ay * ex;
    R[0] = ex; R[1] = ey; R[2] = ez;
    R[3] = nx; R[4] = ny; R[5] = nz;
    R[6] = ax; R[7] = ay; R[8] = az;
    return true;
}

bool AccelMagToOrientationDeg(const float acc[3], const float mag[3], float out_deg[3]) noexcept
{
    float R[9] {};
    if (!BuildEnuRotationMatrixFromAccelMag(acc, mag, R)) {
        return false;
    }
    MatrixToOrientationDeg(R, out_deg);
    return true;
}

void CanonicalizeUnitQuaternion(float q[4]) noexcept
{
    const float sq = q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3];
    if (!(sq > 1e-12f) || !std::isfinite(sq)) {
        q[0] = 0.0f;
        q[1] = 0.0f;
        q[2] = 0.0f;
        q[3] = 1.0f;
        return;
    }
    float inv = 1.0f / std::sqrt(sq);
    if (q[3] < 0.0f) {
        inv = -inv;
    }
    q[0] *= inv;
    q[1] *= inv;
    q[2] *= inv;
    q[3] *= inv;
}

void RotationMatrixToQuaternion(const float R[9], float out_q[4]) noexcept
{
    const float trace = R[0] + R[4] + R[8];
    if (trace > 0.0f) {
        const float s = std::sqrt(trace + 1.0f) * 2.0f;
        out_q[3] = 0.25f * s;
        out_q[0] = (R[7] - R[5]) / s;
        out_q[1] = (R[2] - R[6]) / s;
        out_q[2] = (R[3] - R[1]) / s;
    } else if (R[0] > R[4] && R[0] > R[8]) {
        const float s = std::sqrt(1.0f + R[0] - R[4] - R[8]) * 2.0f;
        out_q[3] = (R[7] - R[5]) / s;
        out_q[0] = 0.25f * s;
        out_q[1] = (R[1] + R[3]) / s;
        out_q[2] = (R[2] + R[6]) / s;
    } else if (R[4] > R[8]) {
        const float s = std::sqrt(1.0f + R[4] - R[0] - R[8]) * 2.0f;
        out_q[3] = (R[2] - R[6]) / s;
        out_q[0] = (R[1] + R[3]) / s;
        out_q[1] = 0.25f * s;
        out_q[2] = (R[5] + R[7]) / s;
    } else {
        const float s = std::sqrt(1.0f + R[8] - R[0] - R[4]) * 2.0f;
        out_q[3] = (R[3] - R[1]) / s;
        out_q[0] = (R[2] + R[6]) / s;
        out_q[1] = (R[5] + R[7]) / s;
        out_q[2] = 0.25f * s;
    }
    CanonicalizeUnitQuaternion(out_q);
}

bool InitQuaternionFromAccelOnly(const float acc[3], float out_q[4]) noexcept
{
    const float a_sq = acc[0] * acc[0] + acc[1] * acc[1] + acc[2] * acc[2];
    if (!(a_sq > 1e-4f)) {
        return false;
    }
    const float inv_a = 1.0f / std::sqrt(a_sq);
    const float ux = acc[0] * inv_a;
    const float uy = acc[1] * inv_a;
    const float uz = acc[2] * inv_a;
    /* Shortest arc mapping body unit-up (ux, uy, uz) -> world ENU Up (0, 0, 1):
     * R row 2 = (ux, uy, uz). Construct orthogonal East/North rows with zero yaw bias. */
    float ref_mx = 0.0f, ref_my = 1.0f, ref_mz = 0.0f;
    if (std::fabs(uy) > 0.92f) {
        ref_mx = -1.0f;
        ref_my = 0.0f;
    }
    const float pseudo_acc[3] {ux, uy, uz};
    const float pseudo_mag[3] {ref_mx, ref_my, ref_mz};
    float R[9] {};
    if (!BuildEnuRotationMatrixFromAccelMag(pseudo_acc, pseudo_mag, R)) {
        out_q[0] = 0.0f;
        out_q[1] = 0.0f;
        out_q[2] = 0.0f;
        out_q[3] = 1.0f;
        return true;
    }
    RotationMatrixToQuaternion(R, out_q);
    return true;
}

bool InitQuaternionFromAccelMag(const float acc[3], const float mag[3], float out_q[4]) noexcept
{
    float R[9] {};
    if (!BuildEnuRotationMatrixFromAccelMag(acc, mag, R)) {
        return InitQuaternionFromAccelOnly(acc, out_q);
    }
    RotationMatrixToQuaternion(R, out_q);
    return true;
}

void StepMahonyFilter(float q[4], float err_int[3],
                      const float gyro[3], const float *acc, const float *mag,
                      float dt_sec, float kp_acc, float kp_mag, float ki) noexcept
{
    if (!(dt_sec > 0.0f) || dt_sec > 0.25f) {
        dt_sec = 0.01f;
    }
    float qx = q[0], qy = q[1], qz = q[2], qw = q[3];
    float ex = 0.0f, ey = 0.0f, ez = 0.0f;

    /* Estimated world Up vector expressed in body frame (row 2 of R(q)) */
    const float vx = 2.0f * (qx * qz - qy * qw);
    const float vy = 2.0f * (qy * qz + qx * qw);
    const float vz = 1.0f - 2.0f * (qx * qx + qy * qy);

    if (acc != nullptr) {
        const float a_sq = acc[0] * acc[0] + acc[1] * acc[1] + acc[2] * acc[2];
        /* Gate accelerometer gravity correction to reasonable quasi-static range [3.5, 18.5] m/s^2 */
        if (a_sq >= (3.5f * 3.5f) && a_sq <= (18.5f * 18.5f)) {
            const float inv_a = 1.0f / std::sqrt(a_sq);
            const float ax = acc[0] * inv_a;
            const float ay = acc[1] * inv_a;
            const float az = acc[2] * inv_a;
            ex += kp_acc * (ay * vz - az * vy);
            ey += kp_acc * (az * vx - ax * vz);
            ez += kp_acc * (ax * vy - ay * vx);
        }
    }

    if (mag != nullptr) {
        const float m_sq = mag[0] * mag[0] + mag[1] * mag[1] + mag[2] * mag[2];
        /* Gate geomagnetic field correction to realistic terrestrial range [12, 120] uT */
        if (m_sq >= (12.0f * 12.0f) && m_sq <= (120.0f * 120.0f)) {
            const float inv_m = 1.0f / std::sqrt(m_sq);
            const float mx = mag[0] * inv_m;
            const float my = mag[1] * inv_m;
            const float mz = mag[2] * inv_m;

            /* Rotate measured mag into world ENU: h = R(q) * m */
            const float r00 = 1.0f - 2.0f * (qy * qy + qz * qz);
            const float r01 = 2.0f * (qx * qy - qz * qw);
            const float r02 = 2.0f * (qx * qz + qy * qw);
            const float r10 = 2.0f * (qx * qy + qz * qw);
            const float r11 = 1.0f - 2.0f * (qx * qx + qz * qz);
            const float r12 = 2.0f * (qy * qz - qx * qw);

            const float hx = r00 * mx + r01 * my + r02 * mz;
            const float hy = r10 * mx + r11 * my + r12 * mz;
            const float hz = vx * mx + vy * my + vz * mz;
            const float by = std::sqrt(hx * hx + hy * hy);
            const float bz = hz;

            /* Reference field in body frame: w = R(q)^T * [0, by, bz]^T */
            const float wx = r10 * by + vx * bz;
            const float wy = r11 * by + vy * bz;
            const float wz = r12 * by + vz * bz;

            ex += kp_mag * (my * wz - mz * wy);
            ey += kp_mag * (mz * wx - mx * wz);
            ez += kp_mag * (mx * wy - my * wx);
        }
    }

    if (ki > 0.0f && (ex != 0.0f || ey != 0.0f || ez != 0.0f)) {
        err_int[0] += ki * ex * dt_sec;
        err_int[1] += ki * ey * dt_sec;
        err_int[2] += ki * ez * dt_sec;
        constexpr float kMaxBiasInt = 0.15f;
        for (int k = 0; k < 3; ++k) {
            if (err_int[k] > kMaxBiasInt) err_int[k] = kMaxBiasInt;
            if (err_int[k] < -kMaxBiasInt) err_int[k] = -kMaxBiasInt;
        }
    }

    const float gx = gyro[0] + ex + err_int[0];
    const float gy = gyro[1] + ey + err_int[1];
    const float gz = gyro[2] + ez + err_int[2];

    const float half_dt = 0.5f * dt_sec;
    const float nqx = qx + ( qw * gx + qy * gz - qz * gy) * half_dt;
    const float nqy = qy + ( qw * gy - qx * gz + qz * gx) * half_dt;
    const float nqz = qz + ( qw * gz + qx * gy - qy * gx) * half_dt;
    const float nqw = qw + (-qx * gx - qy * gy - qz * gz) * half_dt;
    q[0] = nqx;
    q[1] = nqy;
    q[2] = nqz;
    q[3] = nqw;
    CanonicalizeUnitQuaternion(q);
}

void QuaternionToGravityBody(const float q[4], float out_grav[3]) noexcept
{
    constexpr float kStdGravity = 9.80665f;
    const float qx = q[0], qy = q[1], qz = q[2], qw = q[3];
    out_grav[0] = 2.0f * (qx * qz - qy * qw) * kStdGravity;
    out_grav[1] = 2.0f * (qy * qz + qx * qw) * kStdGravity;
    out_grav[2] = (1.0f - 2.0f * (qx * qx + qy * qy)) * kStdGravity;
}

int32_t MapAndroidTypeToOhosId(int32_t android_type, const char *type_as_str, const char *name) noexcept
{
    switch (android_type) {
        case 1:  return DIJUN_OHOS_SENSOR_ACCELEROMETER;
        case 2:  return DIJUN_OHOS_SENSOR_MAGNETIC_FIELD;
        case 3:  return DIJUN_OHOS_SENSOR_ORIENTATION;
        case 4:  return DIJUN_OHOS_SENSOR_GYROSCOPE;
        case 5:  return DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
        case 6:  return DIJUN_OHOS_SENSOR_BAROMETER;
        case 8:  return DIJUN_OHOS_SENSOR_PROXIMITY;
        case 9:  return DIJUN_OHOS_SENSOR_GRAVITY;
        case 10: return DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION;
        case 11: return DIJUN_OHOS_SENSOR_ROTATION_VECTOR;
        case 14: return DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED;
        case 15: return DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR;
        case 16: return DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED;
        case 17: return DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION;
        case 18: return DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION;
        case 19: return DIJUN_OHOS_SENSOR_PEDOMETER;
        case 20: return DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR;
        case 27: return DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION;
        case 35: return DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED;
        case 36:
        case kXrTypeHall:
        case kXrTypeDigitalHall:
            /* R4-A3 [B4]: dijun has zero Hall hardware (DTS support-hall=<0x00>); never map to HALL */
            return -1;
        case kXrTypeProxCustom:
            return DIJUN_OHOS_SENSOR_PROXIMITY;
        case kXrTypeCct:
            return DIJUN_OHOS_SENSOR_COLOR;
        case kXrTypeSar:
            return DIJUN_OHOS_SENSOR_SAR;
        default:
            if (ContainsAsciiNoCase(type_as_str, "hall") || ContainsAsciiNoCase(name, "hall")) {
                return -1;
            }
            if ((ContainsAsciiNoCase(type_as_str, "proximity") || ContainsAsciiNoCase(name, "proximity")) &&
                !ContainsAsciiNoCase(name, "nonui") &&
                !ContainsAsciiNoCase(name, "rear") &&
                !ContainsAsciiNoCase(name, "back") &&
                !ContainsAsciiNoCase(name, "touch")) {
                return DIJUN_OHOS_SENSOR_PROXIMITY;
            }
            return -1;
    }
}

/* Priority matcher for XRING O1 SHUB micro-amp hardware Wakeup pickup sensor.
 * Strict Wakeup gate: (flags & 1U) == 0 NEVER matches (cannot wake AP while screen is off).
 * Priority order:
 *   300: xiaomi.sensor.pickup (atype=33171036) with Wakeup=1 (verified in xr_sensor_hal.so:0x4dfa8)
 *   200: Android TYPE_PICK_UP_GESTURE (atype=25) with Wakeup=1
 *   100: Any Wakeup=1 sensor whose typeAsString/name contains "pickup"/"pick_up" (excl. putdown)
 *     0: Non-wakeup or non-pickup (explicitly excludes tilt=22, smd=17, pocket, nonui). */
int32_t ScoreShubPickupCandidate(int32_t atype, const char *type_as_str,
                                 const char *name, uint32_t flags) noexcept
{
    if ((flags & 1U) == 0U) {
        return 0;
    }
    if (atype == kXrTypePickup ||
        (type_as_str != nullptr && std::strcmp(type_as_str, "xiaomi.sensor.pickup") == 0)) {
        return 300;
    }
    if (atype == kAndroidTypePickUp ||
        (type_as_str != nullptr && std::strcmp(type_as_str, "android.sensor.pick_up_gesture") == 0)) {
        return 200;
    }
    const bool has_pickup_kw =
        ContainsAsciiNoCase(type_as_str, "pickup") ||
        ContainsAsciiNoCase(type_as_str, "pick_up") ||
        ContainsAsciiNoCase(name, "pickup") ||
        ContainsAsciiNoCase(name, "pick_up");
    const bool is_excluded_kw =
        ContainsAsciiNoCase(type_as_str, "putdown") ||
        ContainsAsciiNoCase(type_as_str, "put_down") ||
        ContainsAsciiNoCase(name, "putdown") ||
        ContainsAsciiNoCase(name, "put_down");
    if (has_pickup_kw && !is_excluded_kw) {
        return 100;
    }
    return 0;
}

bool IsShubPickupDiagCatalogCandidate(int32_t atype, const char *type_as_str, const char *name) noexcept
{
    if (atype == kXrTypePickup || atype == kAndroidTypePickUp ||
        atype == kAndroidTypeTilt || atype == kAndroidTypeSigMotion ||
        atype == kXrTypePocketMode || atype == kXrTypeNonUi || atype == kXrTypeScreenDown) {
        return true;
    }
    return ContainsAsciiNoCase(type_as_str, "pickup") ||
           ContainsAsciiNoCase(type_as_str, "pick_up") ||
           ContainsAsciiNoCase(name, "pickup") ||
           ContainsAsciiNoCase(name, "pick_up") ||
           ContainsAsciiNoCase(name, "tilt") ||
           ContainsAsciiNoCase(name, "pocket");
}

/* Xiaomi xiaomi.sensor.pickup (33171036) emits 1.0f=pickup, 2.0f=putdown, 0.0f=idle
 * (xr_sensor_hal.so Pickup::handleHubEvent @ 0x4e230). Ignore putdown (2.0f) and idle (0.0f). */
bool IsShubPickupTriggerValue(int32_t atype, float val) noexcept
{
    if (!IsFiniteFloat(val)) {
        return false;
    }
    if (atype == kXrTypePickup) {
        return (val >= 0.5f && val < 1.5f);
    }
    return (val >= 0.5f);
}

bool IsAllowedPeerUid(uid_t peer_uid) noexcept
{
    const uid_t self_uid = ::getuid();
    return peer_uid == 0U ||       /* root */
           peer_uid == 1000U ||    /* system */
           peer_uid == 1114U ||    /* face_auth_host (.130 SP10 /system/etc/passwd) */
           peer_uid == 3033U ||    /* sensor_host (.115/.130 /system/etc/passwd) */
           peer_uid == 3035U ||    /* light_host */
           peer_uid == 3065U ||    /* motion_host (.130 SP10 /system/etc/passwd) */
           peer_uid == 6688U ||    /* sensor SA */
           peer_uid == 7050U ||    /* light_sensor */
           peer_uid == self_uid;   /* host unit-test runner UID */
}

bool CheckPeerCred(int fd, uid_t *out_uid, pid_t *out_pid) noexcept
{
    struct ucred cr {};
    socklen_t len = sizeof(cr);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0 || len != sizeof(cr)) {
        return false;
    }
    if (out_uid != nullptr) {
        *out_uid = cr.uid;
    }
    if (out_pid != nullptr) {
        *out_pid = cr.pid;
    }
    return IsAllowedPeerUid(cr.uid);
}

bool SendWireFrame(int fd, uint16_t opcode, uint16_t flags, uint32_t seq_id,
                   int32_t status, const void *payload, uint32_t payload_len) noexcept
{
    if (fd < 0 || payload_len > DIJUN_SENSOR_MAX_PAYLOAD) {
        return false;
    }
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.fd_count = 0U;
    hdr.opcode = opcode;
    hdr.flags = flags;
    hdr.seq_id = seq_id;
    hdr.status = status;
    hdr.payload_len = payload_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    int iovcnt = 1;
    if (payload != nullptr && payload_len > 0U) {
        iov[1].iov_base = const_cast<void *>(payload);
        iov[1].iov_len = payload_len;
        iovcnt = 2;
    }
    struct msghdr msg {};
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<size_t>(iovcnt);
    ssize_t want = static_cast<ssize_t>(sizeof(hdr) + payload_len);
    for (int attempt = 0; attempt < 4; ++attempt) {
        ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n == want) {
            return true;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd { fd, POLLOUT, 0 };
            if (::poll(&pfd, 1U, 2) > 0 && (pfd.revents & POLLOUT) != 0) {
                continue;
            }
        }
        break;
    }
    return false;
}

/* Strictly non-blocking single-shot SEQPACKET send (zero poll wait): used for async
 * DIJUN_SENSOR_OP_PICKUP_EVENT (0x0081) so a slow/disconnected subscriber NEVER blocks
 * HandleSubHalEvents() or the main sensor loop. */
bool SendWireFrameNonBlocking(int fd, uint16_t opcode, uint16_t flags, uint32_t seq_id,
                              int32_t status, const void *payload, uint32_t payload_len,
                              int *out_errno) noexcept
{
    if (out_errno != nullptr) {
        *out_errno = 0;
    }
    if (fd < 0 || payload_len > DIJUN_SENSOR_MAX_PAYLOAD) {
        if (out_errno != nullptr) {
            *out_errno = EINVAL;
        }
        return false;
    }
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.fd_count = 0U;
    hdr.opcode = opcode;
    hdr.flags = flags;
    hdr.seq_id = seq_id;
    hdr.status = status;
    hdr.payload_len = payload_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    int iovcnt = 1;
    if (payload != nullptr && payload_len > 0U) {
        iov[1].iov_base = const_cast<void *>(payload);
        iov[1].iov_len = payload_len;
        iovcnt = 2;
    }
    struct msghdr msg {};
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<size_t>(iovcnt);
    const ssize_t want = static_cast<ssize_t>(sizeof(hdr) + payload_len);
    const ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n == want) {
        return true;
    }
    if (out_errno != nullptr) {
        *out_errno = (n < 0) ? errno : EAGAIN;
    }
    return false;
}

int EnsureParentDirs(const char *file_path) noexcept
{
    char tmp[256];
    size_t len = ::strlen(file_path);
    if (len == 0U || len >= sizeof(tmp)) {
        return -1;
    }
    ::memcpy(tmp, file_path, len + 1U);
    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (::mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                /* ignore intermediate EACCES on read-only prefixes like /dev */
            }
            tmp[i] = '/';
        }
    }
    return 0;
}

/* Normalize sip2326 (xiaomi.sensor.flicker = 33171056) frequency to mains Hz (50 or 60).
 * Accepts direct mains frequency (45..55 -> 50, 56..65 -> 60) and 2x optical AC ripple
 * (95..105 -> 50, 114..126 -> 60). Rejects NaN, Inf, <=0 Hz, and out-of-band values with 0. */
uint32_t NormalizeFlickerHz(float raw_hz) noexcept
{
    if (!IsFiniteFloat(raw_hz) || raw_hz <= 0.0f || raw_hz > 1000.0f) {
        return 0U;
    }
    if (raw_hz >= 45.0f && raw_hz <= 55.0f) {
        return 50U;
    }
    if (raw_hz >= 56.0f && raw_hz <= 65.0f) {
        return 60U;
    }
    if (raw_hz >= 95.0f && raw_hz <= 105.0f) {
        return 50U;
    }
    if (raw_hz >= 114.0f && raw_hz <= 126.0f) {
        return 60U;
    }
    return 0U;
}

uint32_t ExtractFlickerHzFromPayload(const uint8_t payload[64], float out_d[4]) noexcept
{
    float d[4] {};
    if (payload != nullptr) {
        std::memcpy(d, payload, sizeof(d));
    }
    if (out_d != nullptr) {
        std::memcpy(out_d, d, sizeof(d));
    }
    for (size_t i = 0U; i < 4U; ++i) {
        if (!IsFiniteFloat(d[i]) || d[i] < 0.0f) {
            return 0U; /* reject corrupt non-finite or negative sample immediately */
        }
        const uint32_t hz = NormalizeFlickerHz(d[i]);
        if (hz == 50U || hz == 60U) {
            return hz;
        }
    }
    return 0U;
}

uint32_t ExtractBackCctKelvinFromPayload(const uint8_t payload[64]) noexcept
{
    if (payload == nullptr) {
        return 0U;
    }
    float c[2] {};
    std::memcpy(c, payload, sizeof(c));
    for (size_t i = 0U; i < 2U; ++i) {
        if (!IsFiniteFloat(c[i]) || c[i] < 0.0f) {
            return 0U; /* reject corrupt non-finite or negative sample immediately */
        }
        if (c[i] >= 1000.0f && c[i] <= 25000.0f) {
            return static_cast<uint32_t>(c[i] + 0.5f);
        }
    }
    return 0U;
}

/* Format pure-integer-prefixed flicker telemetry strictly <= 31 B so legacy
 * os4_hal_bridge::ProbeSip2326FlickerLocked() char buf[32] + strtol(buf, &endp, 10) hits seamlessly. */
size_t FormatFlickerHzLine(uint32_t hz, uint32_t cct_k, int64_t mono_ms, char out[32]) noexcept
{
    if (out == nullptr) {
        return 0U;
    }
    out[0] = '\0';
    if (hz != 50U && hz != 60U) {
        return 0U;
    }
    const uint32_t safe_cct = (cct_k >= 1000U && cct_k <= 25000U) ? cct_k : 0U;
    const int64_t safe_ms = (mono_ms > 0LL) ? mono_ms : 0LL;
    int n = std::snprintf(out, 32U, "%u %u %lld\n",
                          hz, safe_cct, static_cast<long long>(safe_ms));
    if (n > 0 && static_cast<size_t>(n) <= kFlickerMaxPayloadBytes) {
        return static_cast<size_t>(n);
    }
    if (safe_cct > 0U) {
        n = std::snprintf(out, 32U, "%u %u\n", hz, safe_cct);
        if (n > 0 && static_cast<size_t>(n) <= kFlickerMaxPayloadBytes) {
            return static_cast<size_t>(n);
        }
    }
    n = std::snprintf(out, 32U, "%u\n", hz);
    if (n > 0 && static_cast<size_t>(n) <= kFlickerMaxPayloadBytes) {
        return static_cast<size_t>(n);
    }
    out[0] = '\0';
    return 0U;
}

/* Symlink-safe atomic write (openat O_DIRECTORY|O_NOFOLLOW + O_CREAT|O_EXCL|O_NOFOLLOW + renameat).
 * Strictly zero fchmod/fchmodat, zero chmod outside parent dir, zero leftover .tmp files on error. */
bool AtomicWriteFlickerHzFile(const char *path, const char *data, size_t len, uint32_t seq) noexcept
{
    if (path == nullptr || data == nullptr || len == 0U || len > kFlickerMaxPayloadBytes) {
        return false;
    }
    const size_t plen = ::strlen(path);
    if (plen < 2U || plen >= 256U || path[0] != '/' || path[plen - 1U] == '/') {
        return false;
    }
    const char *slash = ::strrchr(path, '/');
    if (slash == nullptr || slash == path) {
        return false;
    }
    const size_t dlen = static_cast<size_t>(slash - path);
    const char *base = slash + 1;
    const size_t blen = ::strlen(base);
    if (blen == 0U || blen > 64U ||
        std::strcmp(base, ".") == 0 || std::strcmp(base, "..") == 0) {
        return false;
    }
    char dir_path[256] {};
    if (dlen >= sizeof(dir_path)) {
        return false;
    }
    std::memcpy(dir_path, path, dlen);
    dir_path[dlen] = '\0';
    if (std::strstr(dir_path, "/../") != nullptr ||
        (dlen >= 3U && std::strcmp(dir_path + dlen - 3U, "/..") == 0)) {
        return false;
    }

    int dirfd = ::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0 && errno == ENOENT) {
        if (EnsureParentDirs(path) == 0) {
            dirfd = ::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
    }
    if (dirfd < 0) {
        return false;
    }

    struct stat dst_st {};
    if (::fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(dst_st.st_mode)) {
            ::close(dirfd);
            return false; /* refuse symlinks, directories, FIFOs, devices */
        }
    } else if (errno != ENOENT) {
        ::close(dirfd);
        return false;
    }

    char tmp_name[128] {};
    const int tn = std::snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%u",
                                 base, static_cast<int>(::getpid()), seq);
    if (tn <= 0 || static_cast<size_t>(tn) >= sizeof(tmp_name)) {
        ::close(dirfd);
        return false;
    }

    int tfd = ::openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd < 0) {
        ::close(dirfd);
        return false;
    }

    size_t off = 0U;
    bool write_ok = true;
    while (off < len) {
        ssize_t wr = ::write(tfd, data + off, len - off);
        if (wr > 0) {
            off += static_cast<size_t>(wr);
        } else if (wr < 0 && errno == EINTR) {
            continue;
        } else {
            write_ok = false;
            break;
        }
    }
    struct stat tst {};
    const bool have_tst = (write_ok && off == len && ::fstat(tfd, &tst) == 0);
    const int close_rc = ::close(tfd);
    if (!write_ok || off != len || close_rc != 0) {
        (void)::unlinkat(dirfd, tmp_name, 0);
        ::close(dirfd);
        return false;
    }

    /* Guarantee 0644 even under restrictive umask (e.g. 0077) strictly on the in-directory temp
     * file after dev/ino/S_ISREG verification; zero fchmod/fchmodat, zero chmod outside dir_path. */
    if (!have_tst || !S_ISREG(tst.st_mode)) {
        (void)::unlinkat(dirfd, tmp_name, 0);
        ::close(dirfd);
        return false;
    }
    if ((tst.st_mode & 0777) != 0644) {
        char full_tmp[392] {};
        const int fn = std::snprintf(full_tmp, sizeof(full_tmp), "%s/%s", dir_path, tmp_name);
        if (fn <= 0 || static_cast<size_t>(fn) >= sizeof(full_tmp)) {
            (void)::unlinkat(dirfd, tmp_name, 0);
            ::close(dirfd);
            return false;
        }
        struct stat lst {};
        struct stat lst2 {};
        if (::lstat(full_tmp, &lst) != 0 || !S_ISREG(lst.st_mode) ||
            lst.st_dev != tst.st_dev || lst.st_ino != tst.st_ino ||
            ::chmod(full_tmp, 0644) != 0 ||
            ::fstatat(dirfd, tmp_name, &lst2, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(lst2.st_mode) ||
            lst2.st_dev != tst.st_dev || lst2.st_ino != tst.st_ino ||
            (lst2.st_mode & 0777) != 0644) {
            (void)::unlinkat(dirfd, tmp_name, 0);
            ::close(dirfd);
            return false;
        }
    }

    /* Re-verify destination is not a symlink or non-regular file before renameat */
    if (::fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)::unlinkat(dirfd, tmp_name, 0);
        ::close(dirfd);
        return false;
    }

    if (::renameat(dirfd, tmp_name, dirfd, base) != 0) {
        (void)::unlinkat(dirfd, tmp_name, 0);
        ::close(dirfd);
        return false;
    }
    ::close(dirfd);
    return true;
}

/*
 * b000030 Track-2 (D5): Pure-value ambient CCT clamp/smoothing [2500..8500] K and
 * symlink-safe atomic writer for Sidecar ambient_cct.state (zero new SELinux AVCs).
 */
uint32_t ClampAndSmoothAmbientCctK(float raw_cct_k, bool has_prev, uint32_t prev_k) noexcept
{
    if (!IsFiniteFloat(raw_cct_k) || raw_cct_k < 1000.0f || raw_cct_k > 25000.0f) {
        return 0U; /* Fail-Closed: reject non-finite or physically impossible sample */
    }
    float clamped = raw_cct_k;
    if (clamped < static_cast<float>(kAmbientCctMinK)) {
        clamped = static_cast<float>(kAmbientCctMinK);
    } else if (clamped > static_cast<float>(kAmbientCctMaxK)) {
        clamped = static_cast<float>(kAmbientCctMaxK);
    }
    const uint32_t target = static_cast<uint32_t>(clamped + 0.5f);
    if (!has_prev || prev_k < kAmbientCctMinK || prev_k > kAmbientCctMaxK) {
        return target;
    }
    const int32_t diff = static_cast<int32_t>(target) - static_cast<int32_t>(prev_k);
    const int32_t abs_diff = (diff >= 0) ? diff : -diff;
    if (abs_diff < 25) {
        return prev_k;
    }
    int32_t step = diff / 4;
    if (step == 0) {
        step = (diff > 0) ? 25 : -25;
    } else if (step > 0 && step < 25) {
        step = (abs_diff < 25) ? abs_diff : 25;
    } else if (step < 0 && step > -25) {
        step = (abs_diff < 25) ? -abs_diff : -25;
    }
    if (step > 250) {
        step = 250;
    } else if (step < -250) {
        step = -250;
    }
    int32_t next = static_cast<int32_t>(prev_k) + step;
    if (next < static_cast<int32_t>(kAmbientCctMinK)) {
        next = static_cast<int32_t>(kAmbientCctMinK);
    } else if (next > static_cast<int32_t>(kAmbientCctMaxK)) {
        next = static_cast<int32_t>(kAmbientCctMaxK);
    }
    return static_cast<uint32_t>(next);
}

size_t FormatAmbientCctStatePayload(uint32_t cct_k, uint32_t lux, uint64_t ts_ns,
                                    char out[kAmbientCctMaxPayloadBytes]) noexcept
{
    if (out == nullptr) {
        return 0U;
    }
    out[0] = '\0';
    if (cct_k < kAmbientCctMinK || cct_k > kAmbientCctMaxK) {
        return 0U;
    }
    const int n = std::snprintf(out, kAmbientCctMaxPayloadBytes,
                                "valid=1\ncct_kelvin=%u\nlux=%u\ntimestamp_ns=%llu\n",
                                static_cast<unsigned>(cct_k),
                                static_cast<unsigned>(lux),
                                static_cast<unsigned long long>(ts_ns));
    if (n > 0 && static_cast<size_t>(n) < kAmbientCctMaxPayloadBytes) {
        return static_cast<size_t>(n);
    }
    out[0] = '\0';
    return 0U;
}

bool ReadTruetonePolicyFile(const char *path, bool *out_found) noexcept
{
    if (out_found != nullptr) {
        *out_found = false;
    }
    if (path == nullptr || path[0] != '/' || std::strstr(path, "..") != nullptr) {
        return false;
    }
    int fd = ::open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 2048) {
        ::close(fd);
        return false;
    }
    char buf[2049] {};
    const ssize_t n = ::read(fd, buf, static_cast<size_t>(st.st_size));
    ::close(fd);
    if (n <= 0) {
        return false;
    }
    buf[n] = '\0';
    if (out_found != nullptr) {
        *out_found = true;
    }
    char *line = buf;
    while (line != nullptr && *line != '\0') {
        char *nl = std::strchr(line, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        while (*line == ' ' || *line == '\t') {
            ++line;
        }
        if (std::strncmp(line, "truetone_enable=", 16U) == 0) {
            const char *v = line + 16U;
            while (*v == ' ' || *v == '\t') {
                ++v;
            }
            return (*v == '1');
        }
        line = (nl != nullptr) ? (nl + 1) : nullptr;
    }
    return false;
}

bool AtomicWriteAmbientCctFile(const char *path, const char *data, size_t len, uint32_t seq) noexcept
{
    if (path == nullptr || data == nullptr || len == 0U || len >= kAmbientCctMaxPayloadBytes) {
        return false;
    }
    const size_t plen = ::strlen(path);
    if (plen < 2U || plen >= 256U || path[0] != '/' || path[plen - 1U] == '/') {
        return false;
    }
    const char *slash = ::strrchr(path, '/');
    if (slash == nullptr || slash == path) {
        return false;
    }
    const size_t dlen = static_cast<size_t>(slash - path);
    const char *base = slash + 1;
    const size_t blen = ::strlen(base);
    if (blen == 0U || blen > 64U ||
        std::strcmp(base, ".") == 0 || std::strcmp(base, "..") == 0) {
        return false;
    }
    char dir_path[256] {};
    if (dlen >= sizeof(dir_path)) {
        return false;
    }
    std::memcpy(dir_path, path, dlen);
    dir_path[dlen] = '\0';
    if (std::strstr(dir_path, "/../") != nullptr ||
        (dlen >= 3U && std::strcmp(dir_path + dlen - 3U, "/..") == 0)) {
        return false;
    }

    int dirfd = ::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return false;
    }
    struct stat dst_st {};
    if (::fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(dst_st.st_mode)) {
            ::close(dirfd);
            return false;
        }
    } else if (errno != ENOENT) {
        ::close(dirfd);
        return false;
    }

    char tmp_name[128] {};
    const int tn = std::snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%u",
                                 base, static_cast<int>(::getpid()), seq);
    if (tn <= 0 || static_cast<size_t>(tn) >= sizeof(tmp_name)) {
        ::close(dirfd);
        return false;
    }
    int tfd = ::openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd < 0) {
        ::close(dirfd);
        return false;
    }
    size_t off = 0U;
    bool write_ok = true;
    while (off < len) {
        const ssize_t wr = ::write(tfd, data + off, len - off);
        if (wr > 0) {
            off += static_cast<size_t>(wr);
        } else if (wr < 0 && errno == EINTR) {
            continue;
        } else {
            write_ok = false;
            break;
        }
    }
    const int close_rc = ::close(tfd);
    if (!write_ok || off != len || close_rc != 0) {
        (void)::unlinkat(dirfd, tmp_name, 0);
        ::close(dirfd);
        return false;
    }
    if (::fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)::unlinkat(dirfd, tmp_name, 0);
        ::close(dirfd);
        return false;
    }
    const bool ok = (::renameat(dirfd, tmp_name, dirfd, base) == 0);
    if (!ok) {
        (void)::unlinkat(dirfd, tmp_name, 0);
    }
    ::close(dirfd);
    return ok;
}

/* Callable vtable helpers for std::__1::function */
HidlSensorListCallable *CallableClone0(HidlSensorListCallable *self) noexcept { return self; }
void CallableClone1(HidlSensorListCallable *, HidlSensorListCallable *) noexcept {}
void CallableNoop(HidlSensorListCallable *) noexcept {}

void CallableInvokeSensorsList(HidlSensorListCallable *self, const HidlVecAbi<SensorInfo2_1Abi> *vec) noexcept
{
    if (self == nullptr || vec == nullptr || vec->mBuffer == nullptr || vec->mSize == 0U ||
        self->out_sensors == nullptr || self->string_arena == nullptr) {
        return;
    }
    self->out_sensors->reserve(vec->mSize);
    for (uint32_t i = 0; i < vec->mSize; ++i) {
        SensorInfo2_1Abi copy = vec->mBuffer[i];
        auto stash_str = [&](HidlStringAbi &s) -> uint32_t {
            uint32_t off = static_cast<uint32_t>(self->string_arena->size());
            const char *src = (s.mBuffer != nullptr) ? s.mBuffer : "";
            size_t len = ::strlen(src);
            self->string_arena->insert(self->string_arena->end(), src, src + len + 1U);
            return off;
        };
        uint32_t n_off = stash_str(copy.name);
        uint32_t v_off = stash_str(copy.vendor);
        uint32_t t_off = stash_str(copy.typeAsString);
        uint32_t p_off = stash_str(copy.requiredPermission);
        copy.name.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(n_off));
        copy.vendor.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(v_off));
        copy.typeAsString.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(t_off));
        copy.requiredPermission.mBuffer = reinterpret_cast<const char *>(static_cast<uintptr_t>(p_off));
        copy.name.mOwnsBuffer = false;
        copy.vendor.mOwnsBuffer = false;
        copy.typeAsString.mOwnsBuffer = false;
        copy.requiredPermission.mOwnsBuffer = false;
        self->out_sensors->push_back(copy);
    }
}

void *g_callable_vtable[8] = {
    reinterpret_cast<void *>(&CallableClone0),
    reinterpret_cast<void *>(&CallableClone1),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableNoop),
    reinterpret_cast<void *>(&CallableInvokeSensorsList),
    reinterpret_cast<void *>(&CallableNoop),
};

class SensorBridgeServer {
public:
#if defined(DIJUN_HOST_TEST)
    int32_t TestFlickerHandle() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.flicker_handle; }
    int32_t TestBackCctHandle() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.back_cct_handle; }
    int32_t TestBackCctType() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.back_cct_type; }
    uint32_t TestFlickerWriteSeq() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.write_seq; }
    uint32_t TestFlickerCommittedSeq() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.last_committed_seq; }
    uint32_t TestFlickerCommittedHz() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.committed_hz; }
    uint32_t TestFlickerLastCctK() noexcept { std::lock_guard<std::mutex> lk(mu_); return flicker_.last_cct_k; }
    void TestSetFlickerHandle(int32_t h) noexcept { std::lock_guard<std::mutex> lk(mu_); flicker_.flicker_handle = h; }
    void TestResetFlickerCaches() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        backtap_.screen_cache_mono_ns = 0LL;
        flicker_.cam_cache_mono_ns = 0LL;
    }
    void TestSetSensorEnabled(int32_t sensor_id, bool en) noexcept {
        {
            std::lock_guard<std::mutex> lk(mu_);
            RuntimeSensor *rs = FindSensorLocked(sensor_id);
            if (rs != nullptr) rs->enabled = en;
        }
        NotifySim();
    }
    bool TestBaroBgActive() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return als_aux_.baro_bg_active;
    }
    bool TestBaroBgNeedDeact() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return als_aux_.baro_bg_need_deact;
    }
    int64_t TestBaroExportMonoNs() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return als_aux_.baro_export_mono_ns;
    }
    void TestSetBaroSubHal(bool has_subhal, int32_t handle) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        RuntimeSensor *rs = FindSensorLocked(DIJUN_OHOS_SENSOR_BAROMETER);
        if (rs != nullptr) {
            rs->has_subhal = has_subhal;
            rs->subhal_handle = handle;
        }
    }
    void TestResetBaroState() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        als_aux_.baro_export_mono_ns = 0LL;
        als_aux_.baro_export_last_hpa = 0.0f;
        als_aux_.baro_bg_active = false;
        als_aux_.baro_bg_need_deact = false;
        als_aux_.baro_bg_start_mono_ns = 0LL;
        als_aux_.baro_bg_last_poll_mono_ns = 0LL;
    }
    void TestWriteBaroAltSnapshot(float hpa, int64_t mono_now, bool force) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        WriteBaroAltSnapshotLocked(hpa, mono_now, force);
    }
    bool TestPackBaroSample(float hpa, float temp_c, int64_t mono_now,
                            struct dijun_sensor_event_wire *out) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        RuntimeSensor *rs = FindSensorLocked(DIJUN_OHOS_SENSOR_BAROMETER);
        if (rs == nullptr || out == nullptr) return false;
        Event2_1Abi hev {};
        hev.timestamp = mono_now;
        hev.sensorType = 6;
        hev.sensorHandle = rs->subhal_handle;
        float vals[2] = { hpa, temp_c };
        std::memcpy(hev.payload, vals, sizeof(vals));
        return PackSubHalEventLocked(rs, hev, mono_now, mono_now, out);
    }
    void TestSyncBaroBgSnapshot() noexcept {
        SyncBaroBgSnapshot();
    }
    void TestSetProxNear(bool near) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        als_aux_.prox_near = near;
    }
    void TestRewindLastWriteMonoNs(int64_t delta_ns) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        flicker_.last_write_mono_ns -= delta_ns;
    }
    void TestResetBackTapConfigCache() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        backtap_.conf_cache_mono_ns = 0LL;
        backtap_.screen_cache_mono_ns = 0LL;
    }
    bool TestBackTapActionEnabled() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return backtap_.action_enabled;
    }
    uint64_t TestSimLoopIterations() const noexcept {
        return sim_loop_iters_.load(std::memory_order_acquire);
    }
    uint64_t TestSimIdleWaits() const noexcept {
        return sim_idle_waits_.load(std::memory_order_acquire);
    }
    int TestComputeRunLoopPollMs() noexcept {
        const int64_t mono_poll = NowNs(CLOCK_MONOTONIC);
        std::lock_guard<std::mutex> lk(mu_);
        return ComputeRunLoopPollMsLocked(mono_poll);
    }
    void TestSetAmbientCctHandles(int32_t front_cct_h, int32_t back_cct_h) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        als_aux_.cct_handle = front_cct_h;
        flicker_.back_cct_handle = back_cct_h;
        RuntimeSensor *col = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
        if (col != nullptr && front_cct_h >= 0) {
            col->has_subhal = true;
            col->subhal_handle = front_cct_h;
        }
    }
    void TestResetAmbientCctPolicyCache() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        ambient_cct_.policy_cache_mono_ns = 0LL;
        backtap_.screen_cache_mono_ns = 0LL;
    }
    void TestRewindAmbientCctWriteNs(int64_t delta_ns) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        ambient_cct_.last_write_mono_ns -= delta_ns;
    }
    void TestSyncAmbientCctSubscription() noexcept { SyncAmbientCctSubscription(); }
    bool TestAmbientCctFrontActivated() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return ambient_cct_.front_cct_activated;
    }
    bool TestAmbientCctBackActivated() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return ambient_cct_.back_cct_activated;
    }
    uint32_t TestAmbientCctLastWrittenK() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return ambient_cct_.last_written_cct_k;
    }
    bool TestAmbientCctHasCommittedWrite() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return ambient_cct_.has_committed_write;
    }
    bool TestIsHandleStillNeeded(int32_t h) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return IsHandleStillNeededLocked(h);
    }
    void TestFeedSubHalEvent(const Event2_1Abi &ev) noexcept {
        Event2_1Abi arr[1] { ev };
        Libcxx1VectorSpan span { arr, arr + 1, arr + 1 };
        HandleSubHalEvents(&span);
    }
#endif
    explicit SensorBridgeServer(const BridgeConfig &cfg) noexcept
        : cfg_(cfg),
          listen_fd_(-1),
          wake_efd_(-1),
          subhal_dl_(nullptr),
          subhal_fn_(nullptr),
          subhal_iface_(nullptr),
          cb_obj_(nullptr),
          active_backend_(DIJUN_SENSOR_BACKEND_SIM),
          sim_running_(false)
    {
        InitCatalog();
    }

    ~SensorBridgeServer()
    {
        Shutdown();
    }

    static int ProbeSubHalOnceStatic(const char *subhal_path) noexcept
    {
        BridgeConfig pcfg {};
        if (subhal_path != nullptr && subhal_path[0] != '\0') {
            pcfg.subhal_path = subhal_path;
        }
        pcfg.quiet = true;
        /* Heap-allocate and _exit() directly without running ~SensorBridgeServer() -> TeardownSubHal(),
         * preventing child hang inside init_fn(iface, &null_cb) after XRING SensorHub enumeration. */
        SensorBridgeServer *probe = new (std::nothrow) SensorBridgeServer(pcfg);
        if (probe == nullptr) {
            ::_exit(3);
        }
        probe->in_probe_child_ = true;
        const bool ok = probe->TryLoadXringSubHal();
        ::_exit(ok ? 0 : 2);
    }

    static bool IsAsyncSubHalInitForcedEnv() noexcept
    {
        const char *env = ::getenv("DIJUN_SENSOR_ASYNC_INIT");
        return env != nullptr && env[0] == '1';
    }

    bool Init() noexcept
    {
        RotateBridgeDiagLogIfCapped();
        BridgeDiagLog("bridge-build=%s pid=%d uid=%u sock=%s req_backend=%d catalog=%zu",
                      kBridgeBuildTag, static_cast<int>(::getpid()),
                      static_cast<unsigned>(::getuid()), cfg_.sock_path,
                      cfg_.requested_backend, kSensorCount);

        stop_requested_.store(false, std::memory_order_release);
        wake_efd_ = ::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_efd_ < 0) {
            return false;
        }
        g_sig_wake_efd.store(wake_efd_, std::memory_order_release);
        loader_wake_efd_ = ::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        if (loader_wake_efd_ < 0) {
            return false;
        }

        /* Bind and listen on sensor.v1 FIRST so sensor_host connects immediately at 0ms latency
         * even while XRING xr_sensor_hal.so spends ~8..14s enumerating SensorHub channels! */
        (void)EnsureParentDirs(cfg_.sock_path);
        struct sockaddr_un addr {};
        size_t slen = ::strlen(cfg_.sock_path);
        if (slen == 0U || slen >= sizeof(addr.sun_path)) {
            return false;
        }
        (void)::unlink(cfg_.sock_path);

        listen_fd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (listen_fd_ < 0) {
            return false;
        }
        addr.sun_family = AF_UNIX;
        ::memcpy(addr.sun_path, cfg_.sock_path, slen + 1U);
        if (::bind(listen_fd_, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
            return false;
        }
        (void)::chmod(cfg_.sock_path, 0666);
        if (::listen(listen_fd_, 16) != 0) {
            return false;
        }

        const bool is_default_hal = (std::strcmp(cfg_.subhal_path, kDefaultSubHalPath) == 0);
        const bool defer_to_async_loader = (cfg_.requested_backend != 1) &&
                                           (is_default_hal || IsAsyncSubHalInitForcedEnv());

        if (cfg_.requested_backend != 1 && !defer_to_async_loader) {
            if (TryLoadXringSubHal()) {
                active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
                subhal_reprobe_pending_.store(false, std::memory_order_release);
            } else {
                if (cfg_.requested_backend == 2 && !cfg_.quiet) {
                    std::fprintf(stderr, "[sensor-bridge] subhal requested but unavailable at startup, scheduling background reprobe\n");
                }
                active_backend_.store(DIJUN_SENSOR_BACKEND_SIM, std::memory_order_release);
                ScheduleNextSubHalReprobe(NowNs(CLOCK_MONOTONIC));
            }
        } else if (defer_to_async_loader) {
            active_backend_.store(DIJUN_SENSOR_BACKEND_SIM, std::memory_order_release);
            subhal_reprobe_pending_.store(true, std::memory_order_release);
            next_subhal_reprobe_mono_ns_ = 0LL; /* fire immediately in background loader thread */
        }

        if (::pthread_create(&sim_tid_, nullptr, &SensorBridgeServer::SimThreadEntry, this) != 0) {
            return false;
        }
        sim_running_ = true;

        if (cfg_.requested_backend != 1 &&
            active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            if (::pthread_create(&loader_tid_, nullptr, &SensorBridgeServer::SubHalLoaderEntry, this) == 0) {
                loader_running_ = true;
            }
        }

        /* Pre-register virtual uinput device at startup ONLY if user explicitly enabled BackTap */
        if (active_backend_.load(std::memory_order_acquire) == DIJUN_SENSOR_BACKEND_SUBHAL) {
            bool bt_enabled = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                RefreshBackTapConfigLocked(NowNs(CLOCK_MONOTONIC));
                bt_enabled = backtap_.action_enabled;
            }
            if (bt_enabled) {
                std::lock_guard<std::mutex> ulk(uinput_mu_);
                int ufd = EnsureBackTapUinput();
                BridgeDiagLog("backtap-uinput-prereg fd=%d real=%d", ufd, backtap_uinput_is_real_ ? 1 : 0);
            }
        }

        if (cfg_.ready_file != nullptr && cfg_.ready_file[0] != '\0') {
            int rfd = ::open(cfg_.ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (rfd >= 0) {
                const char ok[] = "READY\n";
                (void)::write(rfd, ok, sizeof(ok) - 1U);
                ::close(rfd);
            }
        }
        const uint32_t cur_backend = active_backend_.load(std::memory_order_acquire);
        BridgeDiagLog("listening sock=%s active_backend=%u async_loader=%d",
                      cfg_.sock_path, cur_backend, loader_running_ ? 1 : 0);
        if (!cfg_.quiet) {
            std::fprintf(stderr, "[sensor-bridge] listening on %s backend=%u sensors=%zu build=%s\n",
                         cfg_.sock_path, cur_backend, kSensorCount, kBridgeBuildTag);
        }
        return true;
    }

    bool IsStopping() const noexcept
    {
        return stop_requested_.load(std::memory_order_acquire) ||
               g_sig_stop.load(std::memory_order_acquire);
    }

    void NotifyScreenStateChanged() noexcept
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            backtap_.screen_cache_mono_ns = 0LL;
        }
        WakeMainLoop();
    }

    void WakeMainLoop() noexcept
    {
        if (wake_efd_ >= 0) {
            uint64_t one = 1U;
            (void)::write(wake_efd_, &one, sizeof(one));
        }
    }

    int ComputeRunLoopPollMsLocked(int64_t mono_poll, bool *out_screen_on = nullptr) noexcept
    {
        const bool screen_on = IsScreenOnCachedLocked(mono_poll);
        if (out_screen_on != nullptr) {
            *out_screen_on = screen_on;
        }
        const int base_idle_ms = screen_on ? kRunLoopPollScreenOnMs : kRunLoopPollScreenOffMs;
        const RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
        const bool als_enabled = (als_rt != nullptr && als_rt->enabled);
        int64_t primary_age_ns = -1LL;
        bool has_active_primary = false;
        if (screen_on && als_enabled && als_aux_.fallback_enabled &&
            IsPrimaryAlsPosFreshLocked(mono_poll, kAlsPrimaryFreshNs + 200000000LL) &&
            SafeElapsedNs(mono_poll, als_aux_.primary_last_nonzero_mono_ns, &primary_age_ns) &&
            primary_age_ns <= (kAlsPrimaryFreshNs + 200000000LL)) {
            has_active_primary = true;
        }
        const bool in_crossfade_window =
            has_active_primary && (primary_age_ns >= kAlsPrimaryCrossfadeNs);
        const bool pending_smooth =
            screen_on &&
            ((als_enabled && als_aux_.fallback_enabled &&
              (als_aux_.smooth_pending || HasPendingAlsDebounceLocked(mono_poll))) ||
             (backtap_.tap_count >= 2U) ||
             backtap_.pending_cand.active ||
             in_crossfade_window);
        if (pending_smooth) {
            return 40;
        }
        if (!loader_running_ && subhal_reprobe_pending_.load(std::memory_order_acquire)) {
            const int64_t due_ns = next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire);
            if (due_ns > 0LL && mono_poll > 0LL && due_ns > mono_poll) {
                int64_t rem_ms = (due_ns - mono_poll + 999999LL) / 1000000LL;
                if (rem_ms < 50LL) {
                    rem_ms = 50LL;
                }
                if (rem_ms > static_cast<int64_t>(base_idle_ms)) {
                    rem_ms = static_cast<int64_t>(base_idle_ms);
                }
                return static_cast<int>(rem_ms);
            }
            return 50;
        }
        int base_ms = base_idle_ms;
        if (has_active_primary && primary_age_ns < kAlsPrimaryCrossfadeNs) {
            bool any_aux = false;
            for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                if (IsAuxChannelFreshLocked(als_aux_.channels[i], mono_poll, kAlsAuxFreshNs)) {
                    any_aux = true;
                    break;
                }
            }
            if (any_aux) {
                const int64_t rem_ms = ((kAlsPrimaryCrossfadeNs - primary_age_ns) / 1000000LL) + 20LL;
                if (rem_ms > 40LL && rem_ms < static_cast<int64_t>(base_ms)) {
                    base_ms = static_cast<int>(rem_ms);
                }
            }
        }
        return base_ms;
    }

    int RunLoop() noexcept
    {
        std::vector<struct pollfd> pfds;
        pfds.reserve(2U + kMaxClients);
        bool have_prev_screen = false;
        bool prev_screen_on = true;

        while (!IsStopping()) {
            if (!loader_running_) {
                TryRecoverSubHalIfNeeded();
            }
            pfds.clear();
            pfds.push_back({wake_efd_, POLLIN, 0});
            pfds.push_back({listen_fd_, POLLIN, 0});

            int poll_ms = kRunLoopPollScreenOnMs;
            bool screen_on = true;
            {
                const int64_t mono_poll = NowNs(CLOCK_MONOTONIC);
                std::lock_guard<std::mutex> lk(mu_);
                poll_ms = ComputeRunLoopPollMsLocked(mono_poll, &screen_on);
                runloop_screen_on_ = screen_on;
                runloop_screen_known_ = true;
                for (const auto &c : clients_) {
                    pfds.push_back({c.fd, POLLIN | POLLHUP | POLLERR, 0});
                }
            }
            if (have_prev_screen && screen_on != prev_screen_on) {
                SyncScreenStateDependentSubHal(screen_on);
                if (screen_on) {
                    ClampReprobeDeadlineForScreenOn(NowNs(CLOCK_MONOTONIC));
                    if (loader_wake_efd_ >= 0) {
                        uint64_t one = 1U;
                        (void)::write(loader_wake_efd_, &one, sizeof(one));
                    }
                }
                WakeSim();
            }
            prev_screen_on = screen_on;
            have_prev_screen = true;

            int prc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), poll_ms);
            if (prc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (prc > 0) {
                if ((pfds[0].revents & POLLIN) != 0) {
                    uint64_t v = 0U;
                    (void)::read(wake_efd_, &v, sizeof(v));
                    if (IsStopping()) {
                        break;
                    }
                }
                if ((pfds[1].revents & POLLIN) != 0) {
                    AcceptPending();
                }
                for (size_t i = 2U; i < pfds.size(); ++i) {
                    if (pfds[i].revents != 0) {
                        HandleClientIo(pfds[i].fd, pfds[i].revents);
                    }
                }
            }
            if (IsStopping()) {
                break;
            }
            FlushPendingSmoothAls();
            FlushPendingBackTap();
            SyncScreenStateDependentSubHal(QueryEffectiveScreenOn());
        }
        NotifySim();
        return 0;
    }

    void RequestStop() noexcept
    {
        stop_requested_.store(true, std::memory_order_release);
        NotifySim();
        WakeMainLoop();
        if (loader_wake_efd_ >= 0) {
            uint64_t one = 1U;
            (void)::write(loader_wake_efd_, &one, sizeof(one));
        }
    }

    void Shutdown() noexcept
    {
        RequestStop();
        if (loader_running_) {
            (void)::pthread_join(loader_tid_, nullptr);
            loader_running_ = false;
        }
        StopAudioRotationWorker();
        if (sim_running_) {
            (void)::pthread_join(sim_tid_, nullptr);
            sim_running_ = false;
        }
        CloseBackTapUinput();
        TeardownSubHal();
        {
            std::lock_guard<std::mutex> lk(mu_);
            UnmapAlsCwbRoiLocked();
            for (auto &c : clients_) {
                if (c.fd >= 0) {
                    ::close(c.fd);
                    c.fd = -1;
                }
            }
            clients_.clear();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            (void)::unlink(cfg_.sock_path);
        }
        if (loader_wake_efd_ >= 0) {
            ::close(loader_wake_efd_);
            loader_wake_efd_ = -1;
        }
        if (wake_efd_ >= 0) {
            int expected = wake_efd_;
            (void)g_sig_wake_efd.compare_exchange_strong(expected, -1, std::memory_order_acq_rel);
            ::close(wake_efd_);
            wake_efd_ = -1;
        }
    }

    /* Invoked asynchronously by SensorsHwSubHal / IHalProxyCallback::postEvents */
    void HandleSubHalEvents(const Libcxx1VectorSpan *events_vec) noexcept
    {
        if (events_vec == nullptr || events_vec->begin == nullptr || events_vec->end == nullptr) {
            return;
        }
        if (events_vec->end < events_vec->begin) {
            return;
        }
        const ptrdiff_t count = events_vec->end - events_vec->begin;
        if (count <= 0 || count > 1024) {
            return;
        }

        std::vector<struct dijun_sensor_event_wire> out_frames;
        out_frames.reserve(static_cast<size_t>(count));
        std::vector<struct dijun_sensor_event_wire> out_internal_prox_frames;
        std::vector<Event2_1Abi> deferred_pickups;
        std::vector<struct dijun_pickup_event_wire> out_pickups;
        const int64_t fallback_ts = NowNs(CLOCK_BOOTTIME);
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        int64_t latest_imu_ts = 0LL;
        PendingFlickerWrite pending_flk {};
        PendingAmbientCctWrite pending_cct {};
        bool baro_bg_done = false;
        bool pickup_need_wake_main = false;

        {
            std::lock_guard<std::mutex> lk(mu_);
            for (ptrdiff_t i = 0; i < count; ++i) {
                const Event2_1Abi &hev = events_vec->begin[i];
                /* Filter Android SENSOR_TYPE_META_DATA (FLUSH_COMPLETE) before handle lookup */
                if (hev.sensorType == 0) {
                    continue;
                }
                const int64_t sample_ts = (hev.timestamp > 0LL) ? hev.timestamp : fallback_ts;

                if (pickup_.available && pickup_.handle >= 0 && hev.sensorHandle == pickup_.handle) {
                    /* Defer pickup evaluation until after all non-pickup events (especially Wakeup
                     * Proximity h=29) in the same SubHAL batch have updated als_aux_.prox_near. */
                    deferred_pickups.push_back(hev);
                    continue;
                }

                if ((flicker_.flicker_handle >= 0 && hev.sensorHandle == flicker_.flicker_handle) ||
                    hev.sensorType == kXrTypeFlicker) {
                    if (flicker_.flicker_activated && IsScreenOnCachedLocked(mono_now) && !als_aux_.prox_near) {
                        HandleFlickerEventLocked(hev, mono_now, &pending_flk);
                    }
                    continue;
                }
                if ((flicker_.back_cct_handle >= 0 && hev.sensorHandle == flicker_.back_cct_handle) ||
                    hev.sensorType == kXrTypeBackCct || hev.sensorType == kXrTypeBackCctStrm) {
                    if ((flicker_.back_cct_activated || ambient_cct_.back_cct_activated) &&
                        IsScreenOnCachedLocked(mono_now) && !als_aux_.prox_near) {
                        const uint32_t cct_k = ExtractBackCctKelvinFromPayload(hev.payload);
                        if (cct_k >= 1000U && cct_k <= 25000U) {
                            flicker_.last_cct_k = cct_k;
                            flicker_.last_cct_mono_ns = mono_now;
                            if (ambient_cct_.back_cct_activated && !ambient_cct_.front_cct_activated) {
                                const uint32_t cur_lux =
                                    (als_aux_.persistent_front_valid && als_aux_.persistent_front_lux >= 0.0f)
                                        ? static_cast<uint32_t>(als_aux_.persistent_front_lux + 0.5f)
                                        : 0U;
                                RecordAmbientCctSampleLocked(static_cast<float>(cct_k), cur_lux,
                                                             static_cast<uint64_t>(sample_ts),
                                                             mono_now, &pending_cct);
                            }
                        }
                    }
                    continue;
                }

                RuntimeSensor *rt = FindSensorBySubHalHandleLocked(hev.sensorHandle);
                if (rt == nullptr) {
                    AlsAuxChannel *aux = FindAuxChannelByEventLocked(hev.sensorHandle, hev.sensorType);
                    if (aux != nullptr) {
                        float aux_lux = 0.0f;
                        std::memcpy(&aux_lux, hev.payload, sizeof(aux_lux));
                        if (!IsFiniteFloat(aux_lux) || aux_lux < 0.0f) {
                            aux->has_sample = false;
                            aux->sample_state = AlsSampleState::kInvalid;
                            aux->sample_gen = als_aux_.enable_gen;
                            aux->last_lux = 0.0f;
                            aux->last_mono_ns = mono_now;
                            aux->last_event_ts_ns = hev.timestamp;
                            if (aux->android_type == kXrTypeBackLight ||
                                aux->android_type == kXrTypeBackLightStrm) {
                                const size_t other_slot = (aux->android_type == kXrTypeBackLight)
                                                              ? kAuxSlotBackLightStrm
                                                              : kAuxSlotBackLight;
                                if (!IsAuxChannelFreshLocked(als_aux_.channels[other_slot],
                                                             mono_now, kDualAlsBackMaxHoldNs)) {
                                    als_aux_.has_back_lux = false;
                                    als_aux_.last_back_lux = 0.0f;
                                    als_aux_.last_back_mono_ns = 0LL;
                                }
                            }
                            if (aux->android_type == kXrTypeLightBoled) {
                                als_aux_.boled_hist_count = 0U;
                                als_aux_.boled_hist_head = 0U;
                                als_aux_.boled_last_recorded_mono_ns = 0LL;
                                als_aux_.boled_last_recorded_raw = -1.0f;
                                ResetBoledIndoorFullLocked();
                                als_aux_.boled_boost_latched = false;
                                als_aux_.boled_boost_cand_mono_ns = 0LL;
                                als_aux_.boled_4ch_valid = false;
                                als_aux_.boled_4ch_lux = 0.0f;
                            }
                        } else {
                            aux->has_sample = true;
                            aux->sample_state =
                                (aux_lux >= 0.01f) ? AlsSampleState::kValidPos : AlsSampleState::kValidZero;
                            aux->sample_gen = als_aux_.enable_gen;
                            aux->last_lux = aux_lux;
                            aux->last_mono_ns = mono_now;
                            aux->last_event_ts_ns = hev.timestamp;
                            als_aux_.sim_aux_exhausted = false;
                            if (aux->android_type == kXrTypeLightStrm) {
                                NoteFrontCalibSampleLocked(aux_lux, mono_now, false);
                            }
                            if (aux->android_type == kXrTypeBackLight ||
                                aux->android_type == kXrTypeBackLightStrm) {
                                als_aux_.last_back_lux = aux_lux;
                                als_aux_.has_back_lux = true;
                                als_aux_.last_back_mono_ns = mono_now;
                            }
                            if (aux->android_type == kXrTypeLightBoled) {
                                (void)ReadPanelDcModeLocked(mono_now);
                                RecordBoledRawSampleLocked(aux_lux, mono_now);
                                UpdateBoledBaselineLocked(aux_lux, mono_now);
                                if (aux_lux >= kBoledUnconfirmedSpikeRaw) {
                                    BridgeWarnLog(5000U, "als-boled-spike raw=%.1f h=%d", aux_lux, hev.sensorHandle);
                                }
                                if (IsAls4ChMatrixEnabled()) {
                                    float crgb[4] {};
                                    std::memcpy(crgb, hev.payload, sizeof(crgb));
                                    float lux4 = 0.0f;
                                    if (ComputeTcs3720DualIrLux(crgb[0], crgb[1], crgb[2], crgb[3], false, &lux4)) {
                                        std::memcpy(als_aux_.boled_last_4ch, crgb, sizeof(crgb));
                                        als_aux_.boled_4ch_lux = lux4;
                                        als_aux_.boled_4ch_valid = true;
                                    } else {
                                        als_aux_.boled_4ch_valid = false;
                                        als_aux_.boled_4ch_lux = 0.0f;
                                    }
                                } else {
                                    als_aux_.boled_4ch_valid = false;
                                    als_aux_.boled_4ch_lux = 0.0f;
                                }
                            }
                            if (!aux->nonzero_logged && aux_lux >= 0.01f) {
                                aux->nonzero_logged = true;
                                if (aux->android_type == kXrTypeLightBoled) {
                                    float raw8[8] {};
                                    std::memcpy(raw8, hev.payload, sizeof(raw8));
                                    BridgeDiagLog("aux-als-sample name=%s type=%d h=%d lux=%.4f "
                                                  "d0=%.3f d1=%.3f d2=%.3f d3=%.3f d4=%.3f d5=%.3f d6=%.3f d7=%.3f",
                                                  aux->label, hev.sensorType, hev.sensorHandle, aux_lux,
                                                  raw8[0], raw8[1], raw8[2], raw8[3],
                                                  raw8[4], raw8[5], raw8[6], raw8[7]);
                                } else {
                                    BridgeDiagLog("aux-als-sample name=%s type=%d h=%d lux=%.4f",
                                                  aux->label, hev.sensorType, hev.sensorHandle, aux_lux);
                                }
                            }
                            struct dijun_sensor_event_wire prox_w {};
                            if (MaybeUpdateOpticalProximityLocked(hev.timestamp, fallback_ts, mono_now, &prox_w)) {
                                out_frames.push_back(prox_w);
                            }
                            struct dijun_sensor_event_wire fused_w {};
                            if (MaybeBuildAuxFusedAlsLocked(hev.timestamp, fallback_ts, mono_now, &fused_w)) {
                                out_frames.push_back(fused_w);
                            }
                            struct dijun_sensor_event_wire color_w {};
                            if (MaybeBuildCompanionColorLocked(hev.timestamp, fallback_ts, mono_now, &color_w)) {
                                out_frames.push_back(color_w);
                            }
                        }
                        continue;
                    }
                    int32_t mapped_id = MapAndroidTypeToOhosId(hev.sensorType, nullptr, nullptr);
                    if (mapped_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                        RuntimeSensor *als_primary = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
                        if (als_primary != nullptr && als_primary->has_subhal &&
                            als_primary->subhal_handle >= 0 &&
                            hev.sensorHandle != als_primary->subhal_handle) {
                            /* SENS-BUG-04: Never let a secondary/rear TYPE_LIGHT handle overwrite primary front ALS(5) */
                            float sec_lux = 0.0f;
                            std::memcpy(&sec_lux, hev.payload, sizeof(sec_lux));
                            if (IsFiniteFloat(sec_lux) && sec_lux >= 0.0f) {
                                als_aux_.last_back_lux = sec_lux;
                                als_aux_.has_back_lux = true;
                                als_aux_.last_back_mono_ns = mono_now;
                            }
                            continue;
                        }
                    }
                    if (mapped_id > 0) {
                        rt = FindSensorLocked(mapped_id);
                    }
                }
                if (rt == nullptr) {
                    if (als_aux_.cct_handle >= 0 && hev.sensorHandle == als_aux_.cct_handle) {
                        float cct_vals[2] {};
                        std::memcpy(cct_vals, hev.payload, sizeof(cct_vals));
                        float valid_cct = 0.0f;
                        if (IsFiniteFloat(cct_vals[0]) && cct_vals[0] >= 1000.0f && cct_vals[0] <= 25000.0f) {
                            valid_cct = cct_vals[0];
                        } else if (IsFiniteFloat(cct_vals[1]) && cct_vals[1] >= 1000.0f && cct_vals[1] <= 25000.0f) {
                            valid_cct = cct_vals[1];
                        }
                        if (valid_cct > 0.0f) {
                            als_aux_.last_cct_kelvin = valid_cct;
                            als_aux_.persistent_front_cct = valid_cct;
                            if ((ambient_cct_.front_cct_activated || ambient_cct_.policy_truetone_enabled) &&
                                IsScreenOnCachedLocked(mono_now) && !als_aux_.prox_near) {
                                const uint32_t cur_lux =
                                    (als_aux_.persistent_front_valid && als_aux_.persistent_front_lux >= 0.0f)
                                        ? static_cast<uint32_t>(als_aux_.persistent_front_lux + 0.5f)
                                        : 0U;
                                RecordAmbientCctSampleLocked(valid_cct, cur_lux,
                                                             static_cast<uint64_t>(sample_ts),
                                                             mono_now, &pending_cct);
                            }
                        }
                    }
                    continue;
                }

                /* Update cached CCT Kelvin ONLY (never treat TCS3720 Cct Kelvin/clear count as ALS lux!) */
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_COLOR) {
                    float cct_vals[2] {};
                    std::memcpy(cct_vals, hev.payload, sizeof(cct_vals));
                    if (!als_aux_.cct_raw_logged &&
                        ((IsFiniteFloat(cct_vals[0]) && cct_vals[0] > 0.0f) ||
                         (IsFiniteFloat(cct_vals[1]) && cct_vals[1] > 0.0f))) {
                        float raw8[8] {};
                        std::memcpy(raw8, hev.payload, sizeof(raw8));
                        als_aux_.cct_raw_logged = true;
                        BridgeDiagLog("cct-raw-sample h=%d type=%d d0=%.3f d1=%.3f d2=%.3f d3=%.3f "
                                      "d4=%.3f d5=%.3f d6=%.3f d7=%.3f",
                                      hev.sensorHandle, hev.sensorType,
                                      raw8[0], raw8[1], raw8[2], raw8[3],
                                      raw8[4], raw8[5], raw8[6], raw8[7]);
                    }
                    als_aux_.last_cct_lux_valid = false;
                    float valid_cct = 0.0f;
                    if (IsFiniteFloat(cct_vals[0]) && cct_vals[0] >= 1000.0f && cct_vals[0] <= 25000.0f) {
                        als_aux_.last_cct_kelvin = cct_vals[0];
                        als_aux_.persistent_front_cct = cct_vals[0];
                        valid_cct = cct_vals[0];
                    } else if (IsFiniteFloat(cct_vals[1]) && cct_vals[1] >= 1000.0f && cct_vals[1] <= 25000.0f) {
                        als_aux_.last_cct_kelvin = cct_vals[1];
                        als_aux_.persistent_front_cct = cct_vals[1];
                        valid_cct = cct_vals[1];
                    }
                    if (valid_cct > 0.0f &&
                        (ambient_cct_.front_cct_activated || ambient_cct_.policy_truetone_enabled) &&
                        IsScreenOnCachedLocked(mono_now) && !als_aux_.prox_near) {
                        const uint32_t cur_lux =
                            (als_aux_.persistent_front_valid && als_aux_.persistent_front_lux >= 0.0f)
                                ? static_cast<uint32_t>(als_aux_.persistent_front_lux + 0.5f)
                                : 0U;
                        RecordAmbientCctSampleLocked(valid_cct, cur_lux,
                                                     static_cast<uint64_t>(sample_ts),
                                                     mono_now, &pending_cct);
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                    float pval = 5.0f;
                    std::memcpy(&pval, hev.payload, sizeof(pval));
                    if (IsFiniteFloat(pval) && pval >= 0.0f) {
                        const float near_thresh = (rt->meta.max_range > 1.0f && rt->meta.max_range <= 10.0f)
                                                      ? (rt->meta.max_range * 0.5f)
                                                      : 1.0f;
                        const bool is_hw_near = (pval < near_thresh);
                        als_aux_.hw_prox_has_event = true;
                        als_aux_.hw_prox_near = is_hw_near;
                        als_aux_.opt_prox_near = false;
                        const bool is_near = is_hw_near;
                        if (!als_aux_.prox_initialized || is_near != als_aux_.prox_near) {
                            als_aux_.prox_initialized = true;
                            als_aux_.prox_near = is_near;
                            als_aux_.prox_last_change_mono_ns = mono_now;
                            BridgeDiagLog("prox-transition near=%d hw=%d opt=%d raw=%.3f norm=%.1f",
                                          is_near ? 1 : 0, is_hw_near ? 1 : 0,
                                          als_aux_.opt_prox_near ? 1 : 0, pval, is_near ? 0.0f : 5.0f);
                            if (!rt->enabled && pickup_.prox_internal_active) {
                                /* Keep dual-subscribed motion clients (subscribed && pickup_subscribed)
                                 * synced with live h=29 pocket transitions even after sensor_host
                                 * disables PROX(12), without sending 0x0080 to sensor_host or face_auth. */
                                struct dijun_sensor_event_wire ipw {};
                                ipw.sensor_id = DIJUN_OHOS_SENSOR_PROXIMITY;
                                ipw.version = 1;
                                ipw.timestamp_ns = sample_ts;
                                ipw.option = rt->option;
                                ipw.mode = rt->mode;
                                ipw.data_len = sizeof(float);
                                ipw.values[0] = is_near ? 0.0f : 5.0f;
                                out_internal_prox_frames.push_back(ipw);
                            }
                            if (als_aux_.fallback_enabled) {
                                struct dijun_sensor_event_wire fused_w {};
                                if (MaybeBuildAuxFusedAlsLocked(hev.timestamp, fallback_ts, mono_now, &fused_w)) {
                                    out_frames.push_back(fused_w);
                                }
                                struct dijun_sensor_event_wire color_w {};
                                if (MaybeBuildCompanionColorLocked(hev.timestamp, fallback_ts, mono_now, &color_w)) {
                                    out_frames.push_back(color_w);
                                }
                            }
                        }
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE) {
                    float gvec[3] {};
                    std::memcpy(gvec, hev.payload, sizeof(gvec));
                    if (IsFiniteFloat(gvec[0]) && IsFiniteFloat(gvec[1]) && IsFiniteFloat(gvec[2])) {
                        fusion_.last_gyro[0] = gvec[0];
                        fusion_.last_gyro[1] = gvec[1];
                        fusion_.last_gyro[2] = gvec[2];
                        fusion_.has_gyro = true;
                        fusion_.last_gyro_ts_ns = sample_ts;
                        fusion_.last_gyro_mono_ns = mono_now;
                        UpdateMahonyFromGyroLocked(gvec, sample_ts, mono_now);
                        ProcessBackTapGyroLocked(gvec, sample_ts);
                        if (sample_ts > latest_imu_ts) {
                            latest_imu_ts = sample_ts;
                        }
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                    float avec[3] {};
                    std::memcpy(avec, hev.payload, sizeof(avec));
                    if (IsFiniteFloat(avec[0]) && IsFiniteFloat(avec[1]) && IsFiniteFloat(avec[2])) {
                        fusion_.last_acc[0] = avec[0];
                        fusion_.last_acc[1] = avec[1];
                        fusion_.last_acc[2] = avec[2];
                        fusion_.has_acc = true;
                        fusion_.last_acc_ts_ns = sample_ts;
                        fusion_.last_acc_mono_ns = mono_now;
                        RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER,
                                                           avec[0], avec[1], avec[2], mono_now);
                        {
                            struct dijun_sensor_event_wire do_ev {};
                            if (MaybeFlushPendingDevOrientExitLocked(sample_ts, mono_now, &do_ev)) {
                                out_frames.push_back(do_ev);
                            }
                        }
                        UpdateMahonyFromAccelLocked(avec, sample_ts);
                        ProcessBackTapAccelLocked(avec, mono_now, sample_ts);
                        if (sample_ts > latest_imu_ts) {
                            latest_imu_ts = sample_ts;
                        }
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) {
                    float mvec[3] {};
                    std::memcpy(mvec, hev.payload, sizeof(mvec));
                    if (IsFiniteFloat(mvec[0]) && IsFiniteFloat(mvec[1]) && IsFiniteFloat(mvec[2])) {
                        fusion_.last_mag[0] = mvec[0];
                        fusion_.last_mag[1] = mvec[1];
                        fusion_.last_mag[2] = mvec[2];
                        fusion_.has_mag = true;
                        fusion_.last_mag_ts_ns = sample_ts;
                        fusion_.last_mag_mono_ns = mono_now;
                        UpdateMahonyFromMagLocked(mvec);
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY) {
                    float grvec[3] {};
                    std::memcpy(grvec, hev.payload, sizeof(grvec));
                    if (IsFiniteFloat(grvec[0]) && IsFiniteFloat(grvec[1]) && IsFiniteFloat(grvec[2])) {
                        fusion_.last_native_grav_mono_ns = mono_now;
                        RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY,
                                                           grvec[0], grvec[1], grvec[2], mono_now);
                        struct dijun_sensor_event_wire do_ev {};
                        if (MaybeFlushPendingDevOrientExitLocked(sample_ts, mono_now, &do_ev)) {
                            out_frames.push_back(do_ev);
                        }
                    }
                }

                /* Check if GEOMAGNETIC_ROTATION_VECTOR(277) is aliased to ROTATION_VECTOR(259) */
                RuntimeSensor *geomag_alias = nullptr;
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) {
                    RuntimeSensor *gm = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
                    if (gm != nullptr && gm->alias_uses_rotv && gm->enabled) {
                        geomag_alias = gm;
                    }
                }

                const bool needed_for_derived =
                    NeedsSoftwareImuTriggerLocked(rt->meta.sensor_id, mono_now);
                const bool baro_bg_need =
                    (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_BAROMETER) && als_aux_.baro_bg_active;

                if (!rt->enabled && geomag_alias == nullptr && !needed_for_derived && !baro_bg_need) {
                    continue;
                }

                struct dijun_sensor_event_wire w {};
                struct dijun_sensor_event_wire opt_prox_w {};
                bool has_opt_prox_w = false;
                const bool prev_baro_bg = als_aux_.baro_bg_active;
                const bool packed = PackSubHalEventLocked(rt, hev, fallback_ts, mono_now, &w,
                                                          &opt_prox_w, &has_opt_prox_w);
                if (prev_baro_bg && !als_aux_.baro_bg_active) {
                    baro_bg_done = true;
                }
                if (has_opt_prox_w) {
                    out_frames.push_back(opt_prox_w);
                }
                if (!packed) {
                    continue;
                }

                if (rt->enabled) {
                    /* When internal 200Hz Accel / 100Hz Gyro keepalive runs faster than an OHOS
                     * client's requested batch rate, decimate client frames to honor rt->sampling_ns. */
                    bool forward_client = true;
                    if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER &&
                        (backtap_.internal_accel_active || fusion_.internal_acc_active) &&
                        rt->sampling_ns > (kBackTapAccelDelayNs * 2LL) &&
                        rt->last_client_emit_mono_ns > 0LL) {
                        const int64_t min_gap = (rt->sampling_ns * 85LL) / 100LL;
                        if ((mono_now - rt->last_client_emit_mono_ns) < min_gap) {
                            forward_client = false;
                        }
                    } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE &&
                               (backtap_.internal_gyro_active || fusion_.internal_gyro_active) &&
                               rt->sampling_ns > (kBackTapGyroDelayNs * 2LL) &&
                               rt->last_client_emit_mono_ns > 0LL) {
                        const int64_t min_gap = (rt->sampling_ns * 85LL) / 100LL;
                        if ((mono_now - rt->last_client_emit_mono_ns) < min_gap) {
                            forward_client = false;
                        }
                    } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY &&
                               fusion_.internal_grav_active &&
                               rt->sampling_ns > (kDevOrientCompanionDelayNs * 2LL) &&
                               rt->last_client_emit_mono_ns > 0LL) {
                        const int64_t min_gap = (rt->sampling_ns * 85LL) / 100LL;
                        if ((mono_now - rt->last_client_emit_mono_ns) < min_gap) {
                            forward_client = false;
                        }
                    }
                    if (forward_client) {
                        rt->last_client_emit_mono_ns = mono_now;
                        LogSubHalSampleLocked(rt, w);
                        out_frames.push_back(w);
                    }
                    if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                        struct dijun_sensor_event_wire color_w {};
                        if (MaybeBuildCompanionColorLocked(hev.timestamp, fallback_ts, mono_now, &color_w)) {
                            out_frames.push_back(color_w);
                        }
                    }
                }
                if (geomag_alias != nullptr) {
                    struct dijun_sensor_event_wire gw = w;
                    gw.sensor_id = DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR;
                    gw.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : w.option;
                    gw.mode = geomag_alias->mode;
                    LogSubHalSampleLocked(geomag_alias, gw);
                    out_frames.push_back(gw);
                }
                if (needed_for_derived) {
                    AppendSoftwareDerivedEventsLocked(rt->meta.sensor_id, sample_ts, mono_now, &out_frames);
                }
            }
            for (const auto &phev : deferred_pickups) {
                HandleShubPickupEventLocked(phev, mono_now, &out_pickups, &pickup_need_wake_main);
            }
        }

        bool need_wake_loops = false;
        bool need_wake_main = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            const bool screen_on = IsScreenOnCachedLocked(mono_now);
            if ((runloop_screen_known_ && screen_on != runloop_screen_on_) ||
                baro_bg_done || pickup_need_wake_main) {
                need_wake_main = true;
            }
            const RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
            const bool aux_warmup_wake = (screen_on && als_rt != nullptr && als_rt->enabled &&
                                          als_aux_.fallback_enabled &&
                                          !als_aux_.sim_aux_exhausted &&
                                          (!als_aux_.has_emitted || als_aux_.aux_emit_count < 2U) &&
                                          HasAnyFreshAlsOpticalSampleLocked(mono_now));
            const bool steady_hb_kick =
                screen_on &&
                ShouldEmitSteadyAlsHeartbeatLocked(mono_now) &&
                !als_aux_.sim_steady_hb_armed;
            need_wake_loops = screen_on &&
                              (als_aux_.smooth_pending ||
                               HasPendingAlsDebounceLocked(mono_now) ||
                               als_aux_.color_force_override ||
                               aux_warmup_wake ||
                               steady_hb_kick ||
                               (backtap_.tap_count >= 2U) ||
                               backtap_.pending_cand.active);
        }

        for (const auto &ev : out_frames) {
            BroadcastEvent(ev);
        }
        for (const auto &ipw : out_internal_prox_frames) {
            BroadcastInternalProxToPickupClients(ipw);
        }
        for (const auto &pev : out_pickups) {
            BroadcastPickupEvent(pev);
        }
        if (pending_flk.len > 0U) {
            WriteFlickerHzUnlocked(pending_flk);
        }
        if (pending_cct.len > 0U) {
            WriteAmbientCctStateUnlocked(pending_cct);
        }
        FlushPendingBackTapAt(latest_imu_ts > 0LL ? latest_imu_ts : fallback_ts);
        if (need_wake_main) {
            WakeMainLoop();
        }
        if (need_wake_loops) {
            WakeSim();
        }
    }

    static int64_t ClampFlickerBatchNs(int64_t min_ns, int64_t max_ns) noexcept
    {
        int64_t ns = kFlickerBatchDelayNs;
        if (min_ns > 0LL && ns < min_ns) {
            ns = min_ns;
        }
        if (max_ns > 0LL && max_ns >= min_ns && ns > max_ns) {
            ns = max_ns;
        }
        return ns;
    }

    void RefreshCameraActiveStateLocked(int64_t mono_now) noexcept
    {
        if (flicker_.cam_cache_mono_ns > 0LL &&
            (mono_now - flicker_.cam_cache_mono_ns) >= 0LL &&
            (mono_now - flicker_.cam_cache_mono_ns) < kFlickerCamCacheTtlNs) {
            return;
        }
        flicker_.cam_cache_mono_ns = mono_now;
        const char *cpath = ::getenv("DIJUN_FLICKER_ACTIVE_PATH");
        if (cpath == nullptr || cpath[0] == '\0') {
            cpath = kDefaultCameraActivePath;
        }
        int fd = ::open(cpath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            flicker_.cam_marker_present = false;
            flicker_.cam_marker_active = false;
            return;
        }
        struct stat cst {};
        if (::fstat(fd, &cst) != 0 || !S_ISREG(cst.st_mode)) {
            ::close(fd);
            flicker_.cam_marker_present = false;
            flicker_.cam_marker_active = false;
            return;
        }
        char buf[32] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        flicker_.cam_marker_present = true;
        if (n <= 0) {
            flicker_.cam_marker_active = false;
            return;
        }
        buf[n] = '\0';
        const char *p = buf;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        size_t tlen = std::strlen(p);
        while (tlen > 0U && (p[tlen - 1U] == ' ' || p[tlen - 1U] == '\t' ||
                             p[tlen - 1U] == '\r' || p[tlen - 1U] == '\n')) {
            --tlen;
        }
        auto ieq_tok = [](const char *s, size_t len, const char *lit) noexcept -> bool {
            size_t i = 0U;
            for (; i < len && lit[i] != '\0'; ++i) {
                unsigned char a = static_cast<unsigned char>(s[i]);
                unsigned char b = static_cast<unsigned char>(lit[i]);
                if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32U);
                if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32U);
                if (a != b) return false;
            }
            return i == len && lit[i] == '\0';
        };
        flicker_.cam_marker_active =
            ieq_tok(p, tlen, "1") ||
            ieq_tok(p, tlen, "on") ||
            ieq_tok(p, tlen, "true");
    }

    bool ShouldActivateFlickerLocked(int64_t mono_now) noexcept
    {
        /* Do not activate back_cct alone when flicker(33171056) is absent:
         * last_cct_k is only consumed when writing flicker_hz. */
        if (flicker_.flicker_handle < 0) {
            return false;
        }
        if (!IsScreenOnCachedLocked(mono_now) || als_aux_.prox_near) {
            return false;
        }
        RefreshCameraActiveStateLocked(mono_now);
        if (flicker_.cam_marker_present) {
            return flicker_.cam_marker_active;
        }
        /* Default require_camera = true: zero background 5Hz sip2326 wakeups when camera is idle.
         * Explicit opt-out DIJUN_FLICKER_REQUIRE_CAMERA=0 restores ALS/Color fallback. */
        const char *req_env = ::getenv("DIJUN_FLICKER_REQUIRE_CAMERA");
        const bool require_camera = !(req_env != nullptr && req_env[0] == '0' && req_env[1] == '\0');
        if (require_camera) {
            return false;
        }
        const RuntimeSensor *als = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
        const RuntimeSensor *col = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
        return (als != nullptr && als->enabled) || (col != nullptr && col->enabled);
    }

    void HandleFlickerEventLocked(const Event2_1Abi &hev, int64_t mono_now,
                                  PendingFlickerWrite *out_pw) noexcept
    {
        float raw_d[4] {};
        const uint32_t hz = ExtractFlickerHzFromPayload(hev.payload, raw_d);
        if (flicker_.raw_log_count < 3U) {
            float raw_ext[8] {};
            std::memcpy(raw_ext, hev.payload, sizeof(raw_ext));
            flicker_.raw_log_count++;
            BridgeDiagLog("flicker-raw-sample h=%d type=%d d0=%.3f d1=%.3f d2=%.3f d3=%.3f d4=%.3f d5=%.3f d6=%.3f d7=%.3f norm_hz=%u",
                          hev.sensorHandle, hev.sensorType,
                          raw_ext[0], raw_ext[1], raw_ext[2], raw_ext[3],
                          raw_ext[4], raw_ext[5], raw_ext[6], raw_ext[7], hz);
        }
        if (hz != 50U && hz != 60U) {
            flicker_.pending_hz = 0U;
            flicker_.pending_streak = 0U;
            return;
        }

        if (flicker_.committed_hz == 0U) {
            /* Commit first valid reading immediately for fast camera startup */
            flicker_.committed_hz = hz;
            flicker_.pending_hz = hz;
            flicker_.pending_streak = kFlickerDebounceCount;
        } else if (hz == flicker_.committed_hz) {
            flicker_.pending_hz = hz;
            flicker_.pending_streak = kFlickerDebounceCount;
        } else {
            /* Debounce 50 <-> 60 Hz transition across consecutive samples */
            if (flicker_.pending_hz == hz) {
                flicker_.pending_streak++;
            } else {
                flicker_.pending_hz = hz;
                flicker_.pending_streak = 1U;
            }
            if (flicker_.pending_streak >= kFlickerDebounceCount) {
                flicker_.committed_hz = hz;
            }
        }

        const bool cct_fresh = (flicker_.last_cct_k >= 1000U && flicker_.last_cct_k <= 25000U &&
                                flicker_.last_cct_mono_ns > 0LL &&
                                (mono_now - flicker_.last_cct_mono_ns) >= 0LL &&
                                (mono_now - flicker_.last_cct_mono_ns) <= kFlickerCctFreshNs);
        const uint32_t eff_cct = cct_fresh ? flicker_.last_cct_k : 0U;
        const uint32_t cct_delta = (eff_cct >= flicker_.last_written_cct_k)
                                       ? (eff_cct - flicker_.last_written_cct_k)
                                       : (flicker_.last_written_cct_k - eff_cct);
        const int64_t elapsed = (flicker_.last_write_mono_ns > 0LL)
                                    ? (mono_now - flicker_.last_write_mono_ns)
                                    : kFlickerRefreshIntervalNs;
        const bool first_write = (flicker_.last_write_mono_ns <= 0LL);
        const bool hz_dirty = (flicker_.committed_hz != flicker_.last_written_hz);
        const bool hz_update_due = (hz_dirty && elapsed >= kFlickerWriteMinIntervalNs);
        const bool cct_update_due = (cct_delta >= 100U && elapsed >= kFlickerWriteMinIntervalNs);
        const bool refresh_due = (elapsed >= kFlickerRefreshIntervalNs);

        if (!first_write && !hz_update_due && !cct_update_due && !refresh_due) {
            return;
        }

        const int64_t mono_ms = (mono_now > 0LL) ? (mono_now / 1000000LL) : 0LL;
        char line[32] {};
        const size_t n = FormatFlickerHzLine(flicker_.committed_hz, eff_cct, mono_ms, line);
        if (n == 0U || out_pw == nullptr) {
            return;
        }
        flicker_.write_seq++;
        std::memcpy(out_pw->line, line, n + 1U);
        out_pw->len = n;
        out_pw->seq = flicker_.write_seq;
        out_pw->hz = flicker_.committed_hz;
        out_pw->cct_k = eff_cct;
        out_pw->mono_ns = mono_now;
    }

    void WriteFlickerHzUnlocked(const PendingFlickerWrite &pw) noexcept
    {
        const char *fpath = ::getenv("DIJUN_FLICKER_HZ_PATH");
        if (fpath == nullptr || fpath[0] == '\0') {
            fpath = kDefaultFlickerHzPath;
        }
        bool wrote = false;
        {
            std::lock_guard<std::mutex> iolk(flicker_io_mu_);
            if (flicker_has_last_io_seq_ &&
                static_cast<int32_t>(pw.seq - flicker_last_io_seq_) <= 0) {
                return; /* newer sequence already committed; drop stale out-of-order write */
            }
            if (AtomicWriteFlickerHzFile(fpath, pw.line, pw.len, pw.seq)) {
                flicker_last_io_seq_ = pw.seq;
                flicker_has_last_io_seq_ = true;
                wrote = true;
            }
        }
        if (wrote) {
            bool log_first = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (!flicker_.has_committed_write ||
                    static_cast<int32_t>(pw.seq - flicker_.last_committed_seq) > 0) {
                    flicker_.last_written_hz = pw.hz;
                    flicker_.last_written_cct_k = pw.cct_k;
                    flicker_.last_write_mono_ns = pw.mono_ns;
                    flicker_.last_committed_seq = pw.seq;
                    flicker_.has_committed_write = true;
                    if (!flicker_.valid_logged) {
                        flicker_.valid_logged = true;
                        log_first = true;
                    }
                }
            }
            if (log_first) {
                BridgeDiagLog("flicker-hz-commit hz=%u cct=%u bytes=%zu",
                              pw.hz, pw.cct_k, pw.len);
            }
        }
    }

    void SyncFlickerSubscription() noexcept
    {
        if (active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        std::lock_guard<std::mutex> synclk(flicker_sync_mu_);
        bool need_flk = false;
        bool flk_en = false;
        int32_t flk_h = -1;
        int64_t flk_batch_ns = kFlickerBatchDelayNs;

        bool need_cct = false;
        bool cct_en = false;
        int32_t cct_h = -1;
        int64_t cct_batch_ns = kFlickerBatchDelayNs;

        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            const bool want = ShouldActivateFlickerLocked(mono_now);
            if (flicker_.flicker_handle >= 0 && flicker_.flicker_activated != want) {
                need_flk = true;
                flk_en = want;
                flk_h = flicker_.flicker_handle;
                flk_batch_ns = ClampFlickerBatchNs(flicker_.flicker_min_delay_ns,
                                                   flicker_.flicker_max_delay_ns);
                flicker_.flicker_activated = want;
                if (!want) {
                    flicker_.pending_hz = 0U;
                    flicker_.pending_streak = 0U;
                }
            }
            if (flicker_.back_cct_handle >= 0 && flicker_.back_cct_activated != want) {
                const bool keep_for_ambient = (!want && ambient_cct_.back_cct_activated);
                flicker_.back_cct_activated = want;
                if (!keep_for_ambient) {
                    need_cct = true;
                    cct_en = want;
                    cct_h = flicker_.back_cct_handle;
                    cct_batch_ns = ClampFlickerBatchNs(flicker_.back_cct_min_delay_ns,
                                                       flicker_.back_cct_max_delay_ns);
                }
            }
        }
        if (need_flk && flk_h >= 0) {
            if (flk_en) {
                (void)CallSubHalBatch(flk_h, flk_batch_ns, 0LL);
            }
            const int32_t rc = CallSubHalActivate(flk_h, flk_en);
            if (rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                if (flicker_.flicker_handle == flk_h) {
                    flicker_.flicker_activated = !flk_en; /* retry failed enable OR disable */
                }
            }
            BridgeDiagLog("flicker-activate h=%d en=%d batch_ns=%lld rc=%d",
                          flk_h, flk_en ? 1 : 0, static_cast<long long>(flk_batch_ns), rc);
        }
        if (need_cct && cct_h >= 0) {
            if (cct_en) {
                (void)CallSubHalBatch(cct_h, cct_batch_ns, 0LL);
            }
            const int32_t rc = CallSubHalActivate(cct_h, cct_en);
            if (rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                if (flicker_.back_cct_handle == cct_h) {
                    flicker_.back_cct_activated = !cct_en; /* retry failed enable OR disable */
                }
            }
            BridgeDiagLog("back-cct-activate h=%d en=%d batch_ns=%lld rc=%d",
                          cct_h, cct_en ? 1 : 0, static_cast<long long>(cct_batch_ns), rc);
        }
    }

    bool QueryTruetonePolicyEnabledCachedLocked(int64_t mono_now) noexcept
    {
        if (ambient_cct_.policy_cache_mono_ns > 0LL && mono_now >= ambient_cct_.policy_cache_mono_ns &&
            (mono_now - ambient_cct_.policy_cache_mono_ns) < kAmbientCctPolicyCacheNs) {
            return ambient_cct_.policy_truetone_enabled;
        }
        ambient_cct_.policy_cache_mono_ns = mono_now;
        const char *env_p = ::getenv("DIJUN_MI_DISP_POLICY_PATH");
        bool found = false;
        bool en = false;
        if (env_p != nullptr && env_p[0] == '/') {
            en = ReadTruetonePolicyFile(env_p, &found);
        } else {
            en = ReadTruetonePolicyFile(kDefaultMiDispPolicyDispPath, &found);
            if (!found) {
                en = ReadTruetonePolicyFile(kDefaultMiDispPolicyDijunPath, &found);
            }
        }
        ambient_cct_.policy_truetone_enabled = found ? en : false;
        return ambient_cct_.policy_truetone_enabled;
    }

    bool ShouldActivateAmbientCctLocked(int64_t mono_now) noexcept
    {
        if (!IsScreenOnCachedLocked(mono_now) || als_aux_.prox_near) {
            return false;
        }
        return QueryTruetonePolicyEnabledCachedLocked(mono_now);
    }

    void RecordAmbientCctSampleLocked(float raw_cct_k, uint32_t lux, uint64_t sample_ts_ns,
                                      int64_t mono_now, PendingAmbientCctWrite *out) noexcept
    {
        if (out == nullptr) {
            return;
        }
        const uint32_t smoothed = ClampAndSmoothAmbientCctK(
            raw_cct_k, ambient_cct_.has_smooth, ambient_cct_.smooth_cct_k);
        if (smoothed < kAmbientCctMinK || smoothed > kAmbientCctMaxK) {
            return;
        }
        ambient_cct_.has_smooth = true;
        ambient_cct_.smooth_cct_k = smoothed;

        if (ambient_cct_.has_committed_write) {
            if (smoothed == ambient_cct_.last_written_cct_k) {
                return;
            }
            if (ambient_cct_.last_write_mono_ns > 0LL && mono_now >= ambient_cct_.last_write_mono_ns &&
                (mono_now - ambient_cct_.last_write_mono_ns) < kAmbientCctMinWriteIntervalNs) {
                return;
            }
        }
        char buf[kAmbientCctMaxPayloadBytes] {};
        const size_t len = FormatAmbientCctStatePayload(smoothed, lux, sample_ts_ns, buf);
        if (len == 0U) {
            return;
        }
        ambient_cct_.write_seq++;
        std::memcpy(out->payload, buf, len + 1U);
        out->len = len;
        out->seq = ambient_cct_.write_seq;
        out->cct_k = smoothed;
        out->mono_ns = mono_now;
    }

    void WriteAmbientCctStateUnlocked(const PendingAmbientCctWrite &pw) noexcept
    {
        const char *env_path = ::getenv("DIJUN_AMBIENT_CCT_STATE_PATH");
        bool wrote = false;
        {
            std::lock_guard<std::mutex> iolk(ambient_cct_io_mu_);
            if (ambient_cct_has_last_io_seq_ &&
                static_cast<int32_t>(pw.seq - ambient_cct_last_io_seq_) <= 0) {
                return;
            }
            if (env_path != nullptr && env_path[0] == '/') {
                wrote = AtomicWriteAmbientCctFile(env_path, pw.payload, pw.len, pw.seq);
            } else {
                const bool w_dijun = AtomicWriteAmbientCctFile(
                    kDefaultAmbientCctDijunPath, pw.payload, pw.len, pw.seq);
                struct stat dst_dir {};
                bool w_disp = false;
                if (::lstat("/data/vendor/display", &dst_dir) == 0 && S_ISDIR(dst_dir.st_mode)) {
                    w_disp = AtomicWriteAmbientCctFile(
                        kDefaultAmbientCctDisplayPath, pw.payload, pw.len, pw.seq);
                }
                wrote = (w_dijun || w_disp);
            }
            if (wrote) {
                ambient_cct_last_io_seq_ = pw.seq;
                ambient_cct_has_last_io_seq_ = true;
            }
        }
        if (wrote) {
            bool log_first = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (!ambient_cct_.has_committed_write ||
                    static_cast<int32_t>(pw.seq - ambient_cct_.last_committed_seq) > 0) {
                    ambient_cct_.last_written_cct_k = pw.cct_k;
                    ambient_cct_.last_write_mono_ns = pw.mono_ns;
                    ambient_cct_.last_committed_seq = pw.seq;
                    ambient_cct_.has_committed_write = true;
                    if (!ambient_cct_.valid_logged) {
                        ambient_cct_.valid_logged = true;
                        log_first = true;
                    }
                }
            }
            if (log_first) {
                BridgeDiagLog("ambient-cct-state-commit cct=%uK bytes=%zu",
                              static_cast<unsigned>(pw.cct_k), pw.len);
            }
        }
    }

    void SyncAmbientCctSubscription() noexcept
    {
        if (active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        std::lock_guard<std::mutex> synclk(ambient_cct_sync_mu_);
        bool need_front = false;
        bool front_en = false;
        int32_t front_h = -1;

        bool need_back = false;
        bool back_en = false;
        int32_t back_h = -1;

        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            const bool want = ShouldActivateAmbientCctLocked(mono_now);
            const bool use_front = (als_aux_.cct_handle >= 0);
            const bool want_front = (want && use_front);
            const bool want_back = (want && !use_front && flicker_.back_cct_handle >= 0);

            if (als_aux_.cct_handle >= 0 && ambient_cct_.front_cct_activated != want_front) {
                front_h = als_aux_.cct_handle;
                const bool was_needed = IsHandleStillNeededLocked(front_h);
                ambient_cct_.front_cct_activated = want_front;
                const bool now_needed = IsHandleStillNeededLocked(front_h);
                if (want_front && !was_needed) {
                    need_front = true;
                    front_en = true;
                } else if (!want_front && !now_needed) {
                    need_front = true;
                    front_en = false;
                }
            }
            if (flicker_.back_cct_handle >= 0 && ambient_cct_.back_cct_activated != want_back) {
                back_h = flicker_.back_cct_handle;
                const bool was_shared = flicker_.back_cct_activated;
                ambient_cct_.back_cct_activated = want_back;
                if (want_back && !was_shared) {
                    need_back = true;
                    back_en = true;
                } else if (!want_back && !was_shared) {
                    need_back = true;
                    back_en = false;
                }
            }
            if (!want) {
                ambient_cct_.has_smooth = false;
            }
        }
        if (need_front && front_h >= 0) {
            if (front_en) {
                (void)CallSubHalBatch(front_h, kAmbientCctBatchDelayNs, 0LL);
            }
            const int32_t rc = CallSubHalActivate(front_h, front_en);
            if (rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                if (als_aux_.cct_handle == front_h) {
                    ambient_cct_.front_cct_activated = !front_en;
                }
            }
            BridgeDiagLog("ambient-cct-front-activate h=%d en=%d rc=%d",
                          front_h, front_en ? 1 : 0, rc);
        }
        if (need_back && back_h >= 0) {
            if (back_en) {
                (void)CallSubHalBatch(back_h, kAmbientCctBatchDelayNs, 0LL);
            }
            const int32_t rc = CallSubHalActivate(back_h, back_en);
            if (rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                if (flicker_.back_cct_handle == back_h) {
                    ambient_cct_.back_cct_activated = !back_en;
                }
            }
            BridgeDiagLog("ambient-cct-back-activate h=%d en=%d rc=%d",
                          back_h, back_en ? 1 : 0, rc);
        }
    }

    static bool IsAuxAlsFallbackEnabledEnv() noexcept
    {
        const char *fb = ::getenv("DIJUN_ALS_FALLBACK_STRM");
        if (fb != nullptr && fb[0] == '0' && fb[1] == '\0') {
            return false;
        }
        return true;
    }

    AlsAuxChannel *FindAuxChannelByTypeLocked(int32_t android_type) noexcept
    {
        for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
            if (als_aux_.channels[i].android_type == android_type) {
                return &als_aux_.channels[i];
            }
        }
        return nullptr;
    }

    static bool SafeElapsedNs(int64_t now_ns, int64_t ref_ns, int64_t *out_elapsed_ns = nullptr) noexcept
    {
        if (now_ns <= 0LL || ref_ns <= 0LL || now_ns < ref_ns) {
            return false;
        }
        if (out_elapsed_ns != nullptr) {
            *out_elapsed_ns = now_ns - ref_ns;
        }
        return true;
    }

    static bool IsStrictlyNewerByNs(int64_t newer_ns, int64_t older_ns, int64_t lead_ns = 0LL) noexcept
    {
        if (newer_ns <= 0LL || older_ns <= 0LL || lead_ns < 0LL || newer_ns <= older_ns) {
            return false;
        }
        return (newer_ns - older_ns) >= lead_ns;
    }

    AlsSampleState EvaluateAuxChannelStateLocked(const AlsAuxChannel &ch, int64_t mono_now,
                                               int64_t max_age_ns) const noexcept
    {
        if (ch.sample_state == AlsSampleState::kInvalid) {
            return (ch.sample_gen == als_aux_.enable_gen) ? AlsSampleState::kInvalid
                                                          : AlsSampleState::kUnseen;
        }
        if (ch.sample_state != AlsSampleState::kUnseen && ch.sample_gen != als_aux_.enable_gen) {
            return AlsSampleState::kUnseen;
        }
        if (!ch.has_sample) {
            return AlsSampleState::kUnseen;
        }
        if (!IsFiniteFloat(ch.last_lux) || ch.last_lux < 0.0f) {
            return AlsSampleState::kInvalid;
        }
        if (als_aux_.enable_mono_ns > 0LL && ch.last_mono_ns > 0LL &&
            ch.last_mono_ns < als_aux_.enable_mono_ns) {
            return AlsSampleState::kUnseen;
        }
        int64_t elapsed = 0LL;
        if (!SafeElapsedNs(mono_now, ch.last_mono_ns, &elapsed) || elapsed > max_age_ns) {
            return AlsSampleState::kStale;
        }
        if (ch.sample_state == AlsSampleState::kValidZero) {
            return AlsSampleState::kValidZero;
        }
        return (ch.last_lux >= 0.01f) ? AlsSampleState::kValidPos : AlsSampleState::kValidZero;
    }

    static bool IsValidSampleState(AlsSampleState st) noexcept
    {
        return st == AlsSampleState::kValidZero || st == AlsSampleState::kValidPos;
    }

    bool IsAuxChannelFreshLocked(const AlsAuxChannel &ch, int64_t mono_now,
                                 int64_t max_age_ns) const noexcept
    {
        return IsValidSampleState(EvaluateAuxChannelStateLocked(ch, mono_now, max_age_ns));
    }

    AlsSampleState EvaluatePrimaryAlsStateLocked(int64_t mono_now,
                                               int64_t max_age_ns = kAlsPrimaryFreshNs) const noexcept
    {
        if (als_aux_.primary_sample_state == AlsSampleState::kInvalid) {
            return (als_aux_.primary_sample_gen == als_aux_.enable_gen) ? AlsSampleState::kInvalid
                                                                          : AlsSampleState::kUnseen;
        }
        if (als_aux_.primary_sample_state != AlsSampleState::kUnseen &&
            als_aux_.primary_sample_gen != als_aux_.enable_gen) {
            return AlsSampleState::kUnseen;
        }
        if (!als_aux_.primary_has_sample) {
            return AlsSampleState::kUnseen;
        }
        if (!IsFiniteFloat(als_aux_.primary_last_lux) || als_aux_.primary_last_lux < 0.0f) {
            return AlsSampleState::kInvalid;
        }
        if (als_aux_.enable_mono_ns > 0LL && als_aux_.primary_last_mono_ns > 0LL &&
            als_aux_.primary_last_mono_ns < als_aux_.enable_mono_ns) {
            return AlsSampleState::kUnseen;
        }
        int64_t elapsed = 0LL;
        if (!SafeElapsedNs(mono_now, als_aux_.primary_last_mono_ns, &elapsed) || elapsed > max_age_ns) {
            return AlsSampleState::kStale;
        }
        if (als_aux_.primary_sample_state == AlsSampleState::kValidZero) {
            return AlsSampleState::kValidZero;
        }
        return (als_aux_.primary_last_lux >= 0.01f) ? AlsSampleState::kValidPos : AlsSampleState::kValidZero;
    }

    bool IsPrimaryAlsFreshLocked(int64_t mono_now, int64_t max_age_ns = kAlsPrimaryFreshNs) const noexcept
    {
        return IsValidSampleState(EvaluatePrimaryAlsStateLocked(mono_now, max_age_ns));
    }

    bool IsPrimaryAlsPosFreshLocked(int64_t mono_now, int64_t max_age_ns = kAlsPrimaryFreshNs) const noexcept
    {
        return EvaluatePrimaryAlsStateLocked(mono_now, max_age_ns) == AlsSampleState::kValidPos;
    }

    AlsAuxChannel *FindAuxChannelByEventLocked(int32_t sensor_handle, int32_t sensor_type) noexcept
    {
        /* Pass 1: exact SubHAL handle match (with type conflict rejection on handle reuse) */
        if (sensor_handle >= 0) {
            for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                const AlsAuxChannel &ch = als_aux_.channels[i];
                if (ch.handle >= 0 && ch.handle == sensor_handle) {
                    if (sensor_type <= 0 || ch.android_type == sensor_type) {
                        return &als_aux_.channels[i];
                    }
                    return nullptr;
                }
            }
        }
        /* Pass 2: android_type fallback only when channel handle or event handle is unbound */
        if (sensor_type > 0) {
            for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                const AlsAuxChannel &ch = als_aux_.channels[i];
                if (ch.android_type == sensor_type && (ch.handle < 0 || sensor_handle < 0)) {
                    return &als_aux_.channels[i];
                }
            }
        }
        return nullptr;
    }

    static float AbsDiff(float a, float b) noexcept
    {
        return (a >= b) ? (a - b) : (b - a);
    }

    static int64_t ClampAuxBatchNs(const AlsAuxChannel &ch, int64_t req_ns) noexcept
    {
        int64_t eff = (req_ns >= kAlsAuxMinEmitNs) ? req_ns : kAlsAuxMinEmitNs;
        if (ch.min_delay_ns > eff) {
            eff = ch.min_delay_ns;
        }
        if (ch.max_delay_ns > 0LL && ch.max_delay_ns >= ch.min_delay_ns && eff > ch.max_delay_ns) {
            eff = ch.max_delay_ns;
        }
        return eff;
    }

    float ReadFreshRawBackLuxLocked(int64_t mono_now) const noexcept
    {
        auto is_back_fresh = [this, mono_now](const AlsAuxChannel &ch) noexcept -> bool {
            return ch.activated && IsAuxChannelFreshLocked(ch, mono_now, kDualAlsBackMaxHoldNs);
        };
        const AlsAuxChannel &ch_bks = als_aux_.channels[kAuxSlotBackLightStrm];
        const AlsAuxChannel &ch_bk = als_aux_.channels[kAuxSlotBackLight];
        const bool bks_ok = is_back_fresh(ch_bks);
        const bool bk_ok = is_back_fresh(ch_bk);
        if (bks_ok && bk_ok) {
            /* Prefer the significantly fresher rear stream (>=150ms newer) with overflow-safe
             * subtraction so on-change BackLight darkening is not pinned by older 1Hz BackLightStrm. */
            if (IsStrictlyNewerByNs(ch_bk.last_mono_ns, ch_bks.last_mono_ns, 150000000LL)) {
                return ch_bk.last_lux;
            }
            if (IsStrictlyNewerByNs(ch_bks.last_mono_ns, ch_bk.last_mono_ns, 150000000LL)) {
                return ch_bks.last_lux;
            }
            return (ch_bk.last_lux >= ch_bks.last_lux) ? ch_bk.last_lux : ch_bks.last_lux;
        }
        if (bk_ok) {
            return ch_bk.last_lux;
        }
        if (bks_ok) {
            return ch_bks.last_lux;
        }
        return 0.0f;
    }

    static int64_t ResolveEnvMsClamped(const char *env_name, int64_t def_ms, int64_t min_ms, int64_t max_ms) noexcept
    {
        const char *env = ::getenv(env_name);
        if (env != nullptr && env[0] != '\0') {
            char *end = nullptr;
            long long v = ::strtoll(env, &end, 10);
            if (end != env && v >= min_ms && v <= max_ms) {
                return static_cast<int64_t>(v) * 1000000LL;
            }
        }
        return def_ms * 1000000LL;
    }

    static int64_t ResolveAlsFrontStallNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_FRONT_STALL_MS", kAlsFrontStallHandoverNs / 1000000LL, 20LL, 30000LL);
    }

    static int64_t ResolveTorchCooldownNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_TORCH_COOLDOWN_MS", kTorchCooldownNs / 1000000LL, 50LL, 30000LL);
    }

    static int64_t ResolveBacklightCacheTtlNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_BACKLIGHT_CACHE_MS", kBacklightCacheTtlNs / 1000000LL, 0LL, 5000LL);
    }

    static int64_t ResolveTorchPollTtlNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_TORCH_POLL_MS", kTorchPollTtlNs / 1000000LL, 0LL, 5000LL);
    }

    static int64_t ResolveAlsHeartbeatNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_HEARTBEAT_MS", kAlsHeartbeatNs / 1000000LL, 100LL, 2000LL);
    }

    /* Update continuous-zero sliding-window tracker for calibrated front ALS (h=20 & h=88).
     * Never permanently latches; a single glitch spike followed by 2.0s of 0.0 hands back over. */
    void NoteFrontCalibSampleLocked(float raw_lux, int64_t mono_now, bool is_primary) noexcept
    {
        if (!IsFiniteFloat(raw_lux) || raw_lux < 0.0f || mono_now <= 0LL) {
            return;
        }
        if (raw_lux >= 0.01f) {
            als_aux_.front_calib_last_nonzero_mono_ns = mono_now;
            als_aux_.front_calib_zero_since_mono_ns = 0LL;
            als_aux_.front_handover_logged = false;
            return;
        }
        /* Check if the sibling calibrated front channel is freshly non-zero in the current epoch */
        bool sibling_alive = false;
        if (is_primary) {
            const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
            sibling_alive = EvaluateAuxChannelStateLocked(ch_strm, mono_now, kAlsPrimaryFreshNs) ==
                            AlsSampleState::kValidPos;
        } else {
            sibling_alive = IsPrimaryAlsPosFreshLocked(mono_now, kAlsPrimaryFreshNs);
        }
        if (!sibling_alive && als_aux_.front_calib_zero_since_mono_ns <= 0LL) {
            als_aux_.front_calib_zero_since_mono_ns = mono_now;
        }
    }

    bool IsFrontCalibHandoverReadyLocked(int64_t mono_now) const noexcept
    {
        if (als_aux_.front_calib_last_nonzero_mono_ns <= 0LL) {
            return true; /* Never observed real calibrated front > 0 yet -> immediate handover */
        }
        if (als_aux_.enable_mono_ns > 0LL &&
            als_aux_.front_calib_last_nonzero_mono_ns < als_aux_.enable_mono_ns) {
            return true; /* Quarantine any pre-ENABLE non-zero timestamp */
        }
        const int64_t stall_ns = ResolveAlsFrontStallNs();
        int64_t elapsed = 0LL;
        if (als_aux_.front_calib_zero_since_mono_ns > 0LL) {
            return SafeElapsedNs(mono_now, als_aux_.front_calib_zero_since_mono_ns, &elapsed) &&
                   elapsed >= stall_ns;
        }
        return SafeElapsedNs(mono_now, als_aux_.front_calib_last_nonzero_mono_ns, &elapsed) &&
               elapsed >= stall_ns;
    }

    static bool ReadSysfsUint64(const char *path, uint64_t *out_val) noexcept
    {
        if (path == nullptr || path[0] == '\0' || out_val == nullptr) {
            return false;
        }
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        char buf[64] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            return false;
        }
        buf[n] = '\0';
        const char *p = buf;
        while (*p != '\0' && !std::isdigit(static_cast<unsigned char>(*p))) {
            ++p;
        }
        if (*p == '\0') {
            return false;
        }
        char *end = nullptr;
        unsigned long long v = ::strtoull(p, &end, 10);
        if (end == p) {
            return false;
        }
        *out_val = static_cast<uint64_t>(v);
        return true;
    }

    float ReadPanelBacklightNormLocked(int64_t mono_now, bool *out_valid) noexcept
    {
        const int64_t ttl_ns = ResolveBacklightCacheTtlNs();
        if (ttl_ns > 0LL && als_aux_.backlight_cache_mono_ns > 0LL &&
            (mono_now - als_aux_.backlight_cache_mono_ns) >= 0LL &&
            (mono_now - als_aux_.backlight_cache_mono_ns) < ttl_ns) {
            if (out_valid != nullptr) {
                *out_valid = als_aux_.backlight_cache_valid;
            }
            return als_aux_.backlight_cache_norm;
        }
        als_aux_.backlight_cache_mono_ns = mono_now;

        const char *env_bpath = ::getenv("DIJUN_BACKLIGHT_PATH");
        const char *mpath = ::getenv("DIJUN_BACKLIGHT_MAX_PATH");
        if (mpath == nullptr || mpath[0] == '\0') {
            mpath = kDefaultBacklightMaxPath;
        }
        uint64_t max_v = 0ULL;
        if (ReadSysfsUint64(mpath, &max_v) && max_v >= 100ULL && max_v <= 655350ULL) {
            als_aux_.backlight_max_cached = static_cast<float>(max_v);
        }
        uint64_t bri_v = 0ULL;
        bool got_bri = false;
        if (env_bpath != nullptr && env_bpath[0] != '\0') {
            got_bri = ReadSysfsUint64(env_bpath, &bri_v);
        } else {
            /* R4-A3: Prefer kernel actual_brightness (true panel DBV) with fallback to brightness */
            got_bri = ReadSysfsUint64(kDefaultActualBacklightPath, &bri_v) ||
                      ReadSysfsUint64(kDefaultBacklightPath, &bri_v);
        }
        if (!got_bri) {
            /* Conservative high-brightness fallback if sysfs node is absent */
            als_aux_.backlight_cache_valid = false;
            als_aux_.backlight_cache_norm = 1.0f;
            if (out_valid != nullptr) {
                *out_valid = false;
            }
            return 1.0f;
        }
        float norm = static_cast<float>(bri_v) /
                     ((als_aux_.backlight_max_cached > 1.0f) ? als_aux_.backlight_max_cached : kDefaultBacklightMax);
        if (norm < 0.0f) {
            norm = 0.0f;
        } else if (norm > 1.0f) {
            norm = 1.0f;
        }
        als_aux_.backlight_cache_valid = true;
        als_aux_.backlight_cache_norm = norm;
        if (out_valid != nullptr) {
            *out_valid = true;
        }
        return norm;
    }

    static constexpr size_t kDefaultDbvLutCount = 11U;
    static const AlsAuxHandles::BoledDbvPoint (&DefaultDbvLutPoints() noexcept)[kDefaultDbvLutCount]
    {
        /* R4-A3: Empirically grounded piecewise DBV (0..16383) -> LightBoled (h=200) full-white OLED
         * self-leakage upper envelope (+10%..+15% safety margin over all 14 live R2 white-screen
         * captures, strictly monotonic non-decreasing so d(net)/d(DBV) <= 0 guarantees zero
         * positive-feedback self-excitation). Overridable at /vendor/etc/dijun/als_dbv_floor_lut.conf. */
        static constexpr AlsAuxHandles::BoledDbvPoint kDefaultPts[kDefaultDbvLutCount] = {
            {    0.0f, kBoledFloorDarkMin},
            {   32.0f,  1450.0f},
            {  256.0f,  2100.0f},
            {  600.0f,  3100.0f},
            { 2441.0f,  8500.0f},
            { 4735.0f, 15250.0f},
            { 8192.0f, 25400.0f},
            {11468.0f, 35000.0f},
            {13926.0f, 42200.0f},
            {15564.0f, 47000.0f},
            {16383.0f, 49500.0f},
        };
        return kDefaultPts;
    }

    static float InterpolateDbvFloorTable(const AlsAuxHandles::BoledDbvPoint *pts, size_t cnt,
                                          float bri_norm) noexcept
    {
        if (pts == nullptr || cnt == 0U) {
            return kBoledBoostStartLux;
        }
        if (!IsFiniteFloat(bri_norm) || bri_norm >= 1.0f) {
            return pts[cnt - 1U].floor_raw;
        }
        if (bri_norm <= 0.0f) {
            return pts[0].floor_raw;
        }
        const float dbv = bri_norm * kDefaultBacklightMax;
        if (dbv <= pts[0].dbv) {
            return pts[0].floor_raw;
        }
        for (size_t i = 1U; i < cnt; ++i) {
            if (dbv <= pts[i].dbv) {
                const float span = pts[i].dbv - pts[i - 1U].dbv;
                if (span <= 1e-3f) {
                    return pts[i].floor_raw;
                }
                const float t = (dbv - pts[i - 1U].dbv) / span;
                return pts[i - 1U].floor_raw + t * (pts[i].floor_raw - pts[i - 1U].floor_raw);
            }
        }
        return pts[cnt - 1U].floor_raw;
    }

    void ResetBoledDbvLutToDefaultLocked() noexcept
    {
        const auto &def = DefaultDbvLutPoints();
        for (size_t i = 0U; i < kDefaultDbvLutCount; ++i) {
            als_aux_.dbv_lut_pts[i] = def[i];
        }
        als_aux_.dbv_lut_count = kDefaultDbvLutCount;
        als_aux_.dbv_lut_lux_per_count = kBoledLuxPerCount;
        als_aux_.dbv_lut_indoor_margin = kBoledIndoorMarginRaw;
        als_aux_.dbv_lut_back_min_lux = kBackHandoverEnterLux;
        als_aux_.dbv_lut_back_exit_lux = kBackHandoverExitLux;
        als_aux_.dbv_lut_4ch_matrix_enable = false;
        als_aux_.dbv_lut_panel_dc_mode = 0;
        als_aux_.dbv_lut_loaded_external = false;
    }

    static int64_t ResolveDbvLutPollTtlNs() noexcept
    {
        return ResolveEnvMsClamped("DIJUN_ALS_DBV_LUT_TTL_MS", kBoledDbvLutPollTtlNs / 1000000LL, 0LL, 60000LL);
    }

    /* Hot-reloadable external DBV self-leakage calibration LUT (/vendor/etc/dijun/als_dbv_floor_lut.conf).
     * Fail-closed: symlinks (O_NOFOLLOW), malformed syntax, out-of-range values, or non-monotonic
     * DBV/floor tables safely fall back to built-in empirical defaults. */
    void RefreshBoledDbvLutLocked(int64_t mono_now) noexcept
    {
        if (als_aux_.dbv_lut_count == 0U) {
            ResetBoledDbvLutToDefaultLocked();
        }
        const int64_t ttl_ns = ResolveDbvLutPollTtlNs();
        if (ttl_ns > 0LL && als_aux_.dbv_lut_poll_mono_ns > 0LL &&
            mono_now >= als_aux_.dbv_lut_poll_mono_ns &&
            (mono_now - als_aux_.dbv_lut_poll_mono_ns) < ttl_ns) {
            return;
        }
        als_aux_.dbv_lut_poll_mono_ns = mono_now;

        const char *lpath = ::getenv("DIJUN_ALS_DBV_LUT_PATH");
        if (lpath == nullptr || lpath[0] == '\0') {
            lpath = kDefaultAlsDbvLutPath;
        }
        struct stat st {};
        if (::lstat(lpath, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 4096) {
            if (als_aux_.dbv_lut_loaded_external || als_aux_.dbv_lut_size != -1) {
                ResetBoledDbvLutToDefaultLocked();
                als_aux_.dbv_lut_size = -1;
                als_aux_.dbv_lut_mtime = 0;
                als_aux_.dbv_lut_mtime_nsec = 0L;
                als_aux_.dbv_lut_ino = 0;
            }
            return;
        }
        if (st.st_size == als_aux_.dbv_lut_size &&
            st.st_ino == als_aux_.dbv_lut_ino &&
            st.st_mtim.tv_sec == als_aux_.dbv_lut_mtime &&
            st.st_mtim.tv_nsec == als_aux_.dbv_lut_mtime_nsec) {
            return;
        }

        int fd = ::open(lpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            ResetBoledDbvLutToDefaultLocked();
            als_aux_.dbv_lut_size = -1;
            als_aux_.dbv_lut_mtime = 0;
            als_aux_.dbv_lut_mtime_nsec = 0L;
            als_aux_.dbv_lut_ino = 0;
            return;
        }
        struct stat fst {};
        if (::fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size <= 0 || fst.st_size > 4096) {
            ::close(fd);
            ResetBoledDbvLutToDefaultLocked();
            als_aux_.dbv_lut_size = -1;
            als_aux_.dbv_lut_mtime = 0;
            als_aux_.dbv_lut_mtime_nsec = 0L;
            als_aux_.dbv_lut_ino = 0;
            return;
        }
        als_aux_.dbv_lut_size = fst.st_size;
        als_aux_.dbv_lut_ino = fst.st_ino;
        als_aux_.dbv_lut_mtime = fst.st_mtim.tv_sec;
        als_aux_.dbv_lut_mtime_nsec = fst.st_mtim.tv_nsec;

        char buf[4098] {};
        ssize_t n = ::read(fd, buf, 4097U);
        ::close(fd);
        if (n <= 0 || n > 4096) {
            ResetBoledDbvLutToDefaultLocked();
            return;
        }
        buf[n] = '\0';

        AlsAuxHandles::BoledDbvPoint parsed[kBoledDbvLutMaxPoints] {};
        size_t pcnt = 0U;
        float parsed_slope = kBoledLuxPerCount;
        float parsed_margin = kBoledIndoorMarginRaw;
        float parsed_back_min = kBackHandoverEnterLux;
        float parsed_back_exit = kBackHandoverExitLux;
        bool parsed_4ch_matrix = false;
        int parsed_dc_mode = 0;
        bool syntax_ok = true;
        auto is_valid_tail = [](const char *p) noexcept -> bool {
            if (p == nullptr) {
                return false;
            }
            while (*p == ' ' || *p == '\t' || *p == '\r') {
                ++p;
            }
            return (*p == '\0' || *p == '#');
        };

        char *line = buf;
        while (*line != '\0') {
            char *eol = std::strchr(line, '\n');
            if (eol != nullptr) {
                *eol++ = '\0';
            }
            while (*line == ' ' || *line == '\t' || *line == '\r') {
                ++line;
            }
            if (*line != '\0' && *line != '#') {
                if (std::strncmp(line, "point=", 6) == 0) {
                    if (pcnt >= kBoledDbvLutMaxPoints) {
                        syntax_ok = false;
                        break;
                    }
                    char *end1 = nullptr;
                    float dbv_v = ::strtof(line + 6, &end1);
                    if (end1 == (line + 6) || *end1 != ',') {
                        syntax_ok = false;
                        break;
                    }
                    char *end2 = nullptr;
                    float fl_v = ::strtof(end1 + 1, &end2);
                    if (end2 == (end1 + 1) || !is_valid_tail(end2) ||
                        !IsFiniteFloat(dbv_v) || !IsFiniteFloat(fl_v) ||
                        dbv_v < 0.0f || dbv_v > kDefaultBacklightMax || fl_v < 0.0f || fl_v > 120000.0f) {
                        syntax_ok = false;
                        break;
                    }
                    if (pcnt > 0U && (dbv_v <= parsed[pcnt - 1U].dbv || fl_v < parsed[pcnt - 1U].floor_raw)) {
                        /* Must be strictly increasing DBV and monotonic non-decreasing floor */
                        syntax_ok = false;
                        break;
                    }
                    parsed[pcnt].dbv = dbv_v;
                    parsed[pcnt].floor_raw = fl_v;
                    ++pcnt;
                } else if (std::strncmp(line, "lux_per_count=", 14) == 0) {
                    char *endp = nullptr;
                    float v = ::strtof(line + 14, &endp);
                    if (endp == (line + 14) || !is_valid_tail(endp) ||
                        !IsFiniteFloat(v) || v < 0.005f || v > 0.25f) {
                        syntax_ok = false;
                        break;
                    }
                    parsed_slope = v;
                } else if (std::strncmp(line, "indoor_boled_margin=", 20) == 0) {
                    char *endp = nullptr;
                    float v = ::strtof(line + 20, &endp);
                    if (endp == (line + 20) || !is_valid_tail(endp) ||
                        !IsFiniteFloat(v) || v < 0.0f || v > 5000.0f) {
                        syntax_ok = false;
                        break;
                    }
                    parsed_margin = v;
                } else if (std::strncmp(line, "indoor_back_min_lux=", 20) == 0) {
                    char *endp = nullptr;
                    float v = ::strtof(line + 20, &endp);
                    if (endp == (line + 20) || !is_valid_tail(endp) ||
                        !IsFiniteFloat(v) || v < 0.5f || v > 50.0f) {
                        syntax_ok = false;
                        break;
                    }
                    parsed_back_min = v;
                } else if (std::strncmp(line, "indoor_back_exit_lux=", 21) == 0) {
                    char *endp = nullptr;
                    float v = ::strtof(line + 21, &endp);
                    if (endp == (line + 21) || !is_valid_tail(endp) ||
                        !IsFiniteFloat(v) || v < 0.2f || v > 50.0f) {
                        syntax_ok = false;
                        break;
                    }
                    parsed_back_exit = v;
                } else if (std::strncmp(line, "als_4ch_matrix=", 15) == 0) {
                    char *endp = nullptr;
                    long v = std::strtol(line + 15, &endp, 10);
                    if (endp == (line + 15) || !is_valid_tail(endp) || (v != 0L && v != 1L)) {
                        syntax_ok = false;
                        break;
                    }
                    parsed_4ch_matrix = (v == 1L);
                } else if (std::strncmp(line, "panel_dc_table_mode=", 20) == 0) {
                    char *endp = nullptr;
                    long v = std::strtol(line + 20, &endp, 10);
                    if (endp == (line + 20) || !is_valid_tail(endp) || v < 0L || v > 2L) {
                        syntax_ok = false;
                        break;
                    }
                    parsed_dc_mode = static_cast<int>(v);
                } else {
                    /* Fail-closed on unknown keys or malformed lines */
                    syntax_ok = false;
                    break;
                }
            }
            if (eol == nullptr) {
                break;
            }
            line = eol;
        }

        if (!syntax_ok || pcnt < 2U || parsed_back_exit >= parsed_back_min) {
            ResetBoledDbvLutToDefaultLocked();
            BridgeWarnLog(500U, "als-dbv-lut reject path=%s fallback=default", lpath);
            return;
        }
        for (size_t i = 0U; i < pcnt; ++i) {
            als_aux_.dbv_lut_pts[i] = parsed[i];
        }
        als_aux_.dbv_lut_count = pcnt;
        als_aux_.dbv_lut_lux_per_count = parsed_slope;
        als_aux_.dbv_lut_indoor_margin = parsed_margin;
        als_aux_.dbv_lut_back_min_lux = parsed_back_min;
        als_aux_.dbv_lut_back_exit_lux = parsed_back_exit;
        als_aux_.dbv_lut_4ch_matrix_enable = parsed_4ch_matrix;
        als_aux_.dbv_lut_panel_dc_mode = parsed_dc_mode;
        als_aux_.dbv_lut_loaded_external = true;
        BridgeDiagLog("als-dbv-lut loaded path=%s pts=%zu slope=%.4f margin=%.1f back_min=%.1f 4ch=%d dc_mode=%d",
                      lpath, pcnt, parsed_slope, parsed_margin, parsed_back_min,
                      parsed_4ch_matrix ? 1 : 0, parsed_dc_mode);
    }

    float ComputeBoledOledFloorLocked(float bri_norm) const noexcept
    {
        const AlsAuxHandles::BoledDbvPoint *base_pts =
            (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_pts : DefaultDbvLutPoints();
        const size_t base_cnt =
            (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_count : kDefaultDbvLutCount;
        if (!als_aux_.panel_dc_mode || !IsFiniteFloat(bri_norm) || bri_norm <= 0.0f) {
            return InterpolateDbvFloorTable(base_pts, base_cnt, bri_norm);
        }
        /* Build a strictly monotonic, minimum-slope-preserving upper envelope for DC dimming so
         * piecewise oscillations in dc(dbv*2047/5460)/pwm(dbv) can never create negative slopes
         * or violate the strict negative-feedback invariant d(floor)/d(bri_norm) >= min_slope. */
        double min_slope = -1.0;
        for (size_t i = 1U; i < base_cnt; ++i) {
            const double span = static_cast<double>(base_pts[i].dbv) - static_cast<double>(base_pts[i - 1U].dbv);
            if (span > 1e-3) {
                double s = (static_cast<double>(base_pts[i].floor_raw) -
                            static_cast<double>(base_pts[i - 1U].floor_raw)) /
                           (span / static_cast<double>(kDefaultBacklightMax));
                if (s < 0.0) {
                    s = 0.0;
                }
                if (min_slope < 0.0 || s < min_slope) {
                    min_slope = s;
                }
            }
        }
        if (min_slope < 0.0) {
            min_slope = 0.0;
        }
        const auto &pwm_pts = StockO2sPwmLeakagePoints();
        const auto &dc_pts = StockO2sDcLeakagePoints();
        float raw_k[96] {};
        size_t rk = 0U;
        auto push_knot = [&](float k) {
            if (rk < 96U && IsFiniteFloat(k) && k >= 0.0f && k <= kDefaultBacklightMax) {
                raw_k[rk++] = k;
            }
        };
        push_knot(0.0f);
        push_knot(1.0f);
        push_knot(kDefaultBacklightMax);
        for (size_t i = 0U; i < base_cnt; ++i) {
            push_knot(base_pts[i].dbv);
        }
        for (size_t i = 0U; i < kStockO2sPwmPointCount; ++i) {
            push_knot(pwm_pts[i].dbv);
        }
        for (size_t i = 0U; i < kStockO2sDcPointCount; ++i) {
            push_knot(dc_pts[i].dbv * (5460.0f / 2047.0f));
        }
        for (size_t i = 1U; i < rk; ++i) {
            const float key = raw_k[i];
            size_t j = i;
            while (j > 0U && raw_k[j - 1U] > key) {
                raw_k[j] = raw_k[j - 1U];
                --j;
            }
            raw_k[j] = key;
        }
        AlsAuxHandles::BoledDbvPoint env[96] {};
        size_t ec = 0U;
        for (size_t i = 0U; i < rk; ++i) {
            const float k = raw_k[i];
            const bool is_end = (k == kDefaultBacklightMax);
            if (ec > 0U && !is_end && (k - env[ec - 1U].dbv) < 0.5f) {
                continue;
            }
            if (ec > 0U && is_end && (k - env[ec - 1U].dbv) < 0.5f) {
                --ec;
            }
            const float pf = InterpolateDbvFloorTable(base_pts, base_cnt, k / kDefaultBacklightMax);
            double v = static_cast<double>(pf);
            if (k > 0.0f) {
                const float ratio = ComputeStockO2sDcToPwmRatio(k);
                if (ratio > 1.0f) {
                    v *= static_cast<double>(ratio);
                }
            }
            if (ec > 0U) {
                const double pk = static_cast<double>(env[ec - 1U].dbv);
                const double pv = static_cast<double>(env[ec - 1U].floor_raw);
                const double vmin = pv + min_slope * (static_cast<double>(k) - pk) /
                                             static_cast<double>(kDefaultBacklightMax);
                if (v < vmin) {
                    v = vmin;
                }
            }
            env[ec].dbv = k;
            env[ec].floor_raw = static_cast<float>(v);
            ++ec;
        }
        return InterpolateDbvFloorTable(env, ec, bri_norm);
    }

    static bool IsAls4ChMatrixEnabled() noexcept
    {
        /* Fail-closed default OFF until live LightBoled/Cct payload[0..7] dump confirms [C,R,G,B] layout. */
        const char *env = ::getenv("DIJUN_ALS_4CH_MATRIX");
        return (env != nullptr && std::strcmp(env, "1") == 0);
    }

    bool IsAls4ChMatrixEnabledLocked() const noexcept
    {
        const char *env = ::getenv("DIJUN_ALS_4CH_MATRIX");
        if (env != nullptr && env[0] != '\0') {
            return (std::strcmp(env, "1") == 0);
        }
        return als_aux_.dbv_lut_4ch_matrix_enable;
    }

    void UnmapAlsCwbRoiLocked() noexcept
    {
        if (als_aux_.roi_shm_ptr != nullptr && als_aux_.roi_shm_len > 0U) {
            (void)::munmap(const_cast<struct dijun_als_cwb_roi_v1 *>(als_aux_.roi_shm_ptr), als_aux_.roi_shm_len);
        }
        als_aux_.roi_shm_ptr = nullptr;
        als_aux_.roi_shm_len = 0U;
        als_aux_.roi_shm_ino = 0;
        als_aux_.roi_mapped_path[0] = '\0';
        als_aux_.roi_open_try_mono_ns = 0LL;
    }

    bool ReadFreshAlsCwbRoiLocked(int64_t mono_now, struct dijun_als_cwb_roi_v1 *out_roi) noexcept
    {
        if (out_roi == nullptr || mono_now <= 0LL) {
            return false;
        }
        const char *env_path = ::getenv(DIJUN_ALS_CWB_ROI_ENV_PATH);
        const char *path = (env_path != nullptr && env_path[0] == '/') ? env_path : DIJUN_ALS_CWB_ROI_PATH;
        if (std::strstr(path, "..") != nullptr || std::strlen(path) >= sizeof(als_aux_.roi_mapped_path)) {
            return false;
        }
        if (als_aux_.roi_shm_ptr != nullptr && std::strcmp(als_aux_.roi_mapped_path, path) != 0) {
            UnmapAlsCwbRoiLocked();
        }
        if (als_aux_.roi_shm_ptr != nullptr) {
            struct stat st {};
            if (::lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
                st.st_ino != als_aux_.roi_shm_ino || st.st_size < static_cast<off_t>(sizeof(struct dijun_als_cwb_roi_v1))) {
                UnmapAlsCwbRoiLocked();
            }
        }
        if (als_aux_.roi_shm_ptr == nullptr) {
            int64_t el = 0LL;
            if (als_aux_.roi_open_try_mono_ns > 0LL &&
                SafeElapsedNs(mono_now, als_aux_.roi_open_try_mono_ns, &el) &&
                el < 200000000LL) {
                return false;
            }
            als_aux_.roi_open_try_mono_ns = mono_now;
            int fd = ::open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) {
                return false;
            }
            struct stat fst {};
            if (::fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
                fst.st_size < static_cast<off_t>(sizeof(struct dijun_als_cwb_roi_v1)) ||
                fst.st_size > 65536) {
                ::close(fd);
                return false;
            }
            const size_t mlen = static_cast<size_t>(fst.st_size);
            void *mapped = ::mmap(nullptr, mlen, PROT_READ, MAP_SHARED, fd, 0);
            ::close(fd);
            if (mapped == MAP_FAILED) {
                return false;
            }
            als_aux_.roi_shm_ptr = static_cast<const struct dijun_als_cwb_roi_v1 *>(mapped);
            als_aux_.roi_shm_len = mlen;
            als_aux_.roi_shm_ino = fst.st_ino;
            std::snprintf(als_aux_.roi_mapped_path, sizeof(als_aux_.roi_mapped_path), "%s", path);
        }

        struct dijun_als_cwb_roi_v1 rec {};
        if (dijun_als_cwb_read_seqlock(als_aux_.roi_shm_ptr, &rec) != 0) {
            return false;
        }
        if ((rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0U) {
            return false;
        }
        if (rec.mono_ts_ns == 0ULL || static_cast<uint64_t>(mono_now) < rec.mono_ts_ns) {
            return false;
        }
        const uint64_t age_ns = static_cast<uint64_t>(mono_now) - rec.mono_ts_ns;
        if (age_ns > static_cast<uint64_t>(DIJUN_ALS_CWB_STALE_TIMEOUT_NS)) {
            return false;
        }
        *out_roi = rec;
        return true;
    }

    /* R8-r10 Stage 1D: Compute effective OLED self-leakage floor using live (821, 230) ROI
     * pixels when fresh (<= 500 ms), CRC-verified, and VALID. Fail-Closed to full-white
     * als_dbv_floor_lut.conf envelope on any timeout/error, and strictly enforce
     * leak_c >= 0.15 * floor_white(dbv) to guarantee negative-feedback stability. */
    float ComputeBoledEffectiveOledFloorLocked(int64_t mono_now, float eff_bri_norm,
                                               bool *out_roi_used = nullptr,
                                               float *out_roi_frac = nullptr) noexcept
    {
        if (out_roi_used != nullptr) {
            *out_roi_used = false;
        }
        if (out_roi_frac != nullptr) {
            *out_roi_frac = 1.0f;
        }
        const float floor_white = ComputeBoledOledFloorLocked(eff_bri_norm);
        if (!IsFiniteFloat(eff_bri_norm) || eff_bri_norm <= 0.0f ||
            !IsFiniteFloat(floor_white) || floor_white <= 0.0f) {
            return floor_white;
        }
        struct dijun_als_cwb_roi_v1 roi {};
        if (!ReadFreshAlsCwbRoiLocked(mono_now, &roi)) {
            als_aux_.roi_fallback_count++;
            als_aux_.roi_last_leak_frac = 1.0f;
            return floor_white;
        }
        /* Conservative DBV envelope: take max(current_panel_bri, roi.dbv_raw/16383) so a
         * lagging ROI snapshot during backlight ramp-up never underestimates OLED leakage. */
        const float roi_bri_norm = static_cast<float>(roi.dbv_raw) / kDefaultBacklightMax;
        const float ref_bri_norm = (roi_bri_norm > eff_bri_norm) ? roi_bri_norm : eff_bri_norm;
        const float ref_floor_white = (ref_bri_norm > eff_bri_norm)
                                          ? ComputeBoledOledFloorLocked(ref_bri_norm)
                                          : floor_white;
        const float frac = dijun_als_cwb_compute_leak_fraction(&roi);
        float leak_c = ref_floor_white * frac;
        const float min_floor = floor_white * DIJUN_ALS_CWB_MIN_LEAK_FRAC;
        if (!IsFiniteFloat(leak_c) || leak_c < min_floor) {
            leak_c = min_floor;
        }
        if (leak_c > ref_floor_white) {
            leak_c = ref_floor_white;
        }
        als_aux_.roi_hit_count++;
        als_aux_.roi_last_leak_frac = frac;
        if (out_roi_used != nullptr) {
            *out_roi_used = true;
        }
        if (out_roi_frac != nullptr) {
            *out_roi_frac = frac;
        }
        return leak_c;
    }

    /* Stock OS4 tcs3720.json dual-IR 4-channel (C, R, G, B) -> lux matrix.
     * Note: in stock dijun tcs3720.json both .coef and .coef2 store identical lo/hi 4-tuples
     * while .coef (ir_thres=0.087) and .coef2 (ir_thres=0.10) differ across tables. */
    static bool ComputeTcs3720DualIrLux(float c, float r, float g, float b, bool use_coef2,
                                        float *out_lux, bool *out_high_ir = nullptr) noexcept
    {
        if (out_lux == nullptr || !IsFiniteFloat(c) || !IsFiniteFloat(r) ||
            !IsFiniteFloat(g) || !IsFiniteFloat(b)) {
            return false;
        }
        if (c <= 0.0f || r < 0.0f || g < 0.0f || b < 0.0f || (r + g + b) <= 0.0f ||
            c > 1e7f || r > 1e7f || g > 1e7f || b > 1e7f) {
            return false;
        }
        const float ch_cap = c * 1.05f;
        if (r > ch_cap || g > ch_cap || b > ch_cap) {
            return false;
        }
        float ir = (r + g + b - c) * 0.5f;
        if (ir < 0.0f) {
            ir = 0.0f;
        }
        const float ir_ratio = ir / c;
        const float ir_thres = use_coef2 ? 0.10f : 0.087f;
        const bool high_ir = (ir_ratio > ir_thres);
        if (out_high_ir != nullptr) {
            *out_high_ir = high_ir;
        }
        static constexpr float kCoef1Lo[4] = { 0.060093792f, -0.048240809f, 0.044676626f, -0.068216814f };
        static constexpr float kCoef1Hi[4] = { 0.060093792f, -0.048240809f, 0.044676626f, -0.068216814f };
        static constexpr float kCoef2Lo[4] = { 0.059395556f, -0.034094377f, 0.070594439f, -0.127335445f };
        static constexpr float kCoef2Hi[4] = { 0.059395556f, -0.034094377f, 0.070594439f, -0.127335445f };
        const float *w = use_coef2 ? (high_ir ? kCoef2Hi : kCoef2Lo) : (high_ir ? kCoef1Hi : kCoef1Lo);
        float lux = w[0] * c + w[1] * r + w[2] * g + w[3] * b;
        if (!IsFiniteFloat(lux)) {
            return false;
        }
        if (lux < 0.0f) {
            lux = 0.0f;
        }
        if (lux > kBoledCompensatedMaxLux) {
            lux = kBoledCompensatedMaxLux;
        }
        *out_lux = lux;
        return true;
    }

    /* Convert OLED-subtracted LightBoled net counts to lux. When DIJUN_ALS_4CH_MATRIX=1 and
     * a matching 4-channel TCS3720 sample is valid, applies the dual-IR 4-channel matrix with
     * floor subtracted at max(base_slope, 0.042) (stock o2s white-OLED max lux4/C is 0.04197)
     * so d(lux)/d(DBV) <= 0 holds strictly for all spectra without self-excitation. */
    float ComputeBoledNetLuxLocked(float clamped_raw, float threshold_raw, float base_slope) const noexcept
    {
        if (!IsFiniteFloat(clamped_raw) || !IsFiniteFloat(threshold_raw) || clamped_raw <= threshold_raw) {
            return 0.0f;
        }
        float lux = (clamped_raw - threshold_raw) * base_slope;
        if (IsAls4ChMatrixEnabledLocked() && als_aux_.boled_4ch_valid) {
            const float c = als_aux_.boled_last_4ch[0];
            const float lux4 = als_aux_.boled_4ch_lux;
            if (IsFiniteFloat(c) && c > 1.0f && IsFiniteFloat(lux4) && lux4 >= 0.0f) {
                const float ref = (clamped_raw > c) ? clamped_raw : c;
                if (AbsDiff(clamped_raw, c) <= (ref * 0.25f + 50.0f)) {
                    const float floor_slope = (base_slope > 0.042f) ? base_slope : 0.042f;
                    const float scaled_lux4 = (lux4 / c) * clamped_raw;
                    const float net_4ch = scaled_lux4 - threshold_raw * floor_slope;
                    lux = (net_4ch > 0.0f) ? net_4ch : 0.0f;
                }
            }
        }
        if (lux > kBoledCompensatedMaxLux) {
            lux = kBoledCompensatedMaxLux;
        }
        return lux;
    }

    static bool ParsePanelDcModeText(const char *buf) noexcept
    {
        if (buf == nullptr) {
            return false;
        }
        const char *p = buf;
        while (*p != '\0') {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                ++p;
            }
            if (*p == '\0') {
                break;
            }
            const char *val = nullptr;
            if (std::strncmp(p, "dc_mode[08]:", 12U) == 0) {
                val = p + 12U;
            } else if (std::strncmp(p, "dc_mode:", 8U) == 0) {
                val = p + 8U;
            }
            if (val != nullptr) {
                while (*val == ' ' || *val == '\t') {
                    ++val;
                }
                char *endp = nullptr;
                long v = std::strtol(val, &endp, 10);
                if (endp != val && v > 0L) {
                    return true;
                }
                return false;
            }
            while (*p != '\0' && *p != '\n') {
                ++p;
            }
        }
        return false;
    }

    bool ReadPanelDcModeLocked(int64_t mono_now) noexcept
    {
        int mode_override = als_aux_.dbv_lut_panel_dc_mode;
        const char *env_mode = ::getenv("DIJUN_ALS_PANEL_DC_MODE");
        if (env_mode != nullptr && env_mode[0] != '\0') {
            char *ep = nullptr;
            long mv = std::strtol(env_mode, &ep, 10);
            if (ep != env_mode && *ep == '\0' && mv >= 0L && mv <= 2L) {
                mode_override = static_cast<int>(mv);
            }
        }
        if (mode_override == 1) {
            als_aux_.panel_dc_mode = false;
            return false;
        }
        if (mode_override == 2) {
            als_aux_.panel_dc_mode = true;
            return true;
        }
        int64_t el = 0LL;
        if (als_aux_.panel_dc_cache_mono_ns > 0LL &&
            SafeElapsedNs(mono_now, als_aux_.panel_dc_cache_mono_ns, &el) &&
            el < kPanelDcModeCacheTtlNs) {
            return als_aux_.panel_dc_mode;
        }
        als_aux_.panel_dc_cache_mono_ns = mono_now;
        const char *env = ::getenv("DIJUN_PANEL_DC_MODE_PATH");
        const char *path = (env != nullptr && env[0] != '\0') ? env : kDefaultPanelDcModePath;
        int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            als_aux_.panel_dc_mode = false;
            return false;
        }
        char buf[1024] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            als_aux_.panel_dc_mode = false;
            return false;
        }
        buf[n] = '\0';
        als_aux_.panel_dc_mode = ParsePanelDcModeText(buf);
        return als_aux_.panel_dc_mode;
    }

    static constexpr size_t kStockO2sPwmPointCount = 31U;
    static constexpr size_t kStockO2sDcPointCount = 24U;

    static const AlsAuxHandles::BoledDbvPoint (&StockO2sPwmLeakagePoints() noexcept)[kStockO2sPwmPointCount]
    {
        static constexpr AlsAuxHandles::BoledDbvPoint kPwmPts[kStockO2sPwmPointCount] = {
            {   0.0f,     0.000000f}, {  15.0f,   139.687241f}, {  83.0f,   600.909119f},
            { 132.0f,   778.692871f}, { 206.0f,  1332.870239f}, { 314.0f,  1938.350830f},
            { 412.0f,  2718.313721f}, { 500.0f,  3025.625488f}, { 600.0f,  3427.416748f},
            { 700.0f,  3795.175293f}, { 800.0f,  4202.045898f}, { 900.0f,  4754.191406f},
            {1000.0f,  5317.003906f}, {1100.0f,  5904.452637f}, {1200.0f,  6627.524414f},
            {1300.0f,  7253.323242f}, {1500.0f,  8322.057617f}, {1700.0f,  8907.219727f},
            {1900.0f,  9655.181641f}, {2200.0f, 10898.398438f}, {2500.0f, 12054.754883f},
            {2800.0f, 13523.501953f}, {3100.0f, 15349.956055f}, {3400.0f, 16791.097656f},
            {3700.0f, 18556.787109f}, {4000.0f, 20542.744141f}, {4095.0f, 21275.267578f},
            {4400.0f, 22589.744141f}, {4750.0f, 23851.822266f}, {5100.0f, 26016.332031f},
            {5460.0f, 27505.798828f},
        };
        return kPwmPts;
    }

    static const AlsAuxHandles::BoledDbvPoint (&StockO2sDcLeakagePoints() noexcept)[kStockO2sDcPointCount]
    {
        static constexpr AlsAuxHandles::BoledDbvPoint kDcPts[kStockO2sDcPointCount] = {
            {   0.0f,     0.0f}, {  10.0f,   267.5f}, {  50.0f,   875.5f}, { 100.0f,  1639.5f},
            { 150.0f,  2415.0f}, { 200.0f,  3181.0f}, { 250.0f,  3912.5f}, { 300.0f,  4731.5f},
            { 350.0f,  5504.5f}, { 400.0f,  6368.0f}, { 450.0f,  7268.0f}, { 500.0f,  8025.0f},
            { 550.0f,  8736.0f}, { 600.0f,  9494.0f}, { 650.0f, 10207.5f}, { 800.0f, 12508.5f},
            { 950.0f, 14779.0f}, {1100.0f, 17099.0f}, {1250.0f, 19337.0f}, {1400.0f, 21622.5f},
            {1550.0f, 23910.5f}, {1700.0f, 26125.5f}, {1850.0f, 28386.0f}, {2047.0f, 30600.0f},
        };
        return kDcPts;
    }

    /* Stock OS4 lightSensorConfig.json panel_Info_cali_ori (31 pts, 14-bit DBV 0..5460) and
     * panel_Info_cali_ori_dc (24 pts, legacy 11-bit DBV 0..2047). When dc_mode is true, input
     * 14-bit DBV is normalized by (2047 / 5460) to prevent the ~3x unit-mismatch jump at DBV=1000. */
    static float ComputeStockO2sPanelLeakageClear(float dbv, bool dc_mode) noexcept
    {
        if (!IsFiniteFloat(dbv) || dbv <= 0.0f) {
            return 0.0f;
        }
        if (dbv > kDefaultBacklightMax) {
            dbv = kDefaultBacklightMax;
        }
        const AlsAuxHandles::BoledDbvPoint *pts = dc_mode ? StockO2sDcLeakagePoints() : StockO2sPwmLeakagePoints();
        const size_t cnt = dc_mode ? kStockO2sDcPointCount : kStockO2sPwmPointCount;
        const float x = dc_mode ? (dbv * (2047.0f / 5460.0f)) : dbv;
        if (x <= pts[cnt - 1U].dbv) {
            for (size_t i = 1U; i < cnt; ++i) {
                if (x <= pts[i].dbv) {
                    const float span = pts[i].dbv - pts[i - 1U].dbv;
                    if (span <= 1e-3f) {
                        return pts[i].floor_raw;
                    }
                    const float t = (x - pts[i - 1U].dbv) / span;
                    return pts[i - 1U].floor_raw + t * (pts[i].floor_raw - pts[i - 1U].floor_raw);
                }
            }
        }
        const float slope = (pts[cnt - 1U].floor_raw - pts[cnt - 2U].floor_raw) /
                            (pts[cnt - 1U].dbv - pts[cnt - 2U].dbv);
        return pts[cnt - 1U].floor_raw + (x - pts[cnt - 1U].dbv) * slope;
    }

    static float ComputeStockO2sDcToPwmRatio(float dbv) noexcept
    {
        if (!IsFiniteFloat(dbv) || dbv <= 0.0f) {
            return 1.0f;
        }
        const float pwm = ComputeStockO2sPanelLeakageClear(dbv, false);
        const float dc = ComputeStockO2sPanelLeakageClear(dbv, true);
        if (pwm <= 1e-3f || !IsFiniteFloat(dc)) {
            return 1.0f;
        }
        float ratio = dc / pwm;
        if (ratio < 0.5f) {
            ratio = 0.5f;
        }
        if (ratio > 2.0f) {
            ratio = 2.0f;
        }
        return ratio;
    }

    static float ComputeBoledOledFloor(float bri_norm) noexcept
    {
        const auto &def = DefaultDbvLutPoints();
        return InterpolateDbvFloorTable(def, kDefaultDbvLutCount, bri_norm);
    }

    static float Median3Float(float a, float b, float c) noexcept
    {
        if (a > b) {
            const float t = a;
            a = b;
            b = t;
        }
        if (b > c) {
            const float t = b;
            b = c;
            c = t;
        }
        if (a > b) {
            b = a;
        }
        return b;
    }

    static float ClampBoledRawPhysical(float boled_raw) noexcept
    {
        if (!IsFiniteFloat(boled_raw) || boled_raw <= 0.0f) {
            return 0.0f;
        }
        return (boled_raw > kBoledRawPhysicalMax) ? kBoledRawPhysicalMax : boled_raw;
    }

    /* Strictly monotonic OLED-subtracted ambient lux mapping using calibrated TCS3720
     * count-to-lux slope (kBoledLuxPerCount = 0.045 lux/count; zero positive feedback),
     * with R3.5 physical raw and lux upper-bound clamping. */
    static float ComputeOledCompensatedBoledLux(float boled_raw, float bri_norm) noexcept
    {
        const float floor_raw = ComputeBoledOledFloor(bri_norm);
        const float clamped_raw = ClampBoledRawPhysical(boled_raw);
        if (clamped_raw <= floor_raw) {
            return 0.0f;
        }
        const float lux = (clamped_raw - floor_raw) * kBoledLuxPerCount;
        return (lux > kBoledCompensatedMaxLux) ? kBoledCompensatedMaxLux : lux;
    }

    void RecordBoledRawSampleLocked(float raw_in, int64_t mono_now) noexcept
    {
        /* R8-r7: Reject hardware overflow samples (> kBoledRawPhysicalMax, e.g. 1,154,016)
         * instead of clamping them to 1,000,000 and poisoning the 3-frame median window. */
        if (!IsFiniteFloat(raw_in) || raw_in < 0.0f || raw_in > kBoledRawPhysicalMax) {
            return;
        }
        const float clamped = ClampBoledRawPhysical(raw_in);
        if (als_aux_.boled_hist_count > 0U &&
            mono_now == als_aux_.boled_last_recorded_mono_ns &&
            AbsDiff(clamped, als_aux_.boled_last_recorded_raw) <= 1e-3f) {
            return;
        }
        if (als_aux_.boled_hist_count > 0U && mono_now < als_aux_.boled_last_recorded_mono_ns) {
            als_aux_.boled_hist_count = 0U;
            als_aux_.boled_hist_head = 0U;
        }
        als_aux_.boled_hist_raw[als_aux_.boled_hist_head] = clamped;
        als_aux_.boled_hist_mono_ns[als_aux_.boled_hist_head] = mono_now;
        als_aux_.boled_hist_head = (als_aux_.boled_hist_head + 1U) % kBoledHistCap;
        if (als_aux_.boled_hist_count < kBoledHistCap) {
            als_aux_.boled_hist_count++;
        }
        als_aux_.boled_last_recorded_mono_ns = mono_now;
        als_aux_.boled_last_recorded_raw = clamped;
    }

    /* R3.5 LightBoled raw spike/outlier median-3 rejection + physical ceiling clamp:
     *   - Rejects isolated single-frame hardware overflow spikes (e.g. 759,280 raw -> 30,955 lux)
     *     via 3-sample sliding median within 2.5s and 2-sample 6x unconfirmed jump guard.
     *   - Rejects unconfirmed sparse single-frame >700,000 overflow spikes until 2 consecutive frames.
     *   - Preserves genuine sustained flashlight/sunlight boost (>=2 frames or cross-confirmed). */
    float FilterBoledRawForFusionLocked(int64_t mono_now, int64_t sample_mono_ns,
                                        float boled_raw, bool cross_confirmed) noexcept
    {
        if (!IsFiniteFloat(boled_raw) || boled_raw <= 0.0f) {
            return 0.0f;
        }
        const bool is_overflow = (boled_raw > kBoledRawPhysicalMax);
        const float clamped = ClampBoledRawPhysical(boled_raw);
        if (clamped <= 0.0f) {
            return 0.0f;
        }
        const int64_t rec_ts = (sample_mono_ns > 0LL) ? sample_mono_ns : mono_now;
        if (!is_overflow || cross_confirmed) {
            RecordBoledRawSampleLocked(clamped, rec_ts);
        }
        if (cross_confirmed) {
            return clamped;
        }
        float recent[kBoledHistCap] {};
        size_t n = 0U;
        const size_t total = als_aux_.boled_hist_count;
        const size_t oldest = (total < kBoledHistCap) ? 0U : als_aux_.boled_hist_head;
        for (size_t i = 0U; i < total; ++i) {
            const size_t idx = (oldest + i) % kBoledHistCap;
            const int64_t ts = als_aux_.boled_hist_mono_ns[idx];
            if (mono_now >= ts && (mono_now - ts) <= kBoledSpikeWindowNs) {
                recent[n++] = als_aux_.boled_hist_raw[idx];
            }
        }
        if (is_overflow) {
            if (n >= 3U) {
                const float med = Median3Float(recent[n - 3U], recent[n - 2U], recent[n - 1U]);
                if (med <= kBoledUnconfirmedSpikeRaw) {
                    return med;
                }
            }
            for (size_t i = n; i > 0U; --i) {
                if (recent[i - 1U] <= kBoledUnconfirmedSpikeRaw) {
                    return recent[i - 1U];
                }
            }
            return (als_aux_.boled_baseline_lux > 0.0f &&
                    als_aux_.boled_baseline_lux < kBoledBoostStartLux)
                       ? als_aux_.boled_baseline_lux
                       : 0.0f;
        }
        if (n >= 3U) {
            const float a = recent[n - 3U];
            const float b = recent[n - 2U];
            const float c = recent[n - 1U];
            const float med = Median3Float(a, b, c);
            /* R2 hardening: unconfirmed >700k hardware overflow bursts (even 2 consecutive frames)
             * require all 3 frames in window >700k before takeover; <=700k real flashlights still
             * pass immediately on frame 2 via median-3. */
            if (clamped > kBoledUnconfirmedSpikeRaw &&
                !(a > kBoledUnconfirmedSpikeRaw && b > kBoledUnconfirmedSpikeRaw &&
                  c > kBoledUnconfirmedSpikeRaw)) {
                const float min_ab = (a < b) ? a : b;
                const float min_abc = (min_ab < c) ? min_ab : c;
                return (min_abc <= kBoledUnconfirmedSpikeRaw) ? min_abc : 0.0f;
            }
            if (clamped >= kBoledExtremeDirectStartRaw &&
                (med < kBoledBoostStartLux || clamped > med * kBoledSpikeJumpRatio)) {
                return med;
            }
            return clamped;
        }
        if (n == 2U) {
            const float prev = recent[0];
            if (clamped > kBoledUnconfirmedSpikeRaw) {
                return (prev <= kBoledUnconfirmedSpikeRaw) ? prev : 0.0f;
            }
            if (clamped >= kBoledExtremeDirectStartRaw &&
                prev < kBoledBoostStartLux &&
                clamped > prev * kBoledSpikeJumpRatio + 40000.0f) {
                return prev;
            }
            return clamped;
        }
        /* n <= 1 (cold start or >2.5s sparse interval): reject unconfirmed >700k overflow spike */
        if (clamped > kBoledUnconfirmedSpikeRaw) {
            return (als_aux_.boled_baseline_lux > 0.0f &&
                    als_aux_.boled_baseline_lux < kBoledBoostStartLux)
                       ? als_aux_.boled_baseline_lux
                       : 0.0f;
        }
        return clamped;
    }

    /* Track cumulative backlight dimming/brightening ramps (>=5% vs anchor, catching smooth
     * 120Hz animations) and a continuous decaying 350ms peak norm with no secondary-peak cliff. */
    float UpdateBacklightTrackLocked(float bri_norm, bool has_valid_bri, int64_t mono_now) noexcept
    {
        const float clamped = (!has_valid_bri || !IsFiniteFloat(bri_norm))
                                  ? 1.0f
                                  : ((bri_norm < 0.0f) ? 0.0f : ((bri_norm > 1.0f) ? 1.0f : bri_norm));
        if (has_valid_bri) {
            if (als_aux_.backlight_prev_norm < 0.0f) {
                als_aux_.backlight_prev_norm = clamped;
                als_aux_.backlight_anchor_mono_ns = mono_now;
            } else if (clamped <= als_aux_.backlight_prev_norm - 0.05f) {
                als_aux_.backlight_drop_mono_ns = mono_now;
                als_aux_.backlight_prev_norm = clamped;
                als_aux_.backlight_anchor_mono_ns = mono_now;
            } else if (clamped >= als_aux_.backlight_prev_norm + 0.05f) {
                als_aux_.backlight_rise_mono_ns = mono_now;
                als_aux_.backlight_prev_norm = clamped;
                als_aux_.backlight_anchor_mono_ns = mono_now;
            } else if (als_aux_.backlight_anchor_mono_ns > 0LL &&
                       (mono_now < als_aux_.backlight_anchor_mono_ns ||
                        (mono_now - als_aux_.backlight_anchor_mono_ns) >= (kOcclBriStepSuppressNs * 2LL))) {
                als_aux_.backlight_prev_norm = clamped;
                als_aux_.backlight_anchor_mono_ns = mono_now;
            }
        }
        if (als_aux_.backlight_peak_mono_ns <= 0LL || mono_now < als_aux_.backlight_peak_mono_ns) {
            als_aux_.backlight_peak_norm = clamped;
            als_aux_.backlight_peak_mono_ns = mono_now;
            return clamped;
        }
        const int64_t age_ns = mono_now - als_aux_.backlight_peak_mono_ns;
        float held = 0.0f;
        if (age_ns < kBacklightPeakHoldNs) {
            const float frac = static_cast<float>(age_ns) / static_cast<float>(kBacklightPeakHoldNs);
            held = als_aux_.backlight_peak_norm * (1.0f - frac);
        }
        if (clamped >= held) {
            als_aux_.backlight_peak_norm = clamped;
            als_aux_.backlight_peak_mono_ns = mono_now;
            return clamped;
        }
        return held;
    }

    /* Lower-envelope brightness-normalized LightBoled baseline:
     * OLED leakage from white desktop pixels is strictly non-negative, so tracking faster
     * downward (0.14) than upward (0.05) plus rescaling across cumulative >=5% backlight ramps
     * prevents bright-page inflation from triggering false occlusion when switching to a dark desktop. */
    void UpdateBoledBaselineLocked(float aux_lux, int64_t mono_now) noexcept
    {
        if (!IsFiniteFloat(aux_lux) || aux_lux < 0.0f || als_aux_.prox_near || als_aux_.occl_latched) {
            return;
        }
        bool has_valid_bri = false;
        RefreshBoledDbvLutLocked(mono_now);
        const float bri_norm = ReadPanelBacklightNormLocked(mono_now, &has_valid_bri);
        const float cur_floor = ComputeBoledOledFloorLocked(has_valid_bri ? bri_norm : 1.0f);
        if (has_valid_bri) {
            if (als_aux_.boled_baseline_bri_norm < 0.0f) {
                als_aux_.boled_baseline_bri_norm = bri_norm;
            } else if (AbsDiff(bri_norm, als_aux_.boled_baseline_bri_norm) >= 0.05f) {
                if (als_aux_.boled_baseline_lux > 0.0f) {
                    const float prev_floor = ComputeBoledOledFloorLocked(als_aux_.boled_baseline_bri_norm);
                    if (prev_floor > 1.0f) {
                        als_aux_.boled_baseline_lux *= (cur_floor / prev_floor);
                    }
                }
                als_aux_.boled_baseline_bri_norm = bri_norm;
            }
        }
        const float active_floor_cap = ComputeBoledOledFloorLocked(1.0f);
        const float baseline_cap =
            (active_floor_cap > kBoledBoostStartLux) ? active_floor_cap : kBoledBoostStartLux;
        if (aux_lux > baseline_cap) {
            return;
        }
        const float sample = (aux_lux <= cur_floor) ? aux_lux : cur_floor;
        if (als_aux_.boled_baseline_lux <= 0.0f) {
            if (sample >= kBoledDynamicBaseMin) {
                als_aux_.boled_baseline_lux = sample;
            }
            return;
        }
        const float alpha_b = (sample < als_aux_.boled_baseline_lux) ? 0.14f : 0.05f;
        als_aux_.boled_baseline_lux =
            als_aux_.boled_baseline_lux * (1.0f - alpha_b) + sample * alpha_b;
        if (als_aux_.boled_baseline_lux > cur_floor) {
            als_aux_.boled_baseline_lux = cur_floor;
        }
    }

    bool HasFreshBackSampleLocked(int64_t mono_now) const noexcept
    {
        auto is_back_fresh = [this, mono_now](const AlsAuxChannel &ch) noexcept -> bool {
            return ch.activated && IsAuxChannelFreshLocked(ch, mono_now, kDualAlsBackMaxHoldNs);
        };
        return is_back_fresh(als_aux_.channels[kAuxSlotBackLightStrm]) ||
               is_back_fresh(als_aux_.channels[kAuxSlotBackLight]);
    }

    bool HasPendingAlsDebounceLocked(int64_t mono_now) const noexcept
    {
        if (!als_aux_.fallback_enabled || mono_now <= 0LL) {
            return false;
        }
        if (als_aux_.occl_enter_cand_mono_ns > 0LL ||
            als_aux_.occl_exit_cand_mono_ns > 0LL ||
            als_aux_.boled_boost_cand_mono_ns > 0LL ||
            als_aux_.boled_indoor_cand_mono_ns > 0LL ||
            als_aux_.boled_indoor_exit_cand_mono_ns > 0LL ||
            als_aux_.indoor_src_switch_cand_mono_ns > 0LL ||
            als_aux_.indoor_src_dropout_cand_mono_ns > 0LL ||
            als_aux_.back_handover_cand_mono_ns > 0LL ||
            als_aux_.strong_backlight_cand_mono_ns > 0LL) {
            return true;
        }
        const int64_t warmup_ref_ns =
            (als_aux_.aux_activate_mono_ns > als_aux_.enable_mono_ns)
                ? als_aux_.aux_activate_mono_ns
                : als_aux_.enable_mono_ns;
        int64_t warmup_elapsed = 0LL;
        const bool pending_back_warmup =
            !als_aux_.has_emitted &&
            IsAuxChannelFreshLocked(als_aux_.channels[kAuxSlotLightBoled], mono_now, kAlsAuxFreshNs) &&
            !HasFreshBackSampleLocked(mono_now) &&
            SafeElapsedNs(mono_now, warmup_ref_ns, &warmup_elapsed) &&
            (warmup_elapsed <= (kAlsBackWarmupDeferNs + 150000000LL));
        int64_t enable_elapsed = 0LL;
        const bool pending_first_frame_zero_defer =
            !als_aux_.has_emitted &&
            !HasFreshBackSampleLocked(mono_now) &&
            SafeElapsedNs(mono_now, als_aux_.enable_mono_ns, &enable_elapsed) &&
            (enable_elapsed <= (kAlsFirstFrameZeroDeferNs + 150000000LL)) &&
            HasAnyFreshAlsOpticalSampleLocked(mono_now);
        int64_t fast_drop_noise_elapsed = 0LL;
        const bool pending_fast_drop_noise =
            (als_aux_.fast_drop_since_mono_ns > 0LL) &&
            (als_aux_.fast_drop_noise_since_mono_ns > 0LL) &&
            SafeElapsedNs(mono_now, als_aux_.fast_drop_noise_since_mono_ns, &fast_drop_noise_elapsed) &&
            (fast_drop_noise_elapsed < kAlsFastDropResetHoldNs);
        return pending_back_warmup || pending_first_frame_zero_defer || pending_fast_drop_noise;
    }

    bool IsEffectiveProxOccludedLocked(bool have_live_front_calib, float front_cal,
                                       bool boled_fresh, float boled_raw,
                                       bool torch_suppressed) const noexcept
    {
        const bool bright_direct_exempt =
            !torch_suppressed &&
            ((have_live_front_calib && IsFiniteFloat(front_cal) && front_cal >= kAlsProxBrightExemptLux) ||
             (boled_fresh && IsFiniteFloat(boled_raw) && boled_raw >= kBoledExtremeDirectStartRaw));
        return als_aux_.prox_near && !bright_direct_exempt;
    }

    bool GetGravityNormalZLocked(int64_t mono_now, float *out_nz) const noexcept
    {
        if (out_nz == nullptr) {
            return false;
        }
        /* 1. Native SensorHub GRAVITY(257) if fresh (immune to linear motion acceleration) */
        if (last_grav_from_native_mono_ns_ > 0LL &&
            mono_now >= last_grav_from_native_mono_ns_ &&
            (mono_now - last_grav_from_native_mono_ns_) <= kGravityPostureFreshNs &&
            IsFiniteFloat(last_grav_norm_) &&
            last_grav_norm_ >= 4.0f && last_grav_norm_ <= 20.0f) {
            *out_nz = last_grav_z_ / last_grav_norm_;
            return true;
        }
        /* 2. Active fusion accelerometer if fresh */
        if (fusion_.has_acc && fusion_.last_acc_mono_ns > 0LL &&
            mono_now >= fusion_.last_acc_mono_ns &&
            (mono_now - fusion_.last_acc_mono_ns) <= kGravityPostureFreshNs) {
            const float ax = fusion_.last_acc[0];
            const float ay = fusion_.last_acc[1];
            const float az = fusion_.last_acc[2];
            const float n2 = ax * ax + ay * ay + az * az;
            if (IsFiniteFloat(n2) && n2 >= 16.0f && n2 <= 400.0f) {
                *out_nz = az / std::sqrt(n2);
                return true;
            }
        }
        /* 3. Accelerometer-derived dev-orient gravity tracker if fresh */
        if (last_grav_mono_ns_ > 0LL &&
            mono_now >= last_grav_mono_ns_ &&
            (mono_now - last_grav_mono_ns_) <= kGravityPostureFreshNs &&
            IsFiniteFloat(last_grav_norm_) &&
            last_grav_norm_ >= 4.0f && last_grav_norm_ <= 20.0f) {
            *out_nz = last_grav_z_ / last_grav_norm_;
            return true;
        }
        /* 4. BackTap LPF gravity tracker strictly bounded by CLOCK_MONOTONIC freshness */
        if (backtap_.initialized && backtap_.last_sample_mono_ns > 0LL &&
            mono_now >= backtap_.last_sample_mono_ns &&
            (mono_now - backtap_.last_sample_mono_ns) <= kGravityPostureFreshNs) {
            const float gx = backtap_.grav_x;
            const float gy = backtap_.grav_y;
            const float gz = backtap_.grav_z;
            const float n2 = gx * gx + gy * gy + gz * gz;
            if (IsFiniteFloat(n2) && n2 >= 16.0f && n2 <= 400.0f) {
                *out_nz = gz / std::sqrt(n2);
                return true;
            }
        }
        return false;
    }

    void ResetBoledIndoorTimersLocked() noexcept
    {
        als_aux_.boled_indoor_cand_mono_ns = 0LL;
        als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
    }

    void ResetBoledIndoorFullLocked() noexcept
    {
        als_aux_.boled_indoor_latched = false;
        als_aux_.boled_indoor_cand_mono_ns = 0LL;
        als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
        als_aux_.boled_indoor_ema_mono_ns = 0LL;
        als_aux_.boled_indoor_ema_lux = 0.0f;
    }

    /* R4P8-S1: Indoor LightBoled path (<56,000 raw) using piecewise DBV OLED self-leakage
     * subtraction with Schmitt entry/exit hysteresis, 400ms continuous exit-hold window,
     * and indoor EMA low-pass filtering against single-frame dark/white UI jitter.
     * Proximity occlusion, torch exclusion, and steep outdoor-to-indoor/dark drop release
     * or reset immediately at 0ms so dimming never locks bright or lingers after strong sun. */
    float ComputeBoledIndoorLuxLocked(int64_t mono_now, bool boled_fresh, float boled_raw,
                                      float oled_floor, bool effective_prox_occl,
                                      bool torch_suppressed, bool bri_recently_rose,
                                      bool *out_indoor_active,
                                      bool allow_first_frame_seed = false,
                                      bool boled_boost_active = false,
                                      float first_frame_floor_min = 0.0f) noexcept
    {
        if (out_indoor_active != nullptr) {
            *out_indoor_active = false;
        }
        if (!boled_fresh || effective_prox_occl || torch_suppressed ||
            !IsFiniteFloat(boled_raw) || boled_raw <= 0.0f) {
            ResetBoledIndoorFullLocked();
            return 0.0f;
        }
        const float clamped_raw = ClampBoledRawPhysical(boled_raw);
        const float safe_floor = (IsFiniteFloat(oled_floor) && oled_floor >= 0.0f) ? oled_floor : kBoledBoostStartLux;
        const float margin = (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_indoor_margin : kBoledIndoorMarginRaw;
        const float slope = (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_lux_per_count : kBoledLuxPerCount;
        const float enter_thresh = safe_floor + margin;
        const float exit_margin = margin * kBoledIndoorExitMarginRatio;
        const float exit_thresh = safe_floor + exit_margin;
        const float net_raw = clamped_raw - enter_thresh;

        if (!als_aux_.boled_indoor_latched) {
            als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
            if (net_raw <= 0.0f) {
                als_aux_.boled_indoor_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_ema_mono_ns = 0LL;
                als_aux_.boled_indoor_ema_lux = 0.0f;
                return 0.0f;
            }
            const float seed_floor =
                (first_frame_floor_min > safe_floor) ? first_frame_floor_min : safe_floor;
            const float seed_net_raw = clamped_raw - (seed_floor + margin);
            float inst_lux = ComputeBoledNetLuxLocked(clamped_raw, enter_thresh, slope);
            if (allow_first_frame_seed && seed_net_raw > 0.0f) {
                float seed_inst_lux = ComputeBoledNetLuxLocked(clamped_raw, seed_floor + margin, slope);
                if (seed_inst_lux > kAlsFirstFrameBoledSeedCapLux) {
                    seed_inst_lux = kAlsFirstFrameBoledSeedCapLux;
                }
                if (seed_inst_lux >= 0.05f) {
                    als_aux_.boled_indoor_latched = true;
                    als_aux_.boled_indoor_cand_mono_ns = 0LL;
                    als_aux_.boled_indoor_ema_lux = seed_inst_lux;
                    als_aux_.boled_indoor_ema_mono_ns = (mono_now > 0LL) ? mono_now : 0LL;
                }
            } else if (!allow_first_frame_seed || seed_floor <= safe_floor) {
                if (mono_now > 0LL) {
                    if (als_aux_.boled_indoor_cand_mono_ns <= 0LL ||
                        mono_now < als_aux_.boled_indoor_cand_mono_ns) {
                        als_aux_.boled_indoor_cand_mono_ns = mono_now;
                    }
                    const int64_t need_ns = bri_recently_rose ? kBoledIndoorRiseHoldNs : kBoledIndoorEnterDebounceNs;
                    if ((mono_now - als_aux_.boled_indoor_cand_mono_ns) >= need_ns) {
                        als_aux_.boled_indoor_latched = true;
                        als_aux_.boled_indoor_cand_mono_ns = 0LL;
                        als_aux_.boled_indoor_ema_lux = inst_lux;
                        als_aux_.boled_indoor_ema_mono_ns = mono_now;
                    }
                }
            } else {
                /* Inside wake DBV=0..31 guard window with boled <= DBV32_floor + margin:
                 * do not arm indoor enter debounce on potential OLED wake leakage. */
                als_aux_.boled_indoor_cand_mono_ns = 0LL;
            }
            if (!als_aux_.boled_indoor_latched) {
                return 0.0f;
            }
        } else {
            als_aux_.boled_indoor_cand_mono_ns = 0LL;
            if (net_raw > 0.0f) {
                als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
                float inst_lux = ComputeBoledNetLuxLocked(clamped_raw, enter_thresh, slope);
                const bool steep_high_drop =
                    (als_aux_.boled_indoor_ema_lux > kDualAlsBackBrightLux) &&
                    (inst_lux < als_aux_.boled_indoor_ema_lux * 0.25f);
                if (boled_boost_active || clamped_raw >= kBoledBoostExitLux || steep_high_drop ||
                    mono_now <= 0LL || als_aux_.boled_indoor_ema_mono_ns <= 0LL ||
                    mono_now < als_aux_.boled_indoor_ema_mono_ns ||
                    als_aux_.boled_indoor_ema_lux < 0.05f) {
                    als_aux_.boled_indoor_ema_lux = inst_lux;
                } else {
                    float dt_ms = static_cast<float>(mono_now - als_aux_.boled_indoor_ema_mono_ns) / 1000000.0f;
                    if (dt_ms < 10.0f) {
                        dt_ms = 10.0f;
                    } else if (dt_ms > 500.0f) {
                        dt_ms = 500.0f;
                    }
                    const float alpha = 1.0f - InlineExpf(-dt_ms / kBoledIndoorEmaTauMs);
                    als_aux_.boled_indoor_ema_lux += alpha * (inst_lux - als_aux_.boled_indoor_ema_lux);
                }
                als_aux_.boled_indoor_ema_mono_ns = (mono_now > 0LL) ? mono_now : 0LL;
            } else if (clamped_raw > exit_thresh) {
                /* Inside Schmitt hysteresis band (safe_floor + 0.25*margin .. safe_floor + margin):
                 * keep indoor latch active without triggering exit timer or dropping to zero.
                 * If retreating sharply from outdoor strong light (>350 lux), reset EMA immediately
                 * so outdoor-to-indoor dimming never lingers for seconds. */
                als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
                float band_lux = ComputeBoledNetLuxLocked(clamped_raw, safe_floor, slope) * 0.35f;
                if (band_lux < 0.5f) {
                    band_lux = 0.5f;
                }
                const bool steep_high_drop =
                    (als_aux_.boled_indoor_ema_lux > kDualAlsBackBrightLux) &&
                    (band_lux < als_aux_.boled_indoor_ema_lux * 0.25f);
                if (steep_high_drop || mono_now <= 0LL ||
                    als_aux_.boled_indoor_ema_mono_ns <= 0LL ||
                    mono_now < als_aux_.boled_indoor_ema_mono_ns ||
                    als_aux_.boled_indoor_ema_lux < 0.5f) {
                    als_aux_.boled_indoor_ema_lux = band_lux;
                } else {
                    float dt_ms = static_cast<float>(mono_now - als_aux_.boled_indoor_ema_mono_ns) / 1000000.0f;
                    if (dt_ms < 10.0f) {
                        dt_ms = 10.0f;
                    } else if (dt_ms > 500.0f) {
                        dt_ms = 500.0f;
                    }
                    const float alpha = 1.0f - InlineExpf(-dt_ms / (kBoledIndoorEmaTauMs * 1.5f));
                    als_aux_.boled_indoor_ema_lux += alpha * (band_lux - als_aux_.boled_indoor_ema_lux);
                    if (als_aux_.boled_indoor_ema_lux < 0.5f) {
                        als_aux_.boled_indoor_ema_lux = 0.5f;
                    }
                }
                als_aux_.boled_indoor_ema_mono_ns = (mono_now > 0LL) ? mono_now : 0LL;
            } else {
                /* Below Schmitt exit threshold:
                 * - Steep drop from high-illuminance (>350 lux) down to <= exit_thresh releases
                 *   immediately at 0ms so flashlight/sunlight removal never stalls bright.
                 * - Normal indoor UI darkening must persist >= 400ms continuously before releasing latch. */
                const bool steep_high_to_dark =
                    (als_aux_.boled_indoor_ema_lux > kDualAlsBackBrightLux) && (clamped_raw <= exit_thresh);
                if (steep_high_to_dark) {
                    ResetBoledIndoorFullLocked();
                    return 0.0f;
                }
                if (mono_now > 0LL) {
                    if (als_aux_.boled_indoor_exit_cand_mono_ns <= 0LL ||
                        mono_now < als_aux_.boled_indoor_exit_cand_mono_ns) {
                        als_aux_.boled_indoor_exit_cand_mono_ns = mono_now;
                    }
                    if ((mono_now - als_aux_.boled_indoor_exit_cand_mono_ns) >= kBoledIndoorExitDebounceNs) {
                        ResetBoledIndoorFullLocked();
                        return 0.0f;
                    }
                }
                if (als_aux_.boled_indoor_ema_lux < 0.5f) {
                    als_aux_.boled_indoor_ema_lux = 0.5f;
                }
            }
        }

        float lux = als_aux_.boled_indoor_ema_lux;
        if (!IsFiniteFloat(lux) || lux < 0.05f) {
            return 0.0f;
        }
        if (lux > kBoledCompensatedMaxLux) {
            lux = kBoledCompensatedMaxLux;
        }
        if (out_indoor_active != nullptr) {
            *out_indoor_active = true;
        }
        return lux;
    }

    /* R4P8-S1 R2: Unified screen-on first-frame safe seed helper (zero duplicate logic).
     * Eliminates wake 0.0000 lux dark flash on marginal rooms (e.g. SB671..SB675 BackLight=0.50,
     * LightBoled=1154) while strictly guarding DBV=0..31 sysfs lag and noise margin so true
     * pitch-dark rooms (BackLight=0.0) always emit exact 0.0000 lux with zero self-excitation. */
    bool TryComputeFirstFrameSafeSeedLocked(AlsSampleState boled_state, float boled_raw,
                                            float oled_floor, float first_frame_floor_min,
                                            bool back_fresh, float raw_back_lux, bool is_face_down,
                                            const AlsAuxChannel &ch_boled, const AlsAuxChannel &ch_back,
                                            float *out_lux, const AlsAuxChannel **out_src,
                                            bool *out_indoor_back) const noexcept
    {
        if (out_lux == nullptr || out_src == nullptr) {
            return false;
        }
        /* Strictly forbid first-frame seed fallback after an explicit invalid LightBoled sample. */
        if (boled_state == AlsSampleState::kInvalid) {
            return false;
        }
        const bool boled_fresh = IsValidSampleState(boled_state);
        const float clamped_b = boled_fresh ? ClampBoledRawPhysical(boled_raw) : 0.0f;
        const float slope = (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_lux_per_count : kBoledLuxPerCount;
        const float margin = (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_indoor_margin : kBoledIndoorMarginRaw;
        const float safe_fl = (IsFiniteFloat(oled_floor) && oled_floor >= 0.0f) ? oled_floor : kBoledBoostStartLux;
        const float seed_fl = (first_frame_floor_min > safe_fl) ? first_frame_floor_min : safe_fl;
        const float seed_enter = seed_fl + margin;

        float seed_lux = 0.0f;
        const AlsAuxChannel *seed_src = &ch_boled;
        bool seed_indoor_back = false;

        if (boled_fresh && clamped_b > seed_enter) {
            seed_lux = ComputeBoledNetLuxLocked(clamped_b, seed_enter, slope);
            if (seed_lux > kAlsFirstFrameBoledSeedCapLux) {
                seed_lux = kAlsFirstFrameBoledSeedCapLux;
            }
            if (back_fresh && !is_face_down && raw_back_lux > seed_lux) {
                seed_lux = raw_back_lux;
                seed_src = &ch_back;
                seed_indoor_back = true;
            }
        } else if (back_fresh && !is_face_down && raw_back_lux >= kAlsFirstFrameBackMinLux &&
                   ((boled_state == AlsSampleState::kUnseen) ||
                    (boled_fresh && clamped_b >= kBoledFloorDarkMin))) {
            seed_lux = raw_back_lux;
            seed_src = &ch_back;
            seed_indoor_back = true;
        }

        if (seed_lux >= 0.05f) {
            *out_lux = seed_lux;
            *out_src = seed_src;
            if (out_indoor_back != nullptr) {
                *out_indoor_back = seed_indoor_back;
            }
            return true;
        }
        return false;
    }

    /* R4P8-S1: Hysteresis + minimum dwell indoor source selector (LightBoled <-> BackLight).
     * Strictly separates genuine strong backlight (>= 350 lux && >= 4x front) from ordinary
     * indoor rear fallback so indoor 17.9 lux never masquerades as als-strong-backlight=1. */
    void SelectIndoorSourceLocked(int64_t mono_now, float front_est, float back_est, bool is_face_down,
                                  float *out_lux, bool *out_use_back,
                                  bool *out_strong_back, bool *out_indoor_back) noexcept
    {
        const bool has_front = (IsFiniteFloat(front_est) && front_est >= 0.05f);
        const bool has_back = (IsFiniteFloat(back_est) && back_est >= 0.05f);
        if (has_front) {
            als_aux_.indoor_src_last_front_lux = front_est;
        }
        if (has_back) {
            als_aux_.indoor_src_last_back_lux = back_est;
        }
        bool pick_back = false;
        float held_front_lux = 0.0f;
        float held_back_lux = 0.0f;

        if (has_front && !has_back) {
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            if (!als_aux_.indoor_src_initialized) {
                als_aux_.indoor_src_initialized = true;
                als_aux_.indoor_src_is_back = false;
                als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                pick_back = false;
            } else if (als_aux_.indoor_src_is_back) {
                const bool can_hold_back =
                    !is_face_down && (mono_now > 0LL) &&
                    (als_aux_.indoor_src_last_back_lux >= 0.05f) &&
                    (front_est < 100.0f);
                if (can_hold_back) {
                    if (als_aux_.indoor_src_dropout_cand_mono_ns <= 0LL ||
                        mono_now < als_aux_.indoor_src_dropout_cand_mono_ns) {
                        als_aux_.indoor_src_dropout_cand_mono_ns = mono_now;
                    }
                    if ((mono_now - als_aux_.indoor_src_dropout_cand_mono_ns) < kIndoorSrcDropoutHoldNs) {
                        pick_back = true;
                        held_back_lux = als_aux_.indoor_src_last_back_lux;
                    } else {
                        als_aux_.indoor_src_is_back = false;
                        als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                        als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                        pick_back = false;
                    }
                } else {
                    als_aux_.indoor_src_is_back = false;
                    als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                    als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                    pick_back = false;
                }
            } else {
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                pick_back = false;
            }
        } else if (has_back && !has_front) {
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            if (!als_aux_.indoor_src_initialized) {
                als_aux_.indoor_src_initialized = true;
                als_aux_.indoor_src_is_back = true;
                als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                pick_back = true;
            } else if (!als_aux_.indoor_src_is_back) {
                const bool strong_back_fast = !is_face_down && (back_est >= kDualAlsBackBrightLux);
                const bool can_hold_front =
                    !strong_back_fast && (mono_now > 0LL) &&
                    (als_aux_.indoor_src_last_front_lux >= 0.05f) &&
                    (als_aux_.indoor_src_last_front_lux <= kDualAlsBackBrightLux);
                if (can_hold_front) {
                    if (als_aux_.indoor_src_dropout_cand_mono_ns <= 0LL ||
                        mono_now < als_aux_.indoor_src_dropout_cand_mono_ns) {
                        als_aux_.indoor_src_dropout_cand_mono_ns = mono_now;
                    }
                    if ((mono_now - als_aux_.indoor_src_dropout_cand_mono_ns) < kIndoorSrcDropoutHoldNs) {
                        pick_back = false;
                        held_front_lux = als_aux_.indoor_src_last_front_lux;
                    } else {
                        als_aux_.indoor_src_is_back = true;
                        als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                        als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                        pick_back = true;
                    }
                } else {
                    als_aux_.indoor_src_is_back = true;
                    als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                    als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                    pick_back = true;
                }
            } else {
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                pick_back = true;
            }
        } else if (has_front && has_back) {
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            if (!als_aux_.indoor_src_initialized) {
                als_aux_.indoor_src_initialized = true;
                als_aux_.indoor_src_is_back = (!is_face_down && (back_est > front_est));
                als_aux_.indoor_src_last_switch_mono_ns = (mono_now > 0LL) ? mono_now : 0LL;
                als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            } else if (als_aux_.indoor_src_is_back && is_face_down) {
                /* Face-down posture immediately releases rear BackLight back to front without dwell lag */
                als_aux_.indoor_src_is_back = false;
                als_aux_.indoor_src_last_switch_mono_ns = (mono_now > 0LL) ? mono_now : 0LL;
                als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            } else {
                const bool strong_jump =
                    (front_est >= 100.0f && front_est >= back_est * 3.0f) ||
                    (back_est >= 100.0f && back_est >= front_est * 3.0f);
                const int64_t need_dwell_ns = strong_jump ? kIndoorSrcMinDwellNs : kIndoorSrcMinDwellCalmNs;
                const float margin_ratio = strong_jump ? kIndoorSrcSwitchMarginRatio : kIndoorSrcSwitchMarginRatioCalm;
                const float margin_abs = strong_jump ? kIndoorSrcSwitchMarginAbsLux : kIndoorSrcSwitchMarginAbsLuxCalm;
                const bool dwell_ok =
                    (mono_now <= 0LL) ||
                    (als_aux_.indoor_src_last_switch_mono_ns <= 0LL) ||
                    (mono_now < als_aux_.indoor_src_last_switch_mono_ns) ||
                    ((mono_now - als_aux_.indoor_src_last_switch_mono_ns) >= need_dwell_ns);
                const float cmp_front = (front_est > 1.0f) ? front_est : 1.0f;
                const bool strong_back_fast =
                    !is_face_down &&
                    (back_est >= kDualAlsBackBrightLux) &&
                    (back_est >= kDualAlsBackRatioThresh * cmp_front);
                bool want_switch = false;
                int64_t need_confirm_ns = strong_jump ? kIndoorSrcSwitchConfirmNs : kIndoorSrcSwitchConfirmCalmNs;
                if (als_aux_.indoor_src_is_back) {
                    want_switch = dwell_ok &&
                                  (front_est >= (back_est * margin_ratio + margin_abs));
                } else if (strong_back_fast) {
                    want_switch = true;
                    need_confirm_ns = kDualAlsBackEnterDebounceNs;
                } else {
                    want_switch = dwell_ok && !is_face_down &&
                                  (back_est >= (front_est * margin_ratio + margin_abs));
                }
                if (want_switch && mono_now > 0LL) {
                    if (als_aux_.indoor_src_switch_cand_mono_ns <= 0LL ||
                        mono_now < als_aux_.indoor_src_switch_cand_mono_ns) {
                        als_aux_.indoor_src_switch_cand_mono_ns = mono_now;
                    }
                    if ((mono_now - als_aux_.indoor_src_switch_cand_mono_ns) >= need_confirm_ns) {
                        als_aux_.indoor_src_is_back = !als_aux_.indoor_src_is_back;
                        als_aux_.indoor_src_last_switch_mono_ns = mono_now;
                        als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
                    }
                } else {
                    als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
                }
            }
            pick_back = als_aux_.indoor_src_is_back;
        } else {
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.indoor_src_last_front_lux = 0.0f;
            als_aux_.indoor_src_last_back_lux = 0.0f;
            pick_back = false;
        }

        const float eff_back = has_back ? back_est : held_back_lux;
        const float eff_front = has_front ? front_est : held_front_lux;
        if (pick_back && eff_back >= 0.05f) {
            const float cmp_front = (has_front && front_est > 1.0f) ? front_est : 1.0f;
            const bool genuine_strong =
                (eff_back >= kDualAlsBackBrightLux && eff_back >= kDualAlsBackRatioThresh * cmp_front) ||
                (als_aux_.strong_backlight_latched &&
                 eff_back >= kDualAlsBackExitLux && eff_back >= kDualAlsBackRatioExitThresh * cmp_front);
            als_aux_.strong_backlight_latched = genuine_strong;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            if (out_lux != nullptr) *out_lux = eff_back;
            if (out_use_back != nullptr) *out_use_back = true;
            if (out_strong_back != nullptr) *out_strong_back = genuine_strong;
            if (out_indoor_back != nullptr) *out_indoor_back = !genuine_strong;
        } else {
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            if (out_lux != nullptr) *out_lux = (eff_front >= 0.05f) ? eff_front : 0.0f;
            if (out_use_back != nullptr) *out_use_back = false;
            if (out_strong_back != nullptr) *out_strong_back = false;
            if (out_indoor_back != nullptr) *out_indoor_back = false;
        }
    }

    /* R4-A3 + R4P8-S1: Unlock indoor rear BackLight fallback (<350 lux) when calibrated front==0,
     * guarded by proximity, optical occlusion, torch exclusion, and accelerometer posture
     * (face-down suppresses rear lift; face-up flat on desk never pulls bright front down). */
    bool UpdateBackHandoverLatchLocked(int64_t mono_now, float raw_back_lux, bool back_fresh, bool allow,
                                       bool front_was_alive = false,
                                       bool allow_first_frame_seed = false) noexcept
    {
        if (!allow || !back_fresh || !IsFiniteFloat(raw_back_lux) || raw_back_lux < 0.0f) {
            als_aux_.back_handover_latched = false;
            als_aux_.back_handover_cand_mono_ns = 0LL;
            return false;
        }
        const float enter_lux = (als_aux_.dbv_lut_count >= 2U)
                                    ? als_aux_.dbv_lut_back_min_lux
                                    : (front_was_alive ? kBackHandoverAfterAliveEnterLux : kBackHandoverEnterLux);
        const float exit_lux  = (als_aux_.dbv_lut_count >= 2U)
                                    ? als_aux_.dbv_lut_back_exit_lux
                                    : (front_was_alive ? kBackHandoverAfterAliveExitLux  : kBackHandoverExitLux);
        if (!als_aux_.back_handover_latched) {
            if (raw_back_lux >= enter_lux) {
                if (allow_first_frame_seed) {
                    als_aux_.back_handover_latched = true;
                    als_aux_.back_handover_cand_mono_ns = 0LL;
                } else {
                    if (als_aux_.back_handover_cand_mono_ns <= 0LL ||
                        mono_now < als_aux_.back_handover_cand_mono_ns) {
                        als_aux_.back_handover_cand_mono_ns = mono_now;
                    }
                    if ((mono_now - als_aux_.back_handover_cand_mono_ns) >= kIndoorBackEnterDebounceNs) {
                        als_aux_.back_handover_latched = true;
                        als_aux_.back_handover_cand_mono_ns = 0LL;
                    }
                }
            } else {
                als_aux_.back_handover_cand_mono_ns = 0LL;
            }
        } else {
            als_aux_.back_handover_cand_mono_ns = 0LL;
            if (raw_back_lux < exit_lux) {
                als_aux_.back_handover_latched = false;
            }
        }
        return als_aux_.back_handover_latched;
    }

    float ComputeDebouncedStrongBacklightAssistLocked(int64_t mono_now, float front_lux, float back_lux,
                                                      bool prox_near, float gain, bool *out_assisted) noexcept
    {
        if (out_assisted != nullptr) {
            *out_assisted = false;
        }
        const float safe_front = (IsFiniteFloat(front_lux) && front_lux > 0.0f) ? front_lux : 0.0f;
        if (prox_near || !IsFiniteFloat(back_lux) || back_lux <= 0.0f) {
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            return safe_front;
        }
        const float eff_front = (safe_front > 1.0f) ? safe_front : 1.0f;
        if (!als_aux_.strong_backlight_latched) {
            const bool enter_cond = (back_lux >= kDualAlsBackBrightLux) &&
                                    (back_lux >= kDualAlsBackRatioThresh * eff_front);
            if (enter_cond) {
                if (als_aux_.strong_backlight_cand_mono_ns <= 0LL ||
                    mono_now < als_aux_.strong_backlight_cand_mono_ns) {
                    als_aux_.strong_backlight_cand_mono_ns = mono_now;
                }
                if ((mono_now - als_aux_.strong_backlight_cand_mono_ns) >= kDualAlsBackEnterDebounceNs) {
                    als_aux_.strong_backlight_latched = true;
                    als_aux_.strong_backlight_cand_mono_ns = 0LL;
                }
            } else {
                als_aux_.strong_backlight_cand_mono_ns = 0LL;
            }
        } else {
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            const bool exit_cond = (back_lux < kDualAlsBackExitLux) ||
                                   (back_lux < kDualAlsBackRatioExitThresh * eff_front);
            if (exit_cond) {
                als_aux_.strong_backlight_latched = false;
            }
        }
        if (!als_aux_.strong_backlight_latched) {
            return safe_front;
        }
        return ComputeStrongBacklightAssist(safe_front, back_lux, false, gain, out_assisted, true);
    }

    /* Debounced Schmitt-hysteresis LightBoled high-illuminance takeover:
     *   - <= 56,000 raw: NEVER boosts indoors (100% immune to PWM & DC white OLED leakage).
     *   - (56,000..76,000): boosts ONLY when cross-confirmed (front_cal >= 1200/900 OR back >= 400/300).
     *   - >= 76,000 raw (>1.70x max HBM white leakage): smooth direct external front light takeover
     *     (120ms debounce in [76k..120k), immediate 0ms at >= 120k for direct flashlights/sun).
     *   - Once latched, subtracts peak-held oled_floor (d(net)/d(bri) = -9000 < 0, strictly negative
     *     feedback) and ramps smoothly from the Schmitt exit threshold so hysteresis never lies boost=1
     *     with 0.0 lux output and real 76k..100k flashlights at low backlight are never crushed. */
    float ComputeSafeBoledBoostLocked(int64_t mono_now, bool boled_fresh, float boled_raw,
                                      float oled_floor, float front_cal, float raw_back_lux,
                                      bool effective_prox_occl, bool torch_suppressed,
                                      bool *out_boost_active) noexcept
    {
        if (out_boost_active != nullptr) {
            *out_boost_active = false;
        }
        if (!boled_fresh || effective_prox_occl || torch_suppressed ||
            !IsFiniteFloat(boled_raw) || boled_raw < 0.0f) {
            als_aux_.boled_boost_latched = false;
            als_aux_.boled_cross_confirmed_latched = false;
            als_aux_.boled_boost_cand_mono_ns = 0LL;
            return 0.0f;
        }
        const float safe_front = (IsFiniteFloat(front_cal) && front_cal >= 0.0f) ? front_cal : 0.0f;
        const float safe_back = (IsFiniteFloat(raw_back_lux) && raw_back_lux >= 0.0f) ? raw_back_lux : 0.0f;
        if (!als_aux_.boled_cross_confirmed_latched) {
            if (safe_front >= kBoledBoostCalibGateLux || safe_back >= kBoledBackConfirmLux) {
                als_aux_.boled_cross_confirmed_latched = true;
            }
        } else if (safe_front < kBoledBoostCalibExitLux && safe_back < kBoledBackConfirmExitLux) {
            als_aux_.boled_cross_confirmed_latched = false;
        }
        const bool cross_confirmed = als_aux_.boled_cross_confirmed_latched;
        const bool extreme_instant = (boled_raw >= kBoledExtremeDirectFullRaw);
        const bool extreme_enter = (boled_raw >= kBoledExtremeDirectStartRaw);
        const bool confirmed_enter = cross_confirmed && (boled_raw > kBoledBoostStartLux);

        if (!als_aux_.boled_boost_latched) {
            if (extreme_instant) {
                als_aux_.boled_boost_latched = true;
                als_aux_.boled_boost_cand_mono_ns = 0LL;
            } else if (extreme_enter || confirmed_enter) {
                if (als_aux_.boled_boost_cand_mono_ns <= 0LL ||
                    mono_now < als_aux_.boled_boost_cand_mono_ns) {
                    als_aux_.boled_boost_cand_mono_ns = mono_now;
                }
                const int64_t need_ns = extreme_enter ? kBoledExtremeEnterDebounceNs
                                                      : kBoledBoostEnterDebounceNs;
                if ((mono_now - als_aux_.boled_boost_cand_mono_ns) >= need_ns) {
                    als_aux_.boled_boost_latched = true;
                    als_aux_.boled_boost_cand_mono_ns = 0LL;
                }
            } else {
                als_aux_.boled_boost_cand_mono_ns = 0LL;
            }
        } else {
            const bool stay_extreme = (boled_raw >= kBoledExtremeDirectExitRaw);
            const bool stay_confirmed = cross_confirmed && (boled_raw >= kBoledBoostExitLux);
            if (!stay_extreme && !stay_confirmed) {
                als_aux_.boled_boost_latched = false;
                als_aux_.boled_boost_cand_mono_ns = 0LL;
            }
        }

        if (!als_aux_.boled_boost_latched) {
            return 0.0f;
        }
        const float safe_floor =
            (IsFiniteFloat(oled_floor) && oled_floor >= 0.0f && oled_floor <= 120000.0f)
                ? oled_floor
                : kBoledBoostStartLux;
        const float clamped_raw = ClampBoledRawPhysical(boled_raw);
        if (clamped_raw <= safe_floor) {
            return 0.0f;
        }
        const float slope = (als_aux_.dbv_lut_count >= 2U) ? als_aux_.dbv_lut_lux_per_count : kBoledLuxPerCount;
        float net_lux = ComputeBoledNetLuxLocked(clamped_raw, safe_floor, slope);
        const float w = cross_confirmed
                            ? SmoothStep(kBoledBoostExitLux, kBoledBoostFullLux, clamped_raw)
                            : SmoothStep(kBoledExtremeDirectExitRaw, kBoledExtremeDirectRampEndRaw, clamped_raw);
        const float boost_lux = w * net_lux;
        if (boost_lux < 0.05f) {
            return 0.0f;
        }
        if (out_boost_active != nullptr) {
            *out_boost_active = true;
        }
        return boost_lux;
    }

    /* Debounced Schmitt-hysteresis front occlusion state machine:
     *   - Primary trigger: true hardware proximity near (exempting direct bright light).
     *   - Secondary (optical-only) trigger: requires BOTH calibrated front ALS plunging >=75%
     *     from >=30 lux to <=10 lux AND LightBoled plunging <=enter_thresh while backlight did
     *     not recently dim AND rear ambient did not simultaneously turn off, held >=400ms.
     *   - Immediate 0ms unlock whenever calibrated front, external LightBoled, or rear room
     *     ambient (on stalled-zero front) surges! */
    void UpdateOcclusionStateLocked(int64_t mono_now, bool have_live_front_calib, float front_cal,
                                    bool boled_fresh, float boled_raw, float oled_floor,
                                    bool back_fresh, float raw_back_lux, bool front_handover_ready,
                                    bool effective_prox_occl, bool torch_suppressed,
                                    bool boled_boost_active, float boled_boost_lux) noexcept
    {
        const bool bri_recently_dropped =
            (als_aux_.backlight_drop_mono_ns > 0LL) &&
            (mono_now >= als_aux_.backlight_drop_mono_ns) &&
            ((mono_now - als_aux_.backlight_drop_mono_ns) < kOcclBriStepSuppressNs);
        const bool bri_recently_rose =
            (als_aux_.backlight_rise_mono_ns > 0LL) &&
            (mono_now >= als_aux_.backlight_rise_mono_ns) &&
            ((mono_now - als_aux_.backlight_rise_mono_ns) < kOcclBriStepSuppressNs);

        const float safe_boled_raw =
            (boled_fresh && IsFiniteFloat(boled_raw) && boled_raw >= 0.0f) ? boled_raw : 0.0f;
        const bool boled_valid = boled_fresh && IsFiniteFloat(boled_raw) && (boled_raw >= 0.0f);
        const float safe_front_cal = (IsFiniteFloat(front_cal) && front_cal >= 0.0f) ? front_cal : 0.0f;
        const float safe_back_lux = (IsFiniteFloat(raw_back_lux) && raw_back_lux >= 0.0f) ? raw_back_lux : 0.0f;

        const bool base_valid =
            (als_aux_.boled_baseline_lux >= kBoledDynamicBaseMin) &&
            (als_aux_.boled_baseline_lux >= oled_floor * 0.28f);
        float enter_thresh = als_aux_.boled_baseline_lux * kBoledOcclEnterRatio;
        if (als_aux_.boled_baseline_lux >= kBoledBaselineMinLux && enter_thresh > kBoledOcclEnterMaxLux) {
            enter_thresh = kBoledOcclEnterMaxLux;
        }
        float exit_thresh = als_aux_.boled_baseline_lux * kBoledOcclExitRatio;
        if (als_aux_.boled_baseline_lux >= kBoledBaselineMinLux && exit_thresh < kBoledOcclExitMinLux) {
            exit_thresh = kBoledOcclExitMinLux;
        }

        if (boled_boost_active && boled_boost_lux >= kOcclFrontUnlockMinLux) {
            als_aux_.occl_latched = false;
            als_aux_.occl_entered_by_prox = false;
            als_aux_.occl_enter_cand_mono_ns = 0LL;
            als_aux_.occl_exit_cand_mono_ns = 0LL;
            return;
        }

        if (effective_prox_occl) {
            als_aux_.occl_exit_cand_mono_ns = 0LL;
            if (!als_aux_.occl_latched) {
                if (als_aux_.occl_enter_cand_mono_ns <= 0LL ||
                    mono_now < als_aux_.occl_enter_cand_mono_ns) {
                    als_aux_.occl_enter_cand_mono_ns = mono_now;
                }
                if ((mono_now - als_aux_.occl_enter_cand_mono_ns) >= kOcclProxEnterDebounceNs) {
                    als_aux_.occl_latched = true;
                    als_aux_.occl_entered_by_prox = true;
                    als_aux_.occl_enter_front_lux = safe_front_cal;
                    als_aux_.occl_enter_boled_raw = safe_boled_raw;
                    als_aux_.occl_enter_back_lux = safe_back_lux;
                    als_aux_.occl_enter_cand_mono_ns = 0LL;
                }
            } else if (!als_aux_.occl_entered_by_prox) {
                /* Upgrade existing optical occlusion to HW proximity ownership so removing
                 * the phone from a pocket unlocks cleanly via the prox-exit path. */
                als_aux_.occl_entered_by_prox = true;
                als_aux_.occl_enter_cand_mono_ns = 0LL;
            }
            return;
        }

        const bool front_is_dark_drop =
            have_live_front_calib &&
            (als_aux_.front_cal_baseline_lux >= kOcclOpticalMinBaseFrontLux) &&
            (safe_front_cal <= kOcclOpticalMaxFrontLux) &&
            (safe_front_cal <= als_aux_.front_cal_baseline_lux * 0.25f);
        const bool low_light_base_valid = (als_aux_.boled_baseline_lux >= kBoledDynamicBaseMin);
        const bool low_light_front_drop =
            have_live_front_calib &&
            (als_aux_.front_cal_baseline_lux >= kOcclLowLightMinBaseFrontLux) &&
            (als_aux_.front_cal_baseline_lux < kOcclOpticalMinBaseFrontLux) &&
            (safe_front_cal <= kOcclLowLightMaxFrontLux) &&
            (safe_front_cal <= als_aux_.front_cal_baseline_lux * 0.20f) &&
            boled_valid && low_light_base_valid && (safe_boled_raw <= enter_thresh);
        const bool cold_cover_drop =
            (!have_live_front_calib || safe_front_cal < 0.01f) &&
            (als_aux_.front_cal_baseline_lux < kOcclLowLightMinBaseFrontLux) &&
            boled_valid &&
            (als_aux_.boled_baseline_lux >= kOcclColdBoledBaseMinRaw) &&
            (safe_boled_raw <= kOcclColdBoledDarkMaxRaw) &&
            (safe_boled_raw <= als_aux_.boled_baseline_lux * kOcclColdBoledDropRatio);
        const bool back_dropped_together =
            back_fresh && !torch_suppressed &&
            (als_aux_.back_cal_baseline_lux >= 15.0f) &&
            (safe_back_lux <= 10.0f) &&
            (safe_back_lux <= als_aux_.back_cal_baseline_lux * 0.30f);

        if (als_aux_.occl_latched) {
            als_aux_.occl_enter_cand_mono_ns = 0LL;
            const bool front_fast_unlock =
                have_live_front_calib &&
                ((safe_front_cal >= kOcclFrontHardUnlockLux) ||
                 (safe_front_cal >= kOcclFrontUnlockMinLux &&
                  safe_front_cal >= als_aux_.occl_enter_front_lux * 1.6f + 8.0f) ||
                 (als_aux_.occl_entered_by_low_light &&
                  safe_front_cal >= 3.0f &&
                  safe_front_cal >= als_aux_.occl_enter_front_lux * 1.6f + 2.0f));
            const bool boled_fast_unlock =
                !torch_suppressed && boled_valid &&
                ((safe_boled_raw >= kBoledExtremeDirectStartRaw) ||
                 (!bri_recently_rose &&
                  safe_boled_raw >= als_aux_.occl_enter_boled_raw * 2.5f + 3000.0f));
            const bool prox_clear_fast_unlock =
                als_aux_.occl_entered_by_prox && !torch_suppressed && (safe_back_lux >= 10.0f);
            const bool back_fast_unlock =
                !als_aux_.occl_entered_by_prox && !torch_suppressed && back_fresh &&
                (safe_front_cal < 0.01f) && front_handover_ready &&
                (safe_back_lux >= kDualAlsBackBrightLux) &&
                (safe_back_lux >= als_aux_.occl_enter_back_lux * 2.5f + 15.0f);

            if (front_fast_unlock || boled_fast_unlock || prox_clear_fast_unlock || back_fast_unlock) {
                als_aux_.occl_latched = false;
                als_aux_.occl_entered_by_prox = false;
                als_aux_.occl_entered_by_low_light = false;
                als_aux_.occl_exit_cand_mono_ns = 0LL;
                if (have_live_front_calib && (front_fast_unlock || prox_clear_fast_unlock || back_fast_unlock)) {
                    als_aux_.front_cal_baseline_lux = safe_front_cal;
                }
                if (back_fresh && (prox_clear_fast_unlock || back_fast_unlock)) {
                    als_aux_.back_cal_baseline_lux = safe_back_lux;
                    if (back_fast_unlock && boled_valid) {
                        als_aux_.boled_baseline_lux = safe_boled_raw;
                    }
                }
                return;
            }

            const bool prox_dim_exit = als_aux_.occl_entered_by_prox;
            const bool still_optically_dark = front_is_dark_drop || low_light_front_drop || cold_cover_drop;
            const bool optical_hyst_exit =
                !als_aux_.occl_entered_by_prox &&
                (!boled_valid || (!still_optically_dark && (!base_valid || safe_boled_raw >= exit_thresh)) ||
                 (have_live_front_calib && !als_aux_.occl_entered_by_low_light &&
                  safe_front_cal > kOcclOpticalMaxFrontLux * 1.5f) ||
                 (have_live_front_calib && als_aux_.occl_entered_by_low_light &&
                  safe_front_cal > 1.5f));
            if (prox_dim_exit || optical_hyst_exit) {
                if (als_aux_.occl_exit_cand_mono_ns <= 0LL ||
                    mono_now < als_aux_.occl_exit_cand_mono_ns) {
                    als_aux_.occl_exit_cand_mono_ns = mono_now;
                }
                const int64_t need_ns = prox_dim_exit ? kOcclProxExitDebounceNs : kOcclExitDebounceNs;
                if ((mono_now - als_aux_.occl_exit_cand_mono_ns) >= need_ns) {
                    als_aux_.occl_latched = false;
                    als_aux_.occl_entered_by_prox = false;
                    als_aux_.occl_entered_by_low_light = false;
                    als_aux_.occl_exit_cand_mono_ns = 0LL;
                    if (prox_dim_exit && have_live_front_calib) {
                        als_aux_.front_cal_baseline_lux = safe_front_cal;
                    }
                    if (prox_dim_exit && back_fresh) {
                        als_aux_.back_cal_baseline_lux = safe_back_lux;
                    }
                }
            } else {
                als_aux_.occl_exit_cand_mono_ns = 0LL;
            }
            return;
        }

        als_aux_.occl_exit_cand_mono_ns = 0LL;
        const bool bright_optical_enter =
            front_is_dark_drop && !back_dropped_together && boled_valid && base_valid &&
            (safe_boled_raw <= enter_thresh) && !bri_recently_dropped;
        const bool dim_optical_enter =
            (low_light_front_drop || cold_cover_drop) && !back_dropped_together && !bri_recently_dropped;
        const bool optical_enter_cond = bright_optical_enter || dim_optical_enter;
        if (optical_enter_cond) {
            if (als_aux_.occl_enter_cand_mono_ns <= 0LL ||
                mono_now < als_aux_.occl_enter_cand_mono_ns) {
                als_aux_.occl_enter_cand_mono_ns = mono_now;
            }
            if ((mono_now - als_aux_.occl_enter_cand_mono_ns) >= kOcclOpticalEnterDebounceNs) {
                als_aux_.occl_latched = true;
                als_aux_.occl_entered_by_prox = false;
                als_aux_.occl_entered_by_low_light = !bright_optical_enter;
                als_aux_.occl_enter_front_lux = safe_front_cal;
                als_aux_.occl_enter_boled_raw = safe_boled_raw;
                als_aux_.occl_enter_back_lux = safe_back_lux;
                als_aux_.occl_enter_cand_mono_ns = 0LL;
            }
        } else {
            als_aux_.occl_enter_cand_mono_ns = 0LL;
        }
    }

    static bool ParseTorchEnText(const char *s) noexcept
    {
        if (s == nullptr) {
            return false;
        }
        int nums[8] {};
        int cnt = 0;
        const char *p = s;
        while (*p != '\0' && cnt < 8) {
            while (*p != '\0' && !std::isdigit(static_cast<unsigned char>(*p)) && *p != '-') {
                ++p;
            }
            if (*p == '\0') {
                break;
            }
            char *end = nullptr;
            long v = ::strtol(p, &end, 10);
            if (end == p) {
                break;
            }
            nums[cnt++] = static_cast<int>(v);
            p = end;
        }
        if (cnt == 1) {
            return nums[0] > 0;
        }
        if (cnt >= 2) {
            /* Format "1 1 2 1" (LED1=1, LED2=1) vs "1 0 2 0" (both OFF) */
            for (int i = 1; i < cnt; i += 2) {
                if (nums[i] > 0) {
                    return true;
                }
            }
            return false;
        }
        return (std::strstr(s, "on") != nullptr || std::strstr(s, "ON") != nullptr ||
                std::strstr(s, "true") != nullptr);
    }

    static bool ParseTorchPowerText(const char *s) noexcept
    {
        if (s == nullptr) {
            return false;
        }
        const char *p = s;
        while (*p != '\0' && !std::isdigit(static_cast<unsigned char>(*p)) && *p != '-') {
            ++p;
        }
        if (*p != '\0') {
            return ::strtol(p, nullptr, 10) > 0;
        }
        return (std::strstr(s, "on") != nullptr || std::strstr(s, "ON") != nullptr);
    }

    static bool TryReadSmallText(const char *path, char *buf, size_t cap, int *out_errno) noexcept
    {
        if (out_errno != nullptr) {
            *out_errno = 0;
        }
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            if (out_errno != nullptr) {
                *out_errno = errno;
            }
            return false;
        }
        ssize_t n = ::read(fd, buf, cap - 1U);
        int rerr = (n < 0) ? errno : 0;
        ::close(fd);
        if (n <= 0) {
            if (out_errno != nullptr) {
                *out_errno = rerr;
            }
            return false;
        }
        buf[n] = '\0';
        return true;
    }

    /* Inspect /data/vendor/torch_diag.log (or DIJUN_TORCH_DIAG_LOG) tail ONLY when stat() changes.
     * Essential on stock XRING kernel where xrisp_flash sysfs nodes are write-only (show == NULL). */
    void PollTorchDiagLogLocked(int64_t mono_now) noexcept
    {
        const char *lpath = ::getenv("DIJUN_TORCH_DIAG_LOG");
        if (lpath == nullptr || lpath[0] == '\0') {
            lpath = kDefaultTorchDiagLogPath;
        }
        struct stat st {};
        if (::stat(lpath, &st) != 0 || st.st_size <= 0) {
            als_aux_.torch_diag_active = false;
            als_aux_.torch_diag_last_size = -1;
            return;
        }
        if (st.st_size == als_aux_.torch_diag_last_size && st.st_mtime == als_aux_.torch_diag_last_mtime) {
            /* Guard against watchdog expiration (> 6 min old ON entry with no OFF) */
            if (als_aux_.torch_diag_active && als_aux_.torch_last_active_mono_ns > 0LL &&
                (mono_now - als_aux_.torch_last_active_mono_ns) > 360000000000LL) {
                als_aux_.torch_diag_active = false;
            }
            return;
        }
        als_aux_.torch_diag_last_size = st.st_size;
        als_aux_.torch_diag_last_mtime = st.st_mtime;

        int fd = ::open(lpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return;
        }
        off_t start_off = (st.st_size > 2048) ? (st.st_size - 2048) : 0;
        if (start_off > 0) {
            (void)::lseek(fd, start_off, SEEK_SET);
        }
        char buf[2049] {};
        ssize_t n = ::read(fd, buf, 2048U);
        ::close(fd);
        if (n <= 0) {
            return;
        }
        buf[n] = '\0';

        const uint64_t mono_now_ms = (mono_now > 0LL) ? static_cast<uint64_t>(mono_now / 1000000LL) : 0ULL;
        bool active = false;
        int64_t latest_off_ns = als_aux_.torch_diag_off_mono_ns;
        char *p = buf;
        if (start_off > 0) {
            char *nl = std::strchr(p, '\n');
            if (nl != nullptr) {
                p = nl + 1;
            }
        }
        while (*p != '\0') {
            char *eol = std::strchr(p, '\n');
            if (eol != nullptr) {
                *eol++ = '\0';
            }
            if (*p == '[') {
                char *endp = nullptr;
                unsigned long long ts_ms = ::strtoull(p + 1, &endp, 10);
                if (endp != (p + 1) && ts_ms <= mono_now_ms + 5000ULL) {
                    const uint64_t age_ms = (mono_now_ms >= ts_ms) ? (mono_now_ms - ts_ms) : 0ULL;
                    if (std::strstr(p, "torch ON") != nullptr ||
                        std::strstr(p, "[incam_flash] ON") != nullptr) {
                        active = (age_ms <= 360000ULL);
                    } else if (std::strstr(p, "torch OFF") != nullptr ||
                               std::strstr(p, "[incam_flash] OFF") != nullptr) {
                        active = false;
                        const int64_t off_ns = static_cast<int64_t>(ts_ms) * 1000000LL;
                        if (off_ns > latest_off_ns) {
                            latest_off_ns = off_ns;
                        }
                    } else if (std::strstr(p, "init ok") != nullptr) {
                        active = false;
                    }
                }
            }
            if (eol == nullptr) {
                break;
            }
            p = eol;
        }
        als_aux_.torch_diag_active = active;
        als_aux_.torch_diag_off_mono_ns = latest_off_ns;
    }

    static bool ParseKvLineI64(const char *buf, const char *key, int64_t *out_val) noexcept
    {
        char vbuf[32] {};
        if (!ParseKvLineStr(buf, key, vbuf, sizeof(vbuf))) {
            return false;
        }
        char *endp = nullptr;
        errno = 0;
        long long lv = ::strtoll(vbuf, &endp, 10);
        if (endp == vbuf || errno != 0) {
            return false;
        }
        *out_val = static_cast<int64_t>(lv);
        return true;
    }

    static bool ParseKvLineStr(const char *buf, const char *key, char *out, size_t cap) noexcept
    {
        if (buf == nullptr || key == nullptr || out == nullptr || cap < 2U) {
            return false;
        }
        const size_t klen = std::strlen(key);
        const char *p = buf;
        while (*p != '\0') {
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            const char *eol = std::strchr(p, '\n');
            const size_t llen = (eol != nullptr) ? static_cast<size_t>(eol - p) : std::strlen(p);
            if (llen > klen + 1U && std::strncmp(p, key, klen) == 0 && p[klen] == '=') {
                const char *v = p + klen + 1U;
                size_t vlen = llen - (klen + 1U);
                while (vlen > 0U && (v[vlen - 1U] == '\r' || v[vlen - 1U] == ' ' || v[vlen - 1U] == '\t')) {
                    --vlen;
                }
                while (vlen > 0U && (*v == ' ' || *v == '\t')) {
                    ++v;
                    --vlen;
                }
                if (vlen >= cap) {
                    vlen = cap - 1U;
                }
                std::memcpy(out, v, vlen);
                out[vlen] = '\0';
                return true;
            }
            if (eol == nullptr) {
                break;
            }
            p = eol + 1;
        }
        return false;
    }

    static bool ParseKvLineBool(const char *buf, const char *key, bool *out_val) noexcept
    {
        char vbuf[32] {};
        if (!ParseKvLineStr(buf, key, vbuf, sizeof(vbuf))) {
            return false;
        }
        if (std::strcmp(vbuf, "1") == 0 || std::strcmp(vbuf, "true") == 0 ||
            std::strcmp(vbuf, "on") == 0 || std::strcmp(vbuf, "ON") == 0) {
            *out_val = true;
            return true;
        }
        if (std::strcmp(vbuf, "0") == 0 || std::strcmp(vbuf, "false") == 0 ||
            std::strcmp(vbuf, "off") == 0 || std::strcmp(vbuf, "OFF") == 0) {
            *out_val = false;
            return true;
        }
        char *endp = nullptr;
        long lv = ::strtol(vbuf, &endp, 10);
        if (endp != vbuf) {
            *out_val = (lv > 0L);
            return true;
        }
        return false;
    }

    const char *GetCurrentBootIdLocked() noexcept
    {
        const char *env_bid = ::getenv("DIJUN_TORCH_BOOT_ID_PATH");
        const bool env_override = (env_bid != nullptr && env_bid[0] != '\0');
        if (!als_aux_.torch_boot_id_loaded || env_override) {
            als_aux_.torch_boot_id[0] = '\0';
            char raw[64] {};
            if (TryReadSmallText(env_override ? env_bid : kDefaultTorchBootIdPath, raw, sizeof(raw), nullptr)) {
                size_t n = std::strlen(raw);
                while (n > 0U && (raw[n - 1U] == '\n' || raw[n - 1U] == '\r' || raw[n - 1U] == ' ')) {
                    raw[--n] = '\0';
                }
                std::snprintf(als_aux_.torch_boot_id, sizeof(als_aux_.torch_boot_id), "%s", raw);
            }
            if (!env_override) {
                als_aux_.torch_boot_id_loaded = true;
            }
        }
        return als_aux_.torch_boot_id;
    }

    /* Unified Torch mutual-exclusion & post-off cooldown check (b000029 Track 4):
     *   Stock XRING kernel xrisp_flash_core.c:485 sysfs nodes have show == NULL (write-only),
     *   so production code NEVER relies on default xrisp_flash sysfs reads.
     *   Layer 1 (Authoritative Dual-Source):
     *     - /data/vendor/dijun/torch_ext_power.state (dijun_torch_ext_state.h:68, CameraDaemon/torch_bridge)
     *     - /data/vendor/dijun/torch_hw.state        (dijun_ctrl_agent.c:2980, QuickTile/ControlApp + boot_id guard)
     *     With race arbitration: if power_owner=system and newer torch_ext_power.state already reports powered=0,
     *     enter cooldown immediately instead of sticking on a lagged torch_hw.state.
     *   Layer 2 (Compat / test overrides):
     *     - DIJUN_TORCH_STATE_PATH (/data/vendor/torch_state)
     *     - DIJUN_TORCH_SYSFS_DIR (ONLY when explicitly exported in env by host tests)
     *   Layer 3 (Compat):
     *     - Live /data/vendor/torch_diag.log tail */
    bool IsTorchSuppressedLocked(int64_t mono_now, bool *out_active = nullptr,
                                 bool *out_cooling = nullptr, bool force_reprobe = false) noexcept
    {
        const int64_t poll_ttl = ResolveTorchPollTtlNs();
        const int64_t cool_ns = ResolveTorchCooldownNs();
        if (force_reprobe || poll_ttl <= 0LL || als_aux_.torch_poll_mono_ns <= 0LL ||
            (mono_now - als_aux_.torch_poll_mono_ns) < 0LL ||
            (mono_now - als_aux_.torch_poll_mono_ns) >= poll_ttl) {
            als_aux_.torch_poll_mono_ns = mono_now;

            bool ext_present = false;
            bool ext_powered = false;
            bool ext_has_mono = false;
            int64_t ext_mono_ms = 0LL;

            bool hw_present = false;
            bool hw_powered = false;
            bool hw_owner_system = false;
            bool hw_has_mono = false;
            int64_t hw_mono_ms = 0LL;

            bool state_active = false;
            bool sysfs_active = false;
            const char *active_src = "none";
            const char *cur_bid = GetCurrentBootIdLocked();

            /* Layer 1a: /data/vendor/dijun/torch_ext_power.state (dijun_torch_ext_state.h:68)
             * Enforces cross-reboot boot_id stale guard and reads CLOCK_MONOTONIC mono_ms
             * (zero wall-clock st_mtim dependency). */
            const char *ext_path = ::getenv("DIJUN_TORCH_EXT_POWER_STATE_PATH");
            if (ext_path == nullptr || ext_path[0] == '\0') {
                ext_path = kDefaultTorchExtPowerStatePath;
            }
            char ext_buf[256] {};
            if (TryReadSmallText(ext_path, ext_buf, sizeof(ext_buf), nullptr)) {
                bool parsed_pw = false;
                if (ParseKvLineBool(ext_buf, "powered", &parsed_pw)) {
                    char file_bid[64] {};
                    const bool has_bid = ParseKvLineStr(ext_buf, "boot_id", file_bid, sizeof(file_bid));
                    bool boot_stale = false;
                    if (cur_bid != nullptr && cur_bid[0] != '\0') {
                        if (!has_bid || file_bid[0] == '\0' || std::strcmp(file_bid, cur_bid) != 0) {
                            boot_stale = true;
                        }
                    }
                    ext_has_mono = (!boot_stale) && ParseKvLineI64(ext_buf, "mono_ms", &ext_mono_ms);
                    ext_present = !boot_stale;
                    ext_powered = (!boot_stale) && parsed_pw;
                }
            }

            /* Layer 1b: /data/vendor/dijun/torch_hw.state (dijun_ctrl_agent.c:2980)
             * Enforces cross-reboot boot_id stale guard and reads CLOCK_MONOTONIC mono_ms. */
            const char *hw_path = ::getenv("DIJUN_TORCH_HW_STATE_PATH");
            if (hw_path == nullptr || hw_path[0] == '\0') {
                hw_path = kDefaultTorchHwStatePath;
            }
            char hw_buf[512] {};
            if (TryReadSmallText(hw_path, hw_buf, sizeof(hw_buf), nullptr)) {
                bool parsed_hw_pw = false;
                if (ParseKvLineBool(hw_buf, "hw_powered", &parsed_hw_pw)) {
                    char file_bid[64] {};
                    char owner_buf[32] {};
                    const bool has_bid = ParseKvLineStr(hw_buf, "boot_id", file_bid, sizeof(file_bid));
                    bool boot_stale = false;
                    if (cur_bid != nullptr && cur_bid[0] != '\0') {
                        if (!has_bid || file_bid[0] == '\0' || std::strcmp(file_bid, cur_bid) != 0) {
                            boot_stale = true;
                        }
                    }
                    if (ParseKvLineStr(hw_buf, "power_owner", owner_buf, sizeof(owner_buf)) &&
                        std::strcmp(owner_buf, "system") == 0) {
                        hw_owner_system = true;
                    }
                    hw_has_mono = (!boot_stale) && ParseKvLineI64(hw_buf, "mono_ms", &hw_mono_ms);
                    hw_present = !boot_stale;
                    hw_powered = (!boot_stale) && parsed_hw_pw;
                }
            }

            /* Track in-process CLOCK_MONOTONIC observation transitions as fallback if mono_ms absent. */
            if (!als_aux_.torch_ext_obs_valid || als_aux_.torch_ext_obs_powered != ext_powered) {
                als_aux_.torch_ext_obs_valid = ext_present;
                als_aux_.torch_ext_obs_powered = ext_powered;
                als_aux_.torch_ext_obs_mono_ns = mono_now;
            }
            if (!als_aux_.torch_hw_obs_valid || als_aux_.torch_hw_obs_powered != hw_powered) {
                als_aux_.torch_hw_obs_valid = hw_present;
                als_aux_.torch_hw_obs_powered = hw_powered;
                als_aux_.torch_hw_obs_mono_ns = mono_now;
            }

            /* Wall-clock-immune monotonic race arbitration (ZERO st_mtim usage):
             * if CameraDaemon already turned system torch OFF cleanly (torch_ext_power.state
             * powered=0 with monotonic timestamp >= system-owned torch_hw.state), enter post-off
             * cooldown immediately even if NTP/RTC wall clock jumped backwards. */
            if (hw_present && hw_powered && hw_owner_system &&
                ext_present && !ext_powered) {
                bool ext_is_newer = false;
                if (ext_has_mono && hw_has_mono) {
                    ext_is_newer = (ext_mono_ms >= hw_mono_ms);
                } else {
                    ext_is_newer = (als_aux_.torch_ext_obs_mono_ns >= als_aux_.torch_hw_obs_mono_ns);
                }
                if (ext_is_newer) {
                    hw_powered = false;
                }
            }

            const bool dual_active = ext_powered || hw_powered;
            if (ext_powered && hw_powered) {
                active_src = "dual_ext_hw";
            } else if (ext_powered) {
                active_src = "ext_power_state";
            } else if (hw_powered) {
                active_src = "torch_hw_state";
            }

            /* Layer 2a: Legacy explicit torch state file (compat for host tests) */
            if (!dual_active) {
                const char *st_path = ::getenv("DIJUN_TORCH_STATE_PATH");
                if (st_path == nullptr || st_path[0] == '\0') {
                    st_path = kDefaultTorchStatePath;
                }
                char sbuf[64] {};
                if (TryReadSmallText(st_path, sbuf, sizeof(sbuf), nullptr)) {
                    if (ParseTorchPowerText(sbuf)) {
                        state_active = true;
                        active_src = "state_file";
                    }
                }
            }

            /* Layer 2b: Test-only DIJUN_TORCH_SYSFS_DIR override (NEVER poll stock WO xrisp_flash sysfs) */
            if (!dual_active && !state_active) {
                const char *sdir = ::getenv("DIJUN_TORCH_SYSFS_DIR");
                if (sdir != nullptr && sdir[0] != '\0') {
                    char p_en[256] {};
                    char p_pw[256] {};
                    std::snprintf(p_en, sizeof(p_en), "%s/xrisp_flash_torch_en", sdir);
                    std::snprintf(p_pw, sizeof(p_pw), "%s/xrisp_flash_power", sdir);
                    char tbuf[128] {};
                    if (TryReadSmallText(p_en, tbuf, sizeof(tbuf), nullptr) && ParseTorchEnText(tbuf)) {
                        sysfs_active = true;
                        active_src = "env_sysfs_torch_en";
                    } else if (TryReadSmallText(p_pw, tbuf, sizeof(tbuf), nullptr) && ParseTorchPowerText(tbuf)) {
                        sysfs_active = true;
                        active_src = "env_sysfs_power";
                    }
                }
            }

            /* Layer 3: Live torch_diag.log tail fallback */
            PollTorchDiagLogLocked(mono_now);
            if (!dual_active && !state_active && !sysfs_active && als_aux_.torch_diag_active) {
                active_src = "torch_diag";
            }

            const bool prev_active = als_aux_.torch_active;
            const bool now_active = dual_active || state_active || sysfs_active || als_aux_.torch_diag_active;
            if (now_active) {
                if (!prev_active) {
                    const float pre = als_aux_.has_emitted
                                          ? als_aux_.last_emitted_lux
                                          : (als_aux_.persistent_front_valid ? als_aux_.persistent_front_lux
                                                                             : kAlsDefaultColdStartLux);
                    als_aux_.torch_pre_lux = (pre >= 0.0f && pre <= 5000.0f) ? pre : kAlsDefaultColdStartLux;
                }
                als_aux_.torch_last_active_mono_ns = mono_now;
            }
            als_aux_.torch_active = now_active;

            bool cooling = false;
            if (!now_active) {
                if (als_aux_.torch_last_active_mono_ns > 0LL &&
                    (mono_now - als_aux_.torch_last_active_mono_ns) >= 0LL &&
                    (mono_now - als_aux_.torch_last_active_mono_ns) < cool_ns) {
                    cooling = true;
                } else if (als_aux_.torch_diag_off_mono_ns > 0LL &&
                           (mono_now - als_aux_.torch_diag_off_mono_ns) >= 0LL &&
                           (mono_now - als_aux_.torch_diag_off_mono_ns) < cool_ns) {
                    cooling = true;
                }
            }
            als_aux_.torch_cooling = cooling;

            if (now_active != als_aux_.torch_logged_active || cooling != als_aux_.torch_logged_cooling) {
                als_aux_.torch_logged_active = now_active;
                als_aux_.torch_logged_cooling = cooling;
                BridgeDiagLog("als-torch-suppress active=%d cool=%d pre_lux=%.2f src=%s",
                              now_active ? 1 : 0, cooling ? 1 : 0, als_aux_.torch_pre_lux, active_src);
            }
        }
        if (out_active != nullptr) {
            *out_active = als_aux_.torch_active;
        }
        if (out_cooling != nullptr) {
            *out_cooling = als_aux_.torch_cooling;
        }
        return als_aux_.torch_active || als_aux_.torch_cooling;
    }

    float ApplyUserBrightnessOffsetLocked(int64_t mono_now, float base_lux) noexcept
    {
        if (base_lux <= 0.0f) {
            return 0.0f;
        }
        if (als_aux_.user_offset_poll_mono_ns <= 0LL ||
            (mono_now - als_aux_.user_offset_poll_mono_ns) >= 500000000LL) {
            als_aux_.user_offset_poll_mono_ns = mono_now;
            const char *upath = ::getenv("DIJUN_BRIGHTNESS_OFFSET_CONF");
            if (upath == nullptr || upath[0] == '\0') {
                upath = kDefaultBriUserOffsetPath;
            }
            struct stat st {};
            if (::stat(upath, &st) != 0 || st.st_size <= 0) {
                als_aux_.user_offset_scale = 1.0f;
                als_aux_.user_offset_bias_lux = 0.0f;
                als_aux_.user_offset_size = -1;
            } else if (st.st_mtime != als_aux_.user_offset_mtime || st.st_size != als_aux_.user_offset_size) {
                als_aux_.user_offset_mtime = st.st_mtime;
                als_aux_.user_offset_size = st.st_size;
                char obuf[256] {};
                if (TryReadSmallText(upath, obuf, sizeof(obuf), nullptr)) {
                    float scale = 1.0f;
                    float bias = 0.0f;
                    const char *ps = std::strstr(obuf, "offset_scale_permil=");
                    if (ps != nullptr) {
                        long pm = ::strtol(ps + 20, nullptr, 10);
                        if (pm >= 500L && pm <= 2000L) {
                            scale = static_cast<float>(pm) / 1000.0f;
                        }
                    }
                    const char *pb = std::strstr(obuf, "offset_lux_bias=");
                    if (pb != nullptr) {
                        float bv = ::strtof(pb + 16, nullptr);
                        if (IsFiniteFloat(bv) && bv >= -50.0f && bv <= 200.0f) {
                            bias = bv;
                        }
                    }
                    als_aux_.user_offset_scale = scale;
                    als_aux_.user_offset_bias_lux = bias;
                }
            }
        }
        float adj = base_lux * als_aux_.user_offset_scale + als_aux_.user_offset_bias_lux;
        return (adj > 0.01f) ? adj : 0.01f;
    }

    bool PickFusedAuxLuxLocked(int64_t mono_now, float *out_lux, const AlsAuxChannel **out_src,
                               bool *out_boost = nullptr, bool *out_occl = nullptr,
                               bool *out_dual = nullptr,
                               bool *out_indoor_back = nullptr) noexcept
    {
        if (out_boost != nullptr) {
            *out_boost = false;
        }
        if (out_occl != nullptr) {
            *out_occl = false;
        }
        if (out_dual != nullptr) {
            *out_dual = false;
        }
        if (out_indoor_back != nullptr) {
            *out_indoor_back = false;
        }

        const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
        const AlsAuxChannel &ch_boled = als_aux_.channels[kAuxSlotLightBoled];
        const AlsAuxChannel &ch_back = als_aux_.channels[kAuxSlotBackLight];

        /* 1. Front under-display TCS3720 is ALWAYS the primary source. */
        const AlsSampleState primary_state = EvaluatePrimaryAlsStateLocked(mono_now, kAlsPrimaryFreshNs);
        const AlsSampleState strm_state = EvaluateAuxChannelStateLocked(ch_strm, mono_now, kAlsAuxFreshNs);
        const AlsSampleState boled_state = EvaluateAuxChannelStateLocked(ch_boled, mono_now, kAlsAuxFreshNs);

        const bool primary_fresh = IsValidSampleState(primary_state);
        const bool strm_fresh = IsValidSampleState(strm_state);
        int64_t cct_elapsed = 0LL;
        const bool cct_lux_fresh =
            als_aux_.last_cct_lux_valid &&
            als_aux_.last_cct_lux >= 0.01f &&
            SafeElapsedNs(mono_now, als_aux_.last_cct_lux_mono_ns, &cct_elapsed) &&
            cct_elapsed <= kAlsAuxFreshNs;

        bool have_front = false;
        float front_raw_lux = 0.0f;
        const AlsAuxChannel *base_src = &ch_strm;

        const bool boled_fresh = IsValidSampleState(boled_state);
        const float boled_raw_unfiltered = boled_fresh ? ch_boled.last_lux : 0.0f;

        if (primary_fresh && strm_fresh) {
            have_front = true;
            /* If one front stream updated >= 150ms more recently with a sharp dark drop,
             * prefer the fresher reading with overflow-safe timestamp subtraction. */
            if (IsStrictlyNewerByNs(ch_strm.last_mono_ns, als_aux_.primary_last_mono_ns, 150000000LL) &&
                ch_strm.last_lux < als_aux_.primary_last_lux * 0.5f) {
                front_raw_lux = ch_strm.last_lux;
            } else if (IsStrictlyNewerByNs(als_aux_.primary_last_mono_ns, ch_strm.last_mono_ns, 150000000LL) &&
                       als_aux_.primary_last_lux < ch_strm.last_lux * 0.5f) {
                front_raw_lux = als_aux_.primary_last_lux;
            } else if (als_aux_.primary_last_lux >= 0.01f) {
                front_raw_lux = als_aux_.primary_last_lux;
            } else if (ch_strm.last_lux >= 0.01f) {
                front_raw_lux = ch_strm.last_lux;
            } else {
                front_raw_lux = 0.0f;
            }
            base_src = &ch_strm;
        } else if (primary_fresh) {
            have_front = true;
            front_raw_lux = als_aux_.primary_last_lux;
            base_src = &ch_strm;
        } else if (strm_fresh) {
            have_front = true;
            front_raw_lux = ch_strm.last_lux;
            base_src = &ch_strm;
        } else if (als_aux_.persistent_front_valid && !boled_fresh &&
                   boled_state != AlsSampleState::kInvalid &&
                   !als_aux_.occl_latched && !als_aux_.prox_near) {
            have_front = true;
            front_raw_lux = als_aux_.persistent_front_lux;
            base_src = &ch_strm;
        }

        bool has_valid_bri = false;
        RefreshBoledDbvLutLocked(mono_now);
        const float bri_norm = ReadPanelBacklightNormLocked(mono_now, &has_valid_bri);
        const float eff_bri_norm = UpdateBacklightTrackLocked(bri_norm, has_valid_bri, mono_now);
        const float oled_floor = ComputeBoledEffectiveOledFloorLocked(mono_now, eff_bri_norm);
        const bool bri_recently_rose =
            (als_aux_.backlight_rise_mono_ns > 0LL) &&
            (mono_now >= als_aux_.backlight_rise_mono_ns) &&
            ((mono_now - als_aux_.backlight_rise_mono_ns) < kOcclBriStepSuppressNs);
        float grav_nz = 0.0f;
        const bool has_grav_nz = GetGravityNormalZLocked(mono_now, &grav_nz);
        const bool is_face_down = has_grav_nz && (grav_nz < kPostureFaceDownMaxNz);

        /* Torch mutual exclusion: while rear flash/torch is ON or in 2.5s post-off cooldown,
         * hard-suppress rear BackLight AND clamp LightBoled boost!
         * b000029 T4: If a sudden high rear ALS sample arrives (>= 350 lux, e.g. 537,593 lux flash
         * direct bleed), force-reprobe the dual torch state files immediately to bypass the 50ms
         * poll TTL and catch frame 0 with 0ms latency, and purge stale rear latches. */
        const bool raw_back_probe_fresh = HasFreshBackSampleLocked(mono_now);
        const float raw_back_probe_lux = raw_back_probe_fresh ? ReadFreshRawBackLuxLocked(mono_now) : 0.0f;
        const bool spike_reprobe = raw_back_probe_fresh && (raw_back_probe_lux >= kDualAlsBackBrightLux);
        const bool torch_suppressed = IsTorchSuppressedLocked(mono_now, nullptr, nullptr, spike_reprobe);
        if (torch_suppressed) {
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            als_aux_.back_handover_latched = false;
            als_aux_.back_handover_cand_mono_ns = 0LL;
            als_aux_.indoor_src_is_back = false;
            als_aux_.indoor_src_last_back_lux = 0.0f;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.has_back_lux = false;
            als_aux_.last_back_lux = 0.0f;
            als_aux_.last_back_mono_ns = 0LL;
            als_aux_.channels[kAuxSlotBackLight].has_sample = false;
            als_aux_.channels[kAuxSlotBackLight].last_lux = 0.0f;
            als_aux_.channels[kAuxSlotBackLight].last_mono_ns = 0LL;
        }
        const bool back_fresh = !torch_suppressed && raw_back_probe_fresh;
        const float raw_back_lux = back_fresh ? raw_back_probe_lux : 0.0f;
        const bool front_handover_ready = IsFrontCalibHandoverReadyLocked(mono_now);

        /* Preliminary calibrated front lux for direct-bright-light proximity exemption */
        const bool have_live_front_calib = (primary_fresh || strm_fresh);
        float front_cal = 0.0f;
        if (have_front) {
            front_cal = have_live_front_calib
                            ? CalibrateFrontUnderDisplayLux(front_raw_lux)
                            : front_raw_lux;
            if (!IsFiniteFloat(front_cal) || front_cal < 0.0f) {
                front_cal = 0.0f;
            }
        }

        const bool boled_cross_now =
            als_aux_.boled_cross_confirmed_latched ||
            (front_cal >= kBoledBoostCalibGateLux) ||
            (back_fresh && raw_back_lux >= kBoledBackConfirmLux);
        const float boled_raw = boled_fresh
                                    ? FilterBoledRawForFusionLocked(mono_now, ch_boled.last_mono_ns,
                                                                    boled_raw_unfiltered, boled_cross_now)
                                    : 0.0f;

        /* Real flashlight/sun held near earpiece triggers HW proximity (R2 L686-688: boled=694k,
         * prox_near=1); exempt genuine high front illuminance while keeping true pocket/ear occluded. */
        const bool effective_prox_occl = IsEffectiveProxOccludedLocked(
            have_live_front_calib, front_cal, boled_fresh, boled_raw, torch_suppressed);

        int64_t ff_elapsed = 0LL;
        const bool in_first_frame_window =
            als_aux_.bootstrap_awaiting_real_hw &&
            !als_aux_.has_emitted &&
            SafeElapsedNs(mono_now, als_aux_.enable_mono_ns, &ff_elapsed) &&
            (ff_elapsed <= kAlsFirstFrameWindowNs);
        const bool allow_first_frame_seed =
            in_first_frame_window && !effective_prox_occl && !als_aux_.occl_latched && !torch_suppressed;
        const float first_frame_floor_min =
            (allow_first_frame_seed && (eff_bri_norm * kDefaultBacklightMax < kAlsFirstFrameWakeDbvGuard))
                ? kAlsFirstFrameWakeMinFloorRaw
                : 0.0f;

        bool boled_boost_active = false;
        float boled_boost_lux = ComputeSafeBoledBoostLocked(
            mono_now, boled_fresh, boled_raw, oled_floor, front_cal, raw_back_lux,
            effective_prox_occl, torch_suppressed, &boled_boost_active);
        if (boled_boost_active) {
            /* Keep indoor LightBoled pre-latched with zero pending timer so stepping across
             * the 66k..96k boost ramp / hysteresis edge is strictly monotonic with zero dip. */
            als_aux_.boled_indoor_latched = true;
            ResetBoledIndoorTimersLocked();
        }
        bool boled_indoor_active = false;
        float boled_indoor_lux = ComputeBoledIndoorLuxLocked(
            mono_now, boled_fresh, boled_raw, oled_floor,
            effective_prox_occl, torch_suppressed, bri_recently_rose, &boled_indoor_active,
            allow_first_frame_seed, boled_boost_active, first_frame_floor_min);
        if (torch_suppressed && boled_boost_lux > als_aux_.torch_pre_lux) {
            boled_boost_lux = als_aux_.torch_pre_lux;
        }
        if (torch_suppressed && boled_indoor_lux > als_aux_.torch_pre_lux) {
            boled_indoor_lux = als_aux_.torch_pre_lux;
        }

        if (!have_front) {
            UpdateOcclusionStateLocked(mono_now, false, 0.0f, boled_fresh, boled_raw,
                                       oled_floor, back_fresh, raw_back_lux, front_handover_ready,
                                       effective_prox_occl, torch_suppressed,
                                       boled_boost_active, boled_boost_lux);
            if (back_fresh && !torch_suppressed && !als_aux_.occl_latched &&
                !effective_prox_occl && als_aux_.occl_enter_cand_mono_ns <= 0LL) {
                if (als_aux_.back_cal_baseline_lux <= 0.0f) {
                    als_aux_.back_cal_baseline_lux = raw_back_lux;
                } else {
                    als_aux_.back_cal_baseline_lux =
                        als_aux_.back_cal_baseline_lux * 0.85f + raw_back_lux * 0.15f;
                }
            }
            if (boled_boost_active && boled_boost_lux >= 0.05f) {
                als_aux_.back_handover_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
                als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                als_aux_.strong_backlight_latched = false;
                als_aux_.strong_backlight_cand_mono_ns = 0LL;
                const float eff_boled_lux =
                    (boled_indoor_lux > boled_boost_lux) ? boled_indoor_lux : boled_boost_lux;
                const float out_v = (!is_face_down && raw_back_lux > eff_boled_lux && front_handover_ready)
                                        ? raw_back_lux
                                        : eff_boled_lux;
                *out_lux = CompressHighLux(ApplyUserBrightnessOffsetLocked(mono_now, out_v));
                if (out_boost != nullptr) {
                    *out_boost = true;
                }
                *out_src = (out_v == raw_back_lux && raw_back_lux > eff_boled_lux) ? &ch_back : &ch_boled;
                return true;
            }
            if (cct_lux_fresh && !als_aux_.occl_latched) {
                als_aux_.back_handover_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
                als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                als_aux_.strong_backlight_latched = false;
                als_aux_.strong_backlight_cand_mono_ns = 0LL;
                *out_lux = CompressHighLux(ApplyUserBrightnessOffsetLocked(
                    mono_now, CalibrateFrontUnderDisplayLux(als_aux_.last_cct_lux)));
                *out_src = &ch_strm;
                return true;
            }
            if (als_aux_.occl_latched) {
                als_aux_.back_handover_latched = false;
                als_aux_.back_handover_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_latched = false;
                als_aux_.boled_indoor_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
                als_aux_.boled_indoor_ema_mono_ns = 0LL;
                als_aux_.boled_indoor_ema_lux = 0.0f;
                als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
                als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
                als_aux_.strong_backlight_latched = false;
                als_aux_.strong_backlight_cand_mono_ns = 0LL;
                *out_lux = 0.0f;
                if (out_occl != nullptr) {
                    *out_occl = true;
                }
                *out_src = &ch_strm;
                return true;
            }
            /* R4P8-S1: Hysteresis-stabilized indoor front LightBoled + posture-guarded rear BackLight.
             * When LightBoled is explicitly kInvalid before any valid frame in this epoch, never
             * disguise kInvalid as kUnseen for immediate rear-first handover. */
            const bool allow_indoor_back =
                front_handover_ready && !torch_suppressed && !is_face_down &&
                !als_aux_.occl_latched &&
                (als_aux_.back_handover_latched || als_aux_.occl_enter_cand_mono_ns <= 0LL) &&
                !(!als_aux_.has_emitted && boled_state == AlsSampleState::kInvalid);
            const bool use_back = UpdateBackHandoverLatchLocked(
                mono_now, raw_back_lux, back_fresh, allow_indoor_back, false,
                allow_first_frame_seed && (boled_state != AlsSampleState::kInvalid));
            const float front_est = (boled_indoor_active && boled_indoor_lux >= 0.05f) ? boled_indoor_lux : 0.0f;
            const float back_est = (use_back && raw_back_lux >= 0.05f) ? raw_back_lux : 0.0f;
            if (front_est > 0.0f || back_est > 0.0f) {
                float picked_lux = 0.0f;
                bool picked_back = false;
                bool picked_strong_back = false;
                bool picked_indoor_back = false;
                SelectIndoorSourceLocked(mono_now, front_est, back_est, is_face_down,
                                         &picked_lux, &picked_back, &picked_strong_back, &picked_indoor_back);
                *out_lux = CompressHighLux(ApplyUserBrightnessOffsetLocked(mono_now, picked_lux));
                if (out_dual != nullptr) {
                    *out_dual = picked_strong_back;
                }
                if (out_indoor_back != nullptr) {
                    *out_indoor_back = picked_indoor_back;
                }
                *out_src = picked_back ? &ch_back : &ch_boled;
                return true;
            }
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            /* R4P8-S1: Screen-on first-frame safe seed when LightBoled / BackLight already have
             * non-zero optical energy (e.g. SB671..SB675 LightBoled=1154 + BackLight=0.50) to
             * prevent a 0.0000 lux dark flash on wake without ever lifting true pitch-dark rooms. */
            if (allow_first_frame_seed && !als_aux_.occl_latched) {
                float seed_lux = 0.0f;
                const AlsAuxChannel *seed_src = &ch_boled;
                bool seed_indoor_back = false;
                if (TryComputeFirstFrameSafeSeedLocked(
                        boled_state, boled_raw, oled_floor, first_frame_floor_min,
                        back_fresh, raw_back_lux, is_face_down, ch_boled, ch_back,
                        &seed_lux, &seed_src, &seed_indoor_back)) {
                    *out_lux = CompressHighLux(ApplyUserBrightnessOffsetLocked(mono_now, seed_lux));
                    if (out_indoor_back != nullptr) {
                        *out_indoor_back = seed_indoor_back;
                    }
                    *out_src = seed_src;
                    return true;
                }
            }
            if (!boled_fresh) {
                if (!als_aux_.bootstrap_awaiting_real_hw &&
                    (boled_state == AlsSampleState::kInvalid || strm_state == AlsSampleState::kInvalid)) {
                    *out_lux = 0.0f;
                    *out_src = &ch_boled;
                    return true;
                }
                return false;
            }
            /* Defer emitting 0.0 from an indoor-range LightBoled frame right after ENABLE(5)
             * or subhal-hot-replay-aux while rear sip2326 BackLight has not delivered its first sample. */
            const int64_t warmup_ref_ns =
                (als_aux_.aux_activate_mono_ns > als_aux_.enable_mono_ns)
                    ? als_aux_.aux_activate_mono_ns
                    : als_aux_.enable_mono_ns;
            int64_t warmup_el = 0LL;
            const bool in_back_warmup =
                !back_fresh && !torch_suppressed &&
                SafeElapsedNs(mono_now, warmup_ref_ns, &warmup_el) &&
                (warmup_el < kAlsBackWarmupDeferNs);
            if (in_back_warmup) {
                return false;
            }
            *out_lux = 0.0f;
            *out_src = &ch_boled;
            return true;
        }

        /* 2. Debounced Schmitt-hysteresis front occlusion state machine (immune to dark desktop) */
        UpdateOcclusionStateLocked(mono_now, have_live_front_calib, front_cal,
                                   boled_fresh, boled_raw, oled_floor,
                                   back_fresh, raw_back_lux, front_handover_ready,
                                   effective_prox_occl, torch_suppressed,
                                   boled_boost_active, boled_boost_lux);

        /* Maintain calibrated front & rear ambient baselines outside occlusion / pending drop windows */
        const bool front_stalled_zero = (front_cal < 0.01f);
        if (!als_aux_.occl_latched && !effective_prox_occl &&
            als_aux_.occl_enter_cand_mono_ns <= 0LL) {
            if (have_live_front_calib) {
                if (!front_stalled_zero) {
                    if (als_aux_.front_cal_baseline_lux <= 0.0f) {
                        als_aux_.front_cal_baseline_lux = front_cal;
                    } else {
                        als_aux_.front_cal_baseline_lux =
                            als_aux_.front_cal_baseline_lux * 0.85f + front_cal * 0.15f;
                    }
                } else if (front_handover_ready) {
                    als_aux_.front_cal_baseline_lux = 0.0f;
                }
            }
            if (back_fresh && !torch_suppressed) {
                if (als_aux_.back_cal_baseline_lux <= 0.0f) {
                    als_aux_.back_cal_baseline_lux = raw_back_lux;
                } else {
                    als_aux_.back_cal_baseline_lux =
                        als_aux_.back_cal_baseline_lux * 0.85f + raw_back_lux * 0.15f;
                }
            }
        }

        /* 3. R4-A3 single-stream anti-leakage fusion (unlocked indoor LightBoled + BackLight):
         *    - Alive calibrated front (TYPE_LIGHT / LightStrm > 0) is authoritative indoors.
         *    - When calibrated front stalls at 0.00 (no OS4 CWB), piecewise DBV-subtracted
         *      LightBoled (strict negative feedback) and posture/proximity-guarded rear BackLight
         *      seamlessly cover 0..350+ lux without deadzones or positive-feedback lock.
         *    - High-illuminance LightBoled seamlessly takes over for flashlight / sunlight HBM. */
        float unified = front_cal;
        const bool direct_boled_takeover =
            boled_boost_active && (boled_boost_lux > front_cal) &&
            (boled_boost_lux >= 0.05f);
        const bool front_was_alive = (als_aux_.front_calib_last_nonzero_mono_ns > 0LL);
        const bool allow_back_handover =
            front_stalled_zero && front_handover_ready && !torch_suppressed && !is_face_down &&
            !als_aux_.occl_latched &&
            (als_aux_.back_handover_latched || als_aux_.occl_enter_cand_mono_ns <= 0LL) &&
            !direct_boled_takeover;
        const bool use_back_handover =
            UpdateBackHandoverLatchLocked(mono_now, raw_back_lux, back_fresh, allow_back_handover,
                                          front_was_alive, allow_first_frame_seed);

        if (boled_boost_active && !als_aux_.occl_latched && out_boost != nullptr) {
            *out_boost = true;
        }
        if (direct_boled_takeover) {
            ResetBoledIndoorTimersLocked();
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            const float eff_boled_lux =
                (front_stalled_zero && boled_indoor_lux > boled_boost_lux)
                    ? boled_indoor_lux
                    : boled_boost_lux;
            if (front_stalled_zero && front_handover_ready && !torch_suppressed && !is_face_down &&
                raw_back_lux > eff_boled_lux) {
                unified = raw_back_lux;
                base_src = &ch_back;
            } else {
                unified = eff_boled_lux;
                base_src = &ch_boled;
            }
        } else if (front_stalled_zero && !als_aux_.occl_latched && cct_lux_fresh) {
            ResetBoledIndoorTimersLocked();
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            unified = CalibrateFrontUnderDisplayLux(als_aux_.last_cct_lux);
        } else if (front_stalled_zero && !als_aux_.occl_latched &&
                   ((boled_indoor_active && boled_indoor_lux >= 0.05f) || use_back_handover)) {
            const float front_est =
                (boled_indoor_active && boled_indoor_lux >= 0.05f) ? boled_indoor_lux : 0.0f;
            const float back_est =
                (use_back_handover && raw_back_lux >= 0.05f) ? raw_back_lux : 0.0f;
            float picked_lux = 0.0f;
            bool picked_back = false;
            bool picked_strong_back = false;
            bool picked_indoor_back = false;
            SelectIndoorSourceLocked(mono_now, front_est, back_est, is_face_down,
                                     &picked_lux, &picked_back, &picked_strong_back, &picked_indoor_back);
            unified = picked_lux;
            base_src = picked_back ? &ch_back : &ch_boled;
            if (out_dual != nullptr) {
                *out_dual = picked_strong_back;
            }
            if (out_indoor_back != nullptr) {
                *out_indoor_back = picked_indoor_back;
            }
            if (picked_back && !als_aux_.front_handover_logged) {
                als_aux_.front_handover_logged = true;
                BridgeDiagLog("als-backlight-handover stall_zero=1 back=%.2f strong=%d",
                              raw_back_lux, picked_strong_back ? 1 : 0);
            }
        } else if (front_stalled_zero && allow_first_frame_seed && !als_aux_.occl_latched) {
            /* R4P8-S1: Screen-on first-frame safe seed when LightStrm arrives as 0.0000 while
             * LightBoled or BackLight already reports valid non-zero optical energy (SB671..SB675). */
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            float seed_lux = 0.0f;
            const AlsAuxChannel *seed_src = &ch_boled;
            bool seed_indoor_back = false;
            if (TryComputeFirstFrameSafeSeedLocked(
                    boled_state, boled_raw, oled_floor, first_frame_floor_min,
                    back_fresh, raw_back_lux, is_face_down, ch_boled, ch_back,
                    &seed_lux, &seed_src, &seed_indoor_back)) {
                unified = seed_lux;
                base_src = seed_src;
                if (out_indoor_back != nullptr) {
                    *out_indoor_back = seed_indoor_back;
                }
            }
        } else if (als_aux_.occl_latched) {
            ResetBoledIndoorFullLocked();
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            if ((!primary_fresh || als_aux_.primary_last_lux < 0.5f) &&
                (!strm_fresh || ch_strm.last_lux < 0.5f)) {
                unified = 0.0f;
            } else if (front_cal > 0.0f) {
                float occ = front_cal * kOcclusionScale;
                if (occ > kOcclusionMaxLux) {
                    occ = kOcclusionMaxLux;
                }
                unified = occ;
            }
            if (out_occl != nullptr) {
                *out_occl = true;
            }
            if (!effective_prox_occl && !torch_suppressed) {
                bool assisted = false;
                const float lifted = ComputeDebouncedStrongBacklightAssistLocked(
                    mono_now, unified, raw_back_lux, false, kDualAlsBackAssistGain, &assisted);
                if (assisted) {
                    unified = lifted;
                    if (out_dual != nullptr) {
                        *out_dual = true;
                    }
                    if (out_occl != nullptr) {
                        *out_occl = false;
                    }
                }
            } else {
                als_aux_.strong_backlight_latched = false;
                als_aux_.strong_backlight_cand_mono_ns = 0LL;
            }
        } else if (!torch_suppressed && !front_stalled_zero) {
            ResetBoledIndoorTimersLocked();
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            bool assisted = false;
            const float lifted = ComputeDebouncedStrongBacklightAssistLocked(
                mono_now, unified, raw_back_lux, effective_prox_occl, kDualAlsBackAssistGain, &assisted);
            if (assisted) {
                unified = lifted;
                if (out_dual != nullptr) {
                    *out_dual = true;
                }
            }
        } else {
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.strong_backlight_latched = false;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
        }

        unified = ApplyUserBrightnessOffsetLocked(mono_now, unified);
        *out_lux = CompressHighLux(unified);
        *out_src = (base_src != nullptr) ? base_src : &ch_strm;
        return true;
    }

    static int64_t ResolveAlsStaleBootstrapNs() noexcept
    {
        const char *env = ::getenv("DIJUN_ALS_STALE_BOOTSTRAP_MS");
        if (env != nullptr && env[0] != '\0') {
            char *end = nullptr;
            long long ms = ::strtoll(env, &end, 10);
            if (end != env && ms >= 1LL && ms <= 600000LL) {
                return static_cast<int64_t>(ms) * 1000000LL;
            }
        }
        return 30000000000LL; /* 30s default cross-environment cache freshness window */
    }

    bool MaybeBuildAuxFusedAlsLocked(int64_t hev_ts, int64_t fallback_ts, int64_t mono_now,
                                     struct dijun_sensor_event_wire *out) noexcept
    {
        if (!als_aux_.fallback_enabled || out == nullptr) {
            return false;
        }
        RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
        if (als_rt == nullptr || !als_rt->enabled) {
            return false;
        }

        const bool primary_real_fresh = IsPrimaryAlsFreshLocked(mono_now, kAlsPrimaryFreshNs);
        const AlsAuxChannel &ch_strm_ref = als_aux_.channels[kAuxSlotLightStrm];
        const bool strm_real_fresh = IsAuxChannelFreshLocked(ch_strm_ref, mono_now, kAlsAuxFreshNs);
        const bool real_hw_front = primary_real_fresh || strm_real_fresh;

        const int64_t heartbeat_ns = ResolveAlsHeartbeatNs();
        const bool allow_steady_hb = ShouldEmitSteadyAlsHeartbeatLocked(mono_now);

        float target_lux = 0.0f;
        const AlsAuxChannel *src_ch = nullptr;
        bool is_boost = false;
        bool is_occl = false;
        bool is_dual = false;
        bool is_indoor_back = false;
        if (!PickFusedAuxLuxLocked(mono_now, &target_lux, &src_ch, &is_boost, &is_occl, &is_dual, &is_indoor_back) ||
            src_ch == nullptr) {
            if (!HasAnyFreshAlsOpticalSampleLocked(mono_now)) {
                als_aux_.smooth_pending = false;
                als_aux_.fast_drop_since_mono_ns = 0LL;
                als_aux_.fast_drop_noise_since_mono_ns = 0LL;
            } else if (als_aux_.fast_drop_noise_since_mono_ns > 0LL &&
                       (mono_now < als_aux_.fast_drop_noise_since_mono_ns ||
                        (mono_now - als_aux_.fast_drop_noise_since_mono_ns) >= kAlsFastDropResetHoldNs)) {
                als_aux_.fast_drop_since_mono_ns = 0LL;
                als_aux_.fast_drop_noise_since_mono_ns = 0LL;
            }
            /* If hardware optical channels went quiet (>2.5s) in steady darkness while screen is ON
             * with an active subscriber and real samples were already emitted in this session,
             * keep feeding periodic steady-state ALS heartbeats so event-driven OHOS
             * DisplayPowerBrightness darkenDebounceTime (3000ms) never starves. */
            if (!allow_steady_hb || !als_aux_.has_emitted) {
                return false;
            }
            int64_t quiet_elapsed = 0LL;
            if (!SafeElapsedNs(mono_now, als_aux_.last_emit_mono_ns, &quiet_elapsed) ||
                quiet_elapsed < heartbeat_ns) {
                return false;
            }
            const float steady_lux = (IsFiniteFloat(als_aux_.smooth_lux) && als_aux_.smooth_lux >= 0.0f)
                                         ? als_aux_.smooth_lux
                                         : 0.0f;
            struct dijun_sensor_event_wire hw_quiet {};
            hw_quiet.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
            hw_quiet.version = 1;
            hw_quiet.timestamp_ns = (hev_ts > 0) ? hev_ts : fallback_ts;
            hw_quiet.option = als_rt->option;
            hw_quiet.mode = als_rt->mode;
            hw_quiet.values[0] = steady_lux;
            hw_quiet.values[1] = als_aux_.last_cct_kelvin;
            hw_quiet.values[2] = 2.0f;
            hw_quiet.data_len = 3U * sizeof(float);
            als_aux_.last_emitted_lux = steady_lux;
            als_aux_.last_emit_mono_ns = mono_now;
            als_aux_.aux_emit_count++;
            LogSubHalSampleLocked(als_rt, hw_quiet);
            *out = hw_quiet;
            return true;
        }

        als_aux_.target_lux = target_lux;
        als_aux_.last_src_ch = src_ch;
        if (hev_ts > 0LL) {
            als_aux_.last_hev_ts_ns = hev_ts;
        }

        int64_t en_elapsed = 0LL;
        const bool in_warmup_window =
            SafeElapsedNs(mono_now, als_aux_.enable_mono_ns, &en_elapsed) &&
            (en_elapsed < kAlsWarmupZeroIgnoreNs);
        const bool warmup_zero_flush = in_warmup_window && real_hw_front && (target_lux < 0.01f);
        if (warmup_zero_flush && als_aux_.has_emitted) {
            /* Ignore initial 0.0000 flush sentinel right after ENABLE(5) so it neither poisons
             * stale_bootstrap nor drags brightness to zero before real optical readings arrive. */
            return false;
        }
        /* R4P8-S1: On fresh screen-on before any first frame has been emitted, defer an initial
         * 0.0000 LightStrm frame up to 350ms while rear BackLight has not delivered its first sample
         * (covers SB386..SB389 where LightStrm=0 arrived at +159ms and BackLight=15.7 at +217ms). */
        int64_t ff_zero_elapsed = 0LL;
        const bool in_first_frame_zero_defer =
            !als_aux_.has_emitted &&
            !is_occl && !is_boost && !is_dual && !is_indoor_back &&
            (target_lux < 0.01f) &&
            SafeElapsedNs(mono_now, als_aux_.enable_mono_ns, &ff_zero_elapsed) &&
            (ff_zero_elapsed < kAlsFirstFrameZeroDeferNs) &&
            !HasFreshBackSampleLocked(mono_now) &&
            !IsTorchSuppressedLocked(mono_now);
        if (in_first_frame_zero_defer) {
            return false;
        }
        const bool real_hw_override_src =
            (real_hw_front && !warmup_zero_flush) ||
            is_occl ||
            ((is_boost || is_dual || is_indoor_back || (src_ch == &als_aux_.channels[kAuxSlotLightBoled])) &&
             (!in_warmup_window || target_lux >= 0.01f));

        const bool is_active_indoor_pair_switch =
            (als_aux_.last_picked_src_ch != nullptr) &&
            (src_ch != als_aux_.last_picked_src_ch) &&
            (als_aux_.smooth_lux >= 1.0f) &&
            ((als_aux_.last_picked_src_ch == &als_aux_.channels[kAuxSlotLightBoled] &&
              src_ch == &als_aux_.channels[kAuxSlotBackLight]) ||
             (als_aux_.last_picked_src_ch == &als_aux_.channels[kAuxSlotBackLight] &&
              src_ch == &als_aux_.channels[kAuxSlotLightBoled]));
        if (is_active_indoor_pair_switch) {
            als_aux_.last_src_change_mono_ns = mono_now;
        }
        als_aux_.last_picked_src_ch = src_ch;
        const bool in_indoor_src_switch_ramp =
            !is_boost && !is_occl && !is_dual &&
            (target_lux < kDualAlsBackBrightLux) &&
            (als_aux_.last_src_change_mono_ns > 0LL) &&
            (mono_now >= als_aux_.last_src_change_mono_ns) &&
            ((mono_now - als_aux_.last_src_change_mono_ns) < kAlsSrcSwitchSmoothWindowNs);

        bool bootstrap_zero_delay_override = false;
        if (real_hw_override_src && als_aux_.bootstrap_awaiting_real_hw) {
            const float l_cur = InlineLogf(1.0f + als_aux_.smooth_lux);
            const float l_tgt = InlineLogf(1.0f + target_lux);
            if (als_aux_.stale_bootstrap || (AbsDiff(l_tgt, l_cur) >= 1.5f)) {
                bootstrap_zero_delay_override = true;
            }
            als_aux_.bootstrap_awaiting_real_hw = false;
            als_aux_.stale_bootstrap = false;
        }

        const bool was_pending = als_aux_.smooth_pending;
        if (!als_aux_.has_emitted || bootstrap_zero_delay_override) {
            als_aux_.smooth_lux = target_lux;
            als_aux_.last_smooth_mono_ns = mono_now;
            als_aux_.smooth_pending = false;
            als_aux_.fast_drop_since_mono_ns = 0LL;
            als_aux_.fast_drop_noise_since_mono_ns = 0LL;
        } else {
            /* P1-4: expire stale fast-drop noise hold (or clock rollback) before deadband & drop_matches. */
            if (als_aux_.fast_drop_noise_since_mono_ns > 0LL &&
                (mono_now < als_aux_.fast_drop_noise_since_mono_ns ||
                 (mono_now - als_aux_.fast_drop_noise_since_mono_ns) >= kAlsFastDropResetHoldNs)) {
                als_aux_.fast_drop_since_mono_ns = 0LL;
                als_aux_.fast_drop_noise_since_mono_ns = 0LL;
            }
            const int64_t elapsed_smooth =
                (als_aux_.last_smooth_mono_ns > 0LL) ? (mono_now - als_aux_.last_smooth_mono_ns) : kAlsAuxMinEmitNs;
            if (!was_pending || elapsed_smooth >= 20000000LL) {
                float dt_ms = was_pending ? (static_cast<float>(elapsed_smooth) / 1000000.0f) : 40.0f;
                if (dt_ms < 20.0f) {
                    dt_ms = 20.0f;
                } else if (dt_ms > 300.0f) {
                    dt_ms = 300.0f;
                }
                const float l_cur = InlineLogf(1.0f + als_aux_.smooth_lux);
                const float l_tgt = InlineLogf(1.0f + target_lux);
                const float diff_ln = l_tgt - l_cur;
                if (AbsDiff(l_tgt, l_cur) <= 0.025f) {
                    als_aux_.smooth_lux = target_lux;
                    als_aux_.smooth_pending = false;
                    if (als_aux_.fast_drop_since_mono_ns > 0LL &&
                        mono_now > 0LL && target_lux > 0.15f) {
                        if (als_aux_.fast_drop_noise_since_mono_ns <= 0LL) {
                            als_aux_.fast_drop_noise_since_mono_ns = mono_now;
                        }
                    } else {
                        als_aux_.fast_drop_since_mono_ns = 0LL;
                        als_aux_.fast_drop_noise_since_mono_ns = 0LL;
                    }
                } else {
                    bool fast_drop_confirmed = false;
                    const float drop_ln = (diff_ln < 0.0f) ? -diff_ln : 0.0f;
                    const bool drop_matches =
                        (diff_ln < 0.0f) &&
                        (drop_ln >= kAlsFastDropEnterLogDiff ||
                         (als_aux_.fast_drop_since_mono_ns > 0LL && drop_ln >= kAlsFastDropKeepLogDiff));
                    if (drop_matches) {
                        als_aux_.fast_drop_noise_since_mono_ns = 0LL;
                        if (als_aux_.fast_drop_since_mono_ns <= 0LL ||
                            mono_now < als_aux_.fast_drop_since_mono_ns) {
                            als_aux_.fast_drop_since_mono_ns = mono_now;
                        }
                        fast_drop_confirmed =
                            (mono_now - als_aux_.fast_drop_since_mono_ns) >= kAlsFastDropConfirmNs;
                    } else if (als_aux_.fast_drop_since_mono_ns > 0LL &&
                               diff_ln <= kAlsFastDropResetUpLogDiff && mono_now > 0LL) {
                        if (als_aux_.fast_drop_noise_since_mono_ns <= 0LL) {
                            als_aux_.fast_drop_noise_since_mono_ns = mono_now;
                        }
                        if (diff_ln < 0.0f && mono_now >= als_aux_.fast_drop_since_mono_ns) {
                            fast_drop_confirmed =
                                (mono_now - als_aux_.fast_drop_since_mono_ns) >= kAlsFastDropConfirmNs;
                        }
                    } else {
                        als_aux_.fast_drop_since_mono_ns = 0LL;
                        als_aux_.fast_drop_noise_since_mono_ns = 0LL;
                    }
                    float tau_ms = (diff_ln >= 0.0f)
                                       ? kAlsSmoothTauUpMs
                                       : (is_occl ? kAlsSmoothTauOcclMs
                                                  : (fast_drop_confirmed ? kAlsSmoothTauFastDownMs
                                                                         : kAlsSmoothTauDownMs));
                    if (in_indoor_src_switch_ramp && !fast_drop_confirmed && tau_ms < kAlsSmoothTauSrcSwitchMs) {
                        tau_ms = kAlsSmoothTauSrcSwitchMs;
                    }
                    float alpha = 1.0f - InlineExpf(-dt_ms / tau_ms);
                    if (alpha < 0.05f) {
                        alpha = 0.05f;
                    } else if (alpha > 0.95f) {
                        alpha = 0.95f;
                    }
                    float step_ln = alpha * diff_ln;
                    float max_step_up = kAlsMaxLogStepPer50Ms * (dt_ms / 50.0f);
                    const float max_step_dn_base =
                        is_occl ? kAlsMaxLogStepPer50Ms
                                : (fast_drop_confirmed ? kAlsMaxFastDownLogStepPer50Ms
                                                       : kAlsMaxDownLogStepPer50Ms);
                    float max_step_dn = max_step_dn_base * (dt_ms / 50.0f);
                    if (in_indoor_src_switch_ramp && !fast_drop_confirmed) {
                        const float sw_cap = kAlsMaxSrcSwitchLogStepPer50Ms * (dt_ms / 50.0f);
                        if (max_step_up > sw_cap) max_step_up = sw_cap;
                        if (max_step_dn > sw_cap) max_step_dn = sw_cap;
                    }
                    if (step_ln > max_step_up) {
                        step_ln = max_step_up;
                    } else if (step_ln < -max_step_dn) {
                        step_ln = -max_step_dn;
                    }
                    float l_next = l_cur + step_ln;
                    float next_lux = InlineExpf(l_next) - 1.0f;
                    if (next_lux < 0.0f) {
                        next_lux = 0.0f;
                    }
                    const bool settled_dark = (target_lux <= 0.05f && next_lux <= 0.15f);
                    if (AbsDiff(l_tgt, l_next) <= 0.025f || settled_dark) {
                        als_aux_.smooth_lux = target_lux;
                        als_aux_.smooth_pending = false;
                        if (settled_dark || als_aux_.fast_drop_noise_since_mono_ns <= 0LL) {
                            als_aux_.fast_drop_since_mono_ns = 0LL;
                            als_aux_.fast_drop_noise_since_mono_ns = 0LL;
                        }
                    } else {
                        als_aux_.smooth_lux = next_lux;
                        als_aux_.smooth_pending = true;
                    }
                }
                als_aux_.last_smooth_mono_ns = mono_now;
            }
        }

        const float emit_lux = als_aux_.smooth_lux;
        int64_t min_emit = als_rt->sampling_ns;
        if (min_emit < kAlsAuxMinEmitNs) {
            min_emit = kAlsAuxMinEmitNs;
        }
        if (min_emit > kAlsAuxMaxEmitNs) {
            min_emit = kAlsAuxMaxEmitNs;
        }
        int64_t elapsed = heartbeat_ns;
        if (als_aux_.has_emitted) {
            if (!SafeElapsedNs(mono_now, als_aux_.last_emit_mono_ns, &elapsed)) {
                elapsed = (als_aux_.last_emit_mono_ns <= 0LL) ? heartbeat_ns : 0LL;
            }
        }
        const float rel_thresh = (als_aux_.last_emitted_lux * 0.04f > 0.15f)
                                     ? (als_aux_.last_emitted_lux * 0.04f)
                                     : 0.15f;
        const bool zero_transition =
            ((als_aux_.last_emitted_lux < 0.01f) != (emit_lux < 0.01f));
        const bool final_snap_diff =
            !als_aux_.smooth_pending && (AbsDiff(emit_lux, als_aux_.last_emitted_lux) >= 0.05f);
        const bool sig_change =
            !als_aux_.has_emitted ||
            zero_transition ||
            final_snap_diff ||
            (AbsDiff(emit_lux, als_aux_.last_emitted_lux) >= rel_thresh);
        const bool first_nonzero_override =
            (als_aux_.last_emitted_lux < 0.01f) && (emit_lux >= 0.01f) && !als_aux_.aux_fused_logged;
        const bool due_change =
            bootstrap_zero_delay_override ||
            (sig_change && ((elapsed >= min_emit) || first_nonzero_override));
        /* R3.5.6: Keep controlled steady-state ALS heartbeats (500ms) alive whenever screen is ON
         * with an active subscriber and real samples have been emitted, so event-driven OHOS
         * DisplayPowerBrightness darkenDebounceTime (3000ms) smoothly converges in darkness,
         * while guaranteeing ZERO extra wakeups when screen is OFF or no subscriber exists. */
        const bool due_heartbeat =
            ((als_aux_.aux_emit_count < 2U) || allow_steady_hb) &&
            (elapsed >= heartbeat_ns);
        if (als_aux_.has_emitted && !due_change && !due_heartbeat) {
            return false;
        }

        struct dijun_sensor_event_wire w {};
        w.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
        w.version = 1;
        w.timestamp_ns = (hev_ts > 0) ? hev_ts : fallback_ts;
        w.option = als_rt->option;
        w.mode = als_rt->mode;
        w.values[0] = emit_lux;
        w.values[1] = als_aux_.last_cct_kelvin;
        w.values[2] = 2.0f;
        w.data_len = 3U * sizeof(float);

        als_aux_.has_emitted = true;
        als_aux_.front_emitted_in_session = true;
        als_aux_.last_emitted_lux = emit_lux;
        als_aux_.last_emit_mono_ns = mono_now;
        if (real_hw_override_src && (!due_heartbeat || due_change)) {
            als_aux_.persistent_front_valid = true;
            als_aux_.persistent_front_lux = emit_lux;
            als_aux_.persistent_front_cct = als_aux_.last_cct_kelvin;
            als_aux_.persistent_front_mono_ns = mono_now;
        }
        if (bootstrap_zero_delay_override) {
            als_aux_.color_force_override = true;
            BridgeDiagLog("als-stale-bootstrap-override src=%s lux=%.2f", src_ch->label, emit_lux);
        }
        als_aux_.aux_emit_count++;
        if (!als_aux_.aux_fused_logged) {
            als_aux_.aux_fused_logged = true;
            BridgeDiagLog("als-aux-fused-first src=%s h=%d lux=%.4f cct=%.1f",
                          src_ch->label, src_ch->handle, emit_lux, als_aux_.last_cct_kelvin);
        }
        if (is_boost != als_aux_.front_boost_active) {
            als_aux_.front_boost_active = is_boost;
            BridgeDiagLog("als-front-boost=%d src=%s boled=%.1f fused=%.2f",
                          is_boost ? 1 : 0, src_ch->label,
                          als_aux_.channels[kAuxSlotLightBoled].last_lux, emit_lux);
        }
        if (is_occl != als_aux_.front_occluded_active) {
            als_aux_.front_occluded_active = is_occl;
            BridgeDiagLog("als-front-occl=%d src=%s boled=%.1f base_boled=%.1f fused=%.2f",
                          is_occl ? 1 : 0, src_ch->label,
                          als_aux_.channels[kAuxSlotLightBoled].last_lux,
                          als_aux_.boled_baseline_lux, emit_lux);
        }
        if (is_dual != als_aux_.dual_als_active) {
            als_aux_.dual_als_active = is_dual;
            BridgeDiagLog("als-strong-backlight=%d src=%s front_occl=%d back=%.2f fused=%.2f",
                          is_dual ? 1 : 0, src_ch->label,
                          als_aux_.occl_latched ? 1 : 0,
                          ReadFreshRawBackLuxLocked(mono_now), emit_lux);
        }
        if (is_indoor_back != als_aux_.indoor_back_fallback_active) {
            als_aux_.indoor_back_fallback_active = is_indoor_back;
            BridgeDiagLog("als-indoor-back=%d src=%s front_occl=%d back=%.2f fused=%.2f",
                          is_indoor_back ? 1 : 0, src_ch->label,
                          als_aux_.occl_latched ? 1 : 0,
                          ReadFreshRawBackLuxLocked(mono_now), emit_lux);
        }
        LogSubHalSampleLocked(als_rt, w);
        *out = w;
        return true;
    }

    /*
     * Verified against .115 libbrightness_wrapper.z.so:0xd0b54..0xd0de0 (AmbientColorSensorCallback)
     * and 0xd0f0c -> 0xdf890 (UpdateMultipleLuxBuffer):
     *   - Checks event->sensorTypeId == 14 (0xe) and event->dataLen >= 11 (cmp w3, #0xb)
     *   - Loads float s8 from [event->data + 0x28] (values[10], byte offset 40!) as backLux.
     *   - Front-Dominant Contract:
     *     Under normal indoor/outdoor scenes (raw_back <= 350 lux OR raw_back <= 4 * front_lux),
     *     values[10] strictly tracks calibrated front_lux so .115 UpdateMultipleLuxBuffer never
     *     inverts front/back weighting. Only genuine strong backlight (back > 350 && back > 4*front)
     *     applies a gentle one-way upward lift.
     */
    float ResolveBackLuxForColorLocked(int64_t mono_now, float front_lux) noexcept
    {
        const float safe_front = (IsFiniteFloat(front_lux) && front_lux >= 0.0f) ? front_lux : 0.0f;
        const float probe_back_lux = ReadFreshRawBackLuxLocked(mono_now);
        const bool spike_reprobe = (probe_back_lux >= kDualAlsBackBrightLux) ||
                                   (als_aux_.has_back_lux && als_aux_.last_back_lux >= kDualAlsBackBrightLux);
        if (IsTorchSuppressedLocked(mono_now, nullptr, nullptr, spike_reprobe)) {
            return CompressHighLux(safe_front);
        }
        float raw_back = ReadFreshRawBackLuxLocked(mono_now);
        if (raw_back <= 0.0f && !HasFreshBackSampleLocked(mono_now) &&
            als_aux_.has_back_lux && als_aux_.last_back_lux > 0.0f &&
            als_aux_.last_back_mono_ns > 0LL &&
            (mono_now - als_aux_.last_back_mono_ns) >= 0LL &&
            (mono_now - als_aux_.last_back_mono_ns) <= kDualAlsBackMaxHoldNs) {
            raw_back = als_aux_.last_back_lux;
        }
        const AlsAuxChannel &ch_boled = als_aux_.channels[kAuxSlotLightBoled];
        const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
        const bool boled_fresh = IsAuxChannelFreshLocked(ch_boled, mono_now, kAlsAuxFreshNs);
        const bool prim_fresh = IsPrimaryAlsFreshLocked(mono_now, kAlsPrimaryFreshNs);
        const bool strm_fresh = IsAuxChannelFreshLocked(ch_strm, mono_now, kAlsAuxFreshNs);
        const bool live_front = prim_fresh || strm_fresh;
        float live_front_cal = 0.0f;
        if (prim_fresh && IsFiniteFloat(als_aux_.primary_last_lux) && als_aux_.primary_last_lux > 0.0f) {
            live_front_cal = CalibrateFrontUnderDisplayLux(als_aux_.primary_last_lux);
        }
        if (strm_fresh && IsFiniteFloat(ch_strm.last_lux) && ch_strm.last_lux > 0.0f) {
            const float sc = CalibrateFrontUnderDisplayLux(ch_strm.last_lux);
            if (sc > live_front_cal) {
                live_front_cal = sc;
            }
        }
        const bool effective_prox = IsEffectiveProxOccludedLocked(
            live_front, live_front_cal, boled_fresh, boled_fresh ? ch_boled.last_lux : 0.0f, false);
        if (als_aux_.occl_latched && safe_front <= kOcclLowLightMaxFrontLux &&
            raw_back < kDualAlsBackBrightLux) {
            return 0.0f;
        }
        if (als_aux_.fallback_enabled &&
            (als_aux_.has_emitted ||
             als_aux_.strong_backlight_cand_mono_ns > 0LL ||
             als_aux_.back_handover_cand_mono_ns > 0LL) &&
            !als_aux_.strong_backlight_latched) {
            return CompressHighLux(safe_front);
        }
        const float eff_back = ComputeStrongBacklightAssist(
            safe_front, raw_back, effective_prox, kDualAlsColorAssistGain, nullptr,
            als_aux_.strong_backlight_latched);
        return CompressHighLux(eff_back);
    }

    static void FillColorEventPayload(struct dijun_sensor_event_wire &w,
                                      float cct_kelvin, float front_lux, float back_lux) noexcept
    {
        const float safe_cct = (IsFiniteFloat(cct_kelvin) && cct_kelvin >= 1000.0f && cct_kelvin <= 25000.0f)
                                   ? cct_kelvin
                                   : 5200.0f;
        const float safe_front = (IsFiniteFloat(front_lux) && front_lux >= 0.0f) ? front_lux : 0.0f;
        const float safe_back = (IsFiniteFloat(back_lux) && back_lux >= 0.0f) ? back_lux : safe_front;
        for (size_t i = 0U; i < 12U; ++i) {
            w.values[i] = 0.0f;
        }
        w.values[0] = safe_cct;    /* Standard OHOS ColorData::cct */
        w.values[1] = safe_front;  /* Standard OHOS ColorData::lux */
        w.values[2] = safe_front * 0.33f;
        w.values[3] = safe_front * 0.34f;
        w.values[4] = safe_front * 0.33f;
        w.values[10] = safe_back;  /* +0x28: .115 AmbientColorSensorCallback -> UpdateMultipleLuxBuffer backLux */
        w.values[11] = safe_cct;
        w.data_len = 12U * sizeof(float); /* 48 bytes (>= 44B required for [x8, #0x28], zero OOB) */
    }

    bool CanEmitColorLocked(int64_t mono_now) const noexcept
    {
        const RuntimeSensor *als_rt = nullptr;
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                als_rt = &sensors_[i];
                break;
            }
        }
        /* Hard ordering barrier: NEVER let COLOR(14) initialize fusion before front ALS(5)! */
        if (als_aux_.front_emitted_in_session) {
            return true;
        }
        if (als_rt != nullptr && als_rt->enabled) {
            return false;
        }
        /* If ALS(5) is not enabled yet (e.g. powermgr enabled COLOR(14) 2ms before ALS(5)),
         * wait kAlsColorStandaloneWaitNs before allowing standalone COLOR(14) frames. */
        if (als_aux_.color_enable_mono_ns > 0LL &&
            (mono_now - als_aux_.color_enable_mono_ns) < kAlsColorStandaloneWaitNs) {
            return false;
        }
        return true;
    }

    bool MaybeBuildCompanionColorLocked(int64_t hev_ts, int64_t fallback_ts, int64_t mono_now,
                                        struct dijun_sensor_event_wire *out) noexcept
    {
        if (out == nullptr) {
            return false;
        }
        RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
        if (col_rt == nullptr || !col_rt->enabled) {
            return false;
        }
        if (!CanEmitColorLocked(mono_now)) {
            return false;
        }
        /* Fail-Closed production rule: never synthesize fake kAlsDefaultColdStartLux (18.0 lux)
         * in standalone COLOR(14) frames before a real front hardware ALS sample exists. */
        if (cfg_.requested_backend != 1 && !als_aux_.has_emitted && !als_aux_.persistent_front_valid) {
            return false;
        }
        const float front_lux = als_aux_.has_emitted
                                    ? als_aux_.last_emitted_lux
                                    : (als_aux_.persistent_front_valid ? als_aux_.persistent_front_lux
                                                                       : kAlsDefaultColdStartLux);
        const float back_lux = ResolveBackLuxForColorLocked(mono_now, front_lux);
        const int64_t heartbeat_ns = ResolveAlsHeartbeatNs();
        const int64_t elapsed = (als_aux_.last_color_emit_mono_ns > 0LL)
                                    ? (mono_now - als_aux_.last_color_emit_mono_ns)
                                    : heartbeat_ns;
        const float rel_th = (als_aux_.last_color_back_lux > 0.0f && als_aux_.last_color_back_lux * 0.05f > 0.2f)
                                 ? (als_aux_.last_color_back_lux * 0.05f)
                                 : 0.2f;
        const float front_th = (als_aux_.last_color_front_lux > 0.0f && als_aux_.last_color_front_lux * 0.05f > 0.2f)
                                   ? (als_aux_.last_color_front_lux * 0.05f)
                                   : 0.2f;
        const bool first_emit =
            (als_aux_.last_color_emit_mono_ns <= 0LL) ||
            als_aux_.color_deferred_until_front ||
            als_aux_.color_force_override;
        const bool steady_color_hb =
            ShouldEmitSteadyAlsHeartbeatLocked(mono_now) &&
            (elapsed >= heartbeat_ns);
        const bool changed = first_emit ||
                             steady_color_hb ||
                             (als_aux_.last_color_front_lux < 0.0f) ||
                             (AbsDiff(front_lux, als_aux_.last_color_front_lux) >= front_th) ||
                             (AbsDiff(back_lux, als_aux_.last_color_back_lux) >= rel_th);
        if (!changed) {
            return false;
        }
        if (!first_emit && elapsed < 60000000LL) {
            return false;
        }
        struct dijun_sensor_event_wire cw {};
        cw.sensor_id = DIJUN_OHOS_SENSOR_COLOR;
        cw.version = 1;
        cw.timestamp_ns = (hev_ts > 0LL) ? hev_ts : fallback_ts;
        cw.option = col_rt->option;
        cw.mode = col_rt->mode;
        FillColorEventPayload(cw, als_aux_.last_cct_kelvin, front_lux, back_lux);
        als_aux_.last_color_emit_mono_ns = mono_now;
        als_aux_.last_color_front_lux = front_lux;
        als_aux_.last_color_back_lux = back_lux;
        als_aux_.color_deferred_until_front = false;
        als_aux_.color_force_override = false;
        LogSubHalSampleLocked(col_rt, cw);
        *out = cw;
        return true;
    }

    bool MaybeUpdateOpticalProximityLocked(int64_t hev_ts, int64_t fallback_ts, int64_t mono_now,
                                           struct dijun_sensor_event_wire *out) noexcept
    {
        if (out == nullptr) {
            return false;
        }
        RuntimeSensor *prox_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
        if (prox_rt == nullptr || !prox_rt->enabled || als_aux_.hw_prox_has_event) {
            als_aux_.opt_prox_near = false;
            als_aux_.prox_near = als_aux_.hw_prox_near;
            return false;
        }

        const AlsAuxChannel &ch_boled = als_aux_.channels[kAuxSlotLightBoled];
        const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
        const bool boled_fresh = IsAuxChannelFreshLocked(ch_boled, mono_now, kAlsAuxFreshNs);
        if (!boled_fresh) {
            return false;
        }
        bool has_valid_bri = false;
        const float bri_norm = ReadPanelBacklightNormLocked(mono_now, &has_valid_bri);
        const float boled_raw = ch_boled.last_lux;
        const float safe_boled_lux = ComputeOledCompensatedBoledLux(boled_raw, bri_norm);
        const float raw_back_lux = ReadFreshRawBackLuxLocked(mono_now);

        const bool strm_fresh = IsAuxChannelFreshLocked(ch_strm, mono_now, kAlsAuxFreshNs);
        const bool prim_fresh = IsPrimaryAlsFreshLocked(mono_now, kAlsPrimaryFreshNs);
        float front_lux = safe_boled_lux;
        if (strm_fresh) {
            front_lux = ch_strm.last_lux;
        } else if (prim_fresh) {
            front_lux = als_aux_.primary_last_lux;
        }
        if (safe_boled_lux >= 2.0f || front_lux >= 2.0f) {
            als_aux_.prox_had_clear = true;
        }

        /* Never infer ear proximity solely from front ALS dropping to 0 (e.g. room lights turned off)
         * or from indoor LightBoled falling below the conservative full-white OLED ceiling!
         * Optical backup only triggers before HW PROX fires, requires raw LightBoled near-dark,
         * and requires rear SIP2326 >= 3.0 lux asymmetry. */
        bool want_opt_near = als_aux_.opt_prox_near;
        const bool front_dark = (safe_boled_lux < 0.10f) &&
                                (boled_raw < kOptProxBoledDarkMaxRaw) &&
                                (front_lux < 0.80f);
        if (!want_opt_near) {
            if (front_dark && raw_back_lux >= 3.0f) {
                want_opt_near = true;
            }
        } else {
            if (safe_boled_lux >= 0.80f || boled_raw >= kOptProxBoledClearMinRaw ||
                front_lux >= 1.50f || raw_back_lux < 1.5f) {
                want_opt_near = false;
            }
        }
        als_aux_.opt_prox_near = want_opt_near;

        const bool combined_near = als_aux_.hw_prox_near || als_aux_.opt_prox_near;
        if (als_aux_.prox_initialized && combined_near == als_aux_.prox_near) {
            return false;
        }
        als_aux_.prox_initialized = true;
        als_aux_.prox_near = combined_near;
        als_aux_.prox_last_change_mono_ns = mono_now;

        struct dijun_sensor_event_wire pw {};
        pw.sensor_id = DIJUN_OHOS_SENSOR_PROXIMITY;
        pw.version = 1;
        pw.timestamp_ns = (hev_ts > 0LL) ? hev_ts : fallback_ts;
        pw.option = prox_rt->option;
        pw.mode = prox_rt->mode;
        pw.data_len = sizeof(float);
        pw.values[0] = combined_near ? 0.0f : 5.0f;
        BridgeDiagLog("prox-opt-transition near=%d hw=%d opt=%d boled=%.1f back=%.1f val=%.1f",
                      combined_near ? 1 : 0, als_aux_.hw_prox_near ? 1 : 0,
                      als_aux_.opt_prox_near ? 1 : 0, boled_raw, raw_back_lux, pw.values[0]);
        *out = pw;
        return true;
    }

    void FlushPendingSmoothAls() noexcept
    {
        struct dijun_sensor_event_wire w {};
        struct dijun_sensor_event_wire cw {};
        bool emit = false;
        bool emit_color = false;
        const int64_t fallback_ts = NowNs(CLOCK_BOOTTIME);
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            const bool primary_fading =
                (als_aux_.primary_last_nonzero_mono_ns > 0LL) &&
                (als_aux_.primary_last_lux >= 0.01f) &&
                ((mono_now - als_aux_.primary_last_nonzero_mono_ns) >= kAlsPrimaryCrossfadeNs) &&
                ((mono_now - als_aux_.primary_last_nonzero_mono_ns) <= (kAlsPrimaryFreshNs + 150000000LL));
            if (als_aux_.fallback_enabled &&
                (als_aux_.smooth_pending || primary_fading || HasPendingAlsDebounceLocked(mono_now))) {
                emit = MaybeBuildAuxFusedAlsLocked(0LL, fallback_ts, mono_now, &w);
                if (emit) {
                    emit_color = MaybeBuildCompanionColorLocked(0LL, fallback_ts, mono_now, &cw);
                }
            }
            if (!emit_color && als_aux_.color_deferred_until_front) {
                emit_color = MaybeBuildCompanionColorLocked(0LL, fallback_ts, mono_now, &cw);
            }
        }
        if (emit) {
            BroadcastEvent(w);
        }
        if (emit_color) {
            BroadcastEvent(cw);
        }
    }

    void ResetAlsSessionEpochLocked(bool want_en, bool keep_aux_for_color,
                                    bool preserve_steady_emit, int64_t mono_now) noexcept
    {
        als_aux_.enable_gen++;
        als_aux_.primary_has_sample = false;
        als_aux_.primary_sample_state = AlsSampleState::kUnseen;
        als_aux_.primary_sample_gen = als_aux_.enable_gen;
        als_aux_.primary_last_mono_ns = 0LL;
        als_aux_.primary_last_lux = 0.0f;
        als_aux_.primary_last_nonzero_mono_ns = 0LL;
        als_aux_.primary_last_event_ts_ns = 0LL;
        als_aux_.front_calib_last_nonzero_mono_ns = 0LL;
        als_aux_.front_calib_zero_since_mono_ns = 0LL;
        als_aux_.front_handover_logged = false;
        als_aux_.enable_mono_ns = want_en ? mono_now : 0LL;
        als_aux_.aux_activate_mono_ns = want_en ? mono_now : 0LL;
        als_aux_.boled_baseline_lux = 0.0f;
        als_aux_.boled_baseline_bri_norm = -1.0f;
        als_aux_.front_cal_baseline_lux = 0.0f;
        als_aux_.back_cal_baseline_lux = 0.0f;
        als_aux_.backlight_peak_norm = 0.0f;
        als_aux_.backlight_peak_mono_ns = 0LL;
        als_aux_.backlight_prev_norm = -1.0f;
        als_aux_.backlight_anchor_mono_ns = 0LL;
        als_aux_.backlight_drop_mono_ns = 0LL;
        als_aux_.backlight_rise_mono_ns = 0LL;
        als_aux_.occl_enter_cand_mono_ns = 0LL;
        als_aux_.occl_exit_cand_mono_ns = 0LL;
        als_aux_.occl_entered_by_prox = false;
        als_aux_.occl_entered_by_low_light = false;
        als_aux_.occl_enter_front_lux = 0.0f;
        als_aux_.occl_enter_boled_raw = 0.0f;
        als_aux_.occl_enter_back_lux = 0.0f;
        als_aux_.boled_boost_latched = false;
        als_aux_.boled_cross_confirmed_latched = false;
        als_aux_.boled_boost_cand_mono_ns = 0LL;
        als_aux_.boled_indoor_latched = false;
        als_aux_.boled_indoor_cand_mono_ns = 0LL;
        als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
        als_aux_.boled_indoor_ema_mono_ns = 0LL;
        als_aux_.boled_indoor_ema_lux = 0.0f;
        als_aux_.indoor_src_initialized = false;
        als_aux_.indoor_src_is_back = false;
        als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
        als_aux_.indoor_src_last_switch_mono_ns = 0LL;
        als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
        als_aux_.indoor_src_last_front_lux = 0.0f;
        als_aux_.indoor_src_last_back_lux = 0.0f;
        als_aux_.indoor_back_fallback_active = false;
        als_aux_.last_src_change_mono_ns = 0LL;
        als_aux_.last_picked_src_ch = nullptr;
        for (size_t bi = 0U; bi < kBoledHistCap; ++bi) {
            als_aux_.boled_hist_raw[bi] = 0.0f;
            als_aux_.boled_hist_mono_ns[bi] = 0LL;
        }
        als_aux_.boled_hist_count = 0U;
        als_aux_.boled_hist_head = 0U;
        als_aux_.boled_last_recorded_mono_ns = 0LL;
        als_aux_.boled_last_recorded_raw = -1.0f;
        als_aux_.boled_4ch_valid = false;
        als_aux_.boled_4ch_lux = 0.0f;
        als_aux_.back_handover_latched = false;
        als_aux_.back_handover_cand_mono_ns = 0LL;
        als_aux_.strong_backlight_latched = false;
        als_aux_.strong_backlight_cand_mono_ns = 0LL;
        als_aux_.fast_drop_since_mono_ns = 0LL;
        als_aux_.fast_drop_noise_since_mono_ns = 0LL;
        als_aux_.smooth_pending = false;
        als_aux_.last_src_ch = nullptr;
        if (!preserve_steady_emit) {
            /* Do NOT clobber als_aux_.prox_near OR persistent_front_lux when ALS toggles! */
            als_aux_.has_emitted = false;
            als_aux_.front_emitted_in_session = false;
            als_aux_.last_emitted_lux = 0.0f;
            als_aux_.last_emit_mono_ns = 0LL;
            als_aux_.smooth_lux = 0.0f;
            als_aux_.target_lux = 0.0f;
            als_aux_.last_smooth_mono_ns = 0LL;
            als_aux_.last_hev_ts_ns = 0LL;
            als_aux_.aux_emit_count = 0ULL;
            als_aux_.sim_aux_exhausted = false;
            als_aux_.sim_steady_hb_armed = false;
            als_aux_.aux_fused_logged = false;
            als_aux_.front_boost_active = false;
            als_aux_.front_occluded_active = false;
            als_aux_.dual_als_active = false;
            als_aux_.occl_latched = false;
        }
        if (!keep_aux_for_color) {
            als_aux_.has_back_lux = false;
            als_aux_.last_back_lux = 0.0f;
            als_aux_.last_back_mono_ns = 0LL;
            for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                als_aux_.channels[i].has_sample = false;
                als_aux_.channels[i].sample_state = AlsSampleState::kUnseen;
                als_aux_.channels[i].sample_gen = als_aux_.enable_gen;
                als_aux_.channels[i].last_lux = 0.0f;
                als_aux_.channels[i].last_mono_ns = 0LL;
                als_aux_.channels[i].last_event_ts_ns = 0LL;
                als_aux_.channels[i].nonzero_logged = false;
            }
        }
    }

    void SyncAlsScreenPowerTransitionLocked(bool screen_on, int64_t mono_now) noexcept
    {
        if (!als_aux_.last_screen_on_known) {
            als_aux_.last_screen_on_known = true;
            als_aux_.last_screen_on = screen_on;
            if (!screen_on && mono_now > 0LL) {
                als_aux_.last_screen_off_mono_ns = mono_now;
            }
            return;
        }
        if (screen_on == als_aux_.last_screen_on) {
            return;
        }
        als_aux_.last_screen_on = screen_on;
        if (!screen_on) {
            if (mono_now > 0LL) {
                als_aux_.last_screen_off_mono_ns = mono_now;
            }
            als_aux_.smooth_pending = false;
            als_aux_.occl_enter_cand_mono_ns = 0LL;
            als_aux_.occl_exit_cand_mono_ns = 0LL;
            als_aux_.boled_boost_cand_mono_ns = 0LL;
            als_aux_.boled_indoor_cand_mono_ns = 0LL;
            als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
            als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
            als_aux_.indoor_src_dropout_cand_mono_ns = 0LL;
            als_aux_.back_handover_cand_mono_ns = 0LL;
            als_aux_.strong_backlight_cand_mono_ns = 0LL;
            als_aux_.fast_drop_since_mono_ns = 0LL;
            als_aux_.fast_drop_noise_since_mono_ns = 0LL;
        } else {
            if (mono_now > 0LL) {
                als_aux_.last_screen_on_mono_ns = mono_now;
            }
            const RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
            const bool als_en = (als_rt != nullptr && als_rt->enabled);
            if (als_en) {
                ResetAlsSessionEpochLocked(true, false, true, mono_now);
            }
        }
    }

    static bool ParseScreenStateBuf(const char *buf) noexcept
    {
        if (buf == nullptr) {
            return true;
        }
        if (std::strncmp(buf, "disabled", 8U) == 0 ||
            std::strncmp(buf, "Off", 3U) == 0 ||
            std::strncmp(buf, "off", 3U) == 0 ||
            std::strncmp(buf, "Suspend", 7U) == 0 ||
            std::strncmp(buf, "Standby", 7U) == 0 ||
            buf[0] == '0') {
            return false;
        }
        return true;
    }

    bool IsScreenOnCachedLocked(int64_t mono_now) noexcept
    {
        int64_t cache_el = 0LL;
        if (backtap_.screen_cache_mono_ns > 0LL &&
            SafeElapsedNs(mono_now, backtap_.screen_cache_mono_ns, &cache_el) &&
            cache_el < kScreenCacheTtlNs) {
            SyncAlsScreenPowerTransitionLocked(backtap_.cached_screen_on, mono_now);
            return backtap_.cached_screen_on;
        }
        backtap_.screen_cache_mono_ns = mono_now;
        const char *env_primary = ::getenv("DIJUN_SCREEN_STATE_PATH");
        const bool has_env_primary = (env_primary != nullptr && env_primary[0] != '\0');
        const char *spath = has_env_primary ? env_primary : kDefaultScreenStatePath;
        const char *env_dpms = ::getenv("DIJUN_SCREEN_DPMS_PATH");
        const char *dpath = (env_dpms != nullptr && env_dpms[0] != '\0')
                                ? env_dpms
                                : (!has_env_primary ? kDefaultScreenDpmsPath : nullptr);
        bool used_dpms = false;
        int fd = ::open(spath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            if (dpath != nullptr) {
                fd = ::open(dpath, O_RDONLY | O_CLOEXEC);
                used_dpms = (fd >= 0);
            }
            if (fd < 0) {
                if (!has_env_primary) {
                    BridgeWarnLog(60000U, "screen-state-unreadable primary=%s dpms=%s fallback=on",
                                  spath, dpath ? dpath : "none");
                }
                backtap_.cached_screen_on = true;
                screen_on_hint_.store(true, std::memory_order_release);
                SyncAlsScreenPowerTransitionLocked(true, mono_now);
                return true;
            }
        }
        char buf[32] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            SyncAlsScreenPowerTransitionLocked(backtap_.cached_screen_on, mono_now);
            return backtap_.cached_screen_on;
        }
        buf[n] = '\0';
        bool screen_on = ParseScreenStateBuf(buf);
        if (screen_on && !used_dpms && dpath != nullptr) {
            /* During DOZE_SUSPEND (CRTC_ACTIVE=0 with CRTC_ID attached), DRM connector 'enabled'
             * can remain "enabled" while 'dpms' reports "Off"/"Suspend"/"Standby". */
            int dfd = ::open(dpath, O_RDONLY | O_CLOEXEC);
            if (dfd >= 0) {
                char dbuf[32] {};
                ssize_t dn = ::read(dfd, dbuf, sizeof(dbuf) - 1U);
                ::close(dfd);
                if (dn > 0) {
                    dbuf[dn] = '\0';
                    if (!ParseScreenStateBuf(dbuf)) {
                        screen_on = false;
                    }
                }
            }
        }
        backtap_.cached_screen_on = screen_on;
        screen_on_hint_.store(screen_on, std::memory_order_release);
        SyncAlsScreenPowerTransitionLocked(backtap_.cached_screen_on, mono_now);
        return backtap_.cached_screen_on;
    }

    static const char *BackTapActionName(BackTapAction act) noexcept
    {
        switch (act) {
            case BackTapAction::kScreenshot:   return "screenshot";
            case BackTapAction::kNotification: return "notification";
            case BackTapAction::kCamera:       return "camera";
            case BackTapAction::kHome:         return "home";
            default:                           return "none";
        }
    }

    static BackTapAction ParseBackTapAction(const char *s) noexcept
    {
        if (s == nullptr) {
            return BackTapAction::kNone;
        }
        if (std::strncmp(s, "screenshot", 10U) == 0) {
            return BackTapAction::kScreenshot;
        }
        if (std::strncmp(s, "notification", 12U) == 0) {
            return BackTapAction::kNotification;
        }
        if (std::strncmp(s, "camera", 6U) == 0) {
            return BackTapAction::kCamera;
        }
        if (std::strncmp(s, "home", 4U) == 0) {
            return BackTapAction::kHome;
        }
        return BackTapAction::kNone;
    }

    static bool ParseBackTapEnabledToken(const char *v) noexcept
    {
        if (v == nullptr) {
            return false;
        }
        while (*v == ' ' || *v == '\t') {
            ++v;
        }
        size_t len = 0U;
        while (v[len] != '\0' && v[len] != ' ' && v[len] != '\t' &&
               v[len] != '\r' && v[len] != '\n' && v[len] != '#') {
            ++len;
        }
        const char *tail = v + len;
        while (*tail == ' ' || *tail == '\t') {
            ++tail;
        }
        if (*tail != '\0' && *tail != '#' && *tail != '\r' && *tail != '\n') {
            return false;
        }
        if (len == 1U && v[0] == '1') {
            return true;
        }
        if (len == 2U && (v[0] == 'o' || v[0] == 'O') && (v[1] == 'n' || v[1] == 'N')) {
            return true;
        }
        if (len == 4U &&
            (v[0] == 't' || v[0] == 'T') && (v[1] == 'r' || v[1] == 'R') &&
            (v[2] == 'u' || v[2] == 'U') && (v[3] == 'e' || v[3] == 'E')) {
            return true;
        }
        return false;
    }

    void RefreshBackTapConfigLocked(int64_t mono_now) noexcept
    {
        if (backtap_.conf_cache_mono_ns > 0LL &&
            (mono_now - backtap_.conf_cache_mono_ns) < 5000000000LL) {
            return;
        }
        backtap_.conf_cache_mono_ns = mono_now;
        backtap_.action_enabled = false;
        backtap_.double_action = BackTapAction::kScreenshot;
        backtap_.triple_action = BackTapAction::kNotification;
        const char *env_cpath = ::getenv("DIJUN_BACKTAP_CONF_PATH");
        const char *cpath = (env_cpath != nullptr && env_cpath[0] != '\0')
                                ? env_cpath
                                : kDefaultBackTapConfPath;
        int fd = ::open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0 && (env_cpath == nullptr || env_cpath[0] == '\0')) {
            fd = ::open("/vendor/etc/dijun/backtap_action.conf", O_RDONLY | O_CLOEXEC);
        }
        if (fd < 0) {
            return;
        }
        char buf[512] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            return;
        }
        buf[n] = '\0';
        char *p = buf;
        while (*p != '\0') {
            char *eol = p;
            while (*eol != '\0' && *eol != '\n' && *eol != '\r') {
                ++eol;
            }
            if (*eol != '\0') {
                *eol++ = '\0';
            }
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            if (std::strncmp(p, "double_tap=", 11U) == 0) {
                backtap_.double_action = ParseBackTapAction(p + 11U);
            } else if (std::strncmp(p, "triple_tap=", 11U) == 0) {
                backtap_.triple_action = ParseBackTapAction(p + 11U);
            } else if (std::strncmp(p, "enabled=", 8U) == 0) {
                backtap_.action_enabled = ParseBackTapEnabledToken(p + 8U);
            }
            p = eol;
        }
    }

    int EnsureBackTapUinput() noexcept
    {
        if (backtap_uinput_fd_ >= 0) {
            return backtap_uinput_fd_;
        }
        const char *upath = ::getenv("DIJUN_BACKTAP_UINPUT_PATH");
        const bool is_mock_sink = (upath != nullptr && upath[0] != '\0' &&
                                   std::strcmp(upath, "/dev/uinput") != 0);
        if (upath == nullptr || upath[0] == '\0') {
            upath = "/dev/uinput";
        }
        int fd = is_mock_sink
                     ? ::open(upath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644)
                     : ::open(upath, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            return -1;
        }
        if (!is_mock_sink) {
            static constexpr uint16_t kKeys[] = {
                KEY_VOLUMEDOWN, KEY_POWER, KEY_LEFTMETA, KEY_N, KEY_CAMERA, KEY_HOMEPAGE, KEY_SYSRQ
            };
            bool ok = (::ioctl(fd, UI_SET_EVBIT, EV_KEY) == 0) &&
                      (::ioctl(fd, UI_SET_EVBIT, EV_SYN) == 0);
            for (size_t i = 0U; ok && i < (sizeof(kKeys) / sizeof(kKeys[0])); ++i) {
                ok = (::ioctl(fd, UI_SET_KEYBIT, static_cast<int>(kKeys[i])) == 0);
            }
            if (ok) {
                struct uinput_setup usetup {};
                usetup.id.bustype = BUS_VIRTUAL;
                usetup.id.vendor = 0x2717U;
                usetup.id.product = 0x5B7AU;
                usetup.id.version = 1U;
                CopyStr(usetup.name, sizeof(usetup.name), "dijun-backtap-input");
                ok = (::ioctl(fd, UI_DEV_SETUP, &usetup) == 0) &&
                     (::ioctl(fd, UI_DEV_CREATE) == 0);
            }
            if (!ok) {
                ::close(fd);
                return -1;
            }
#ifdef UI_GET_SYSNAME
            char sysname[64] {};
            if (::ioctl(fd, UI_GET_SYSNAME(sizeof(sysname)), sysname) >= 0 && sysname[0] != '\0') {
                char devnode[96] {};
                ::snprintf(devnode, sizeof(devnode), "/dev/input/%s", sysname);
                /* Ensure OHOS multimodalinput (uid=6696 input, gid=6696 input) can open immediately */
                (void)::chown(devnode, 6696U, 6696U);
                (void)::chmod(devnode, 0660);
            }
#endif
            backtap_uinput_is_real_ = true;
        } else {
            backtap_uinput_is_real_ = false;
        }
        backtap_uinput_fd_ = fd;
        return fd;
    }

    void CloseBackTapUinput() noexcept
    {
        if (backtap_uinput_fd_ >= 0) {
            if (backtap_uinput_is_real_) {
                (void)::ioctl(backtap_uinput_fd_, UI_DEV_DESTROY);
            }
            ::close(backtap_uinput_fd_);
            backtap_uinput_fd_ = -1;
            backtap_uinput_is_real_ = false;
        }
    }

    static bool WriteUinputEv(int fd, uint16_t type, uint16_t code, int32_t value) noexcept
    {
        struct input_event ev {};
        struct timespec ts {};
        ::clock_gettime(CLOCK_MONOTONIC, &ts);
        ev.input_event_sec = ts.tv_sec;
        ev.input_event_usec = ts.tv_nsec / 1000L;
        ev.type = type;
        ev.code = code;
        ev.value = value;
        return ::write(fd, &ev, sizeof(ev)) == static_cast<ssize_t>(sizeof(ev));
    }

    static void SleepShortNs(long ns) noexcept
    {
        struct timespec ts { 0, ns };
        (void)::nanosleep(&ts, nullptr);
    }

    int DispatchBackTapAction(BackTapAction action) noexcept
    {
        if (action == BackTapAction::kNone) {
            return 0;
        }
        int fd = EnsureBackTapUinput();
        if (fd < 0) {
            return -errno;
        }
        uint16_t k1 = 0U;
        uint16_t k2 = 0U;
        switch (action) {
            case BackTapAction::kScreenshot:
                /* Verified in .115 /system/variant/phone/base/etc/multimodalinput/ability_launch_config.json:223-251:
                 * SequenceKeyHandler requires distinct sequential SYN_REPORT frames:
                 *   1) keyCode 17 (KEY_VOLUMEDOWN=114) DOWN
                 *   2) delay <= 200ms -> keyCode 18 (KEY_POWER=116) DOWN -> launches com.huawei.hmos.screenshot
                 * Hold < 500ms (avoids vassistant) and release k2 before k1 so powermgr never locks screen. */
                k1 = KEY_VOLUMEDOWN;
                k2 = KEY_POWER;
                break;
            case BackTapAction::kNotification:
                /* Verified in .115 system_hotkeys_config.json & system_keys_config.json:20-22:
                 * preKeys=[2076 (KEY_LEFTMETA=125)], finalKey=2030 (KEY_N=49) -> Notification Center */
                k1 = KEY_LEFTMETA;
                k2 = KEY_N;
                break;
            case BackTapAction::kCamera:
                k1 = KEY_CAMERA;
                break;
            case BackTapAction::kHome:
                k1 = KEY_HOMEPAGE;
                break;
            default:
                return 0;
        }
        bool ok = WriteUinputEv(fd, EV_KEY, k1, 1) &&
                  WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
        if (k2 != 0U) {
            if (backtap_uinput_is_real_) {
                SleepShortNs(25000000L); /* 25ms preKey lead (< 200ms SequenceKeyHandler limit) */
            }
            ok = ok && WriteUinputEv(fd, EV_KEY, k2, 1) &&
                 WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
        }
        if (backtap_uinput_is_real_) {
            SleepShortNs(75000000L); /* 75ms hold (< 500ms vassistant threshold) */
        }
        if (k2 != 0U) {
            ok = ok && WriteUinputEv(fd, EV_KEY, k2, 0) &&
                 WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
            if (backtap_uinput_is_real_) {
                SleepShortNs(15000000L);
            }
        }
        ok = ok && WriteUinputEv(fd, EV_KEY, k1, 0) &&
             WriteUinputEv(fd, EV_SYN, SYN_REPORT, 0);
        return ok ? 0 : -EIO;
    }

    void SyncBackTapAccelKeepalive() noexcept
    {
        if (active_backend_ != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        int32_t acc_handle = -1;
        bool need_acc_activate = false;
        bool acc_activate_val = false;
        bool need_acc_batch = false;
        int64_t acc_batch_ns = kBackTapAccelDelayNs;
        int64_t acc_report_ns = 0LL;

        int32_t gyr_handle = -1;
        bool need_gyr_activate = false;
        bool gyr_activate_val = false;
        bool need_gyr_batch = false;
        int64_t gyr_batch_ns = kBackTapGyroDelayNs;
        int64_t gyr_report_ns = 0LL;

        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            RefreshBackTapConfigLocked(mono_now);
            const bool screen_on = IsScreenOnCachedLocked(mono_now);
            const bool want_active = backtap_.action_enabled && screen_on && !als_aux_.prox_near;

            RuntimeSensor *acc = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
            if (acc != nullptr && acc->has_subhal && acc->subhal_handle >= 0) {
                const bool ext_active = (acc->enabled && !acc->screen_off_suspended);
                if (want_active && (!backtap_.internal_accel_active || !backtap_.internal_accel_batched)) {
                    const bool was_active = backtap_.internal_accel_active;
                    const bool was_needed = IsHandleStillNeededLocked(acc->subhal_handle);
                    backtap_.internal_accel_active = true;
                    backtap_.internal_accel_batched = true;
                    acc_handle = acc->subhal_handle;
                    int64_t min_d = (acc->meta.min_delay_ns > 0) ? acc->meta.min_delay_ns : 2500000LL;
                    int64_t fast_ns = (ext_active && acc->sampling_ns > 0 && acc->sampling_ns < kBackTapAccelDelayNs)
                                          ? acc->sampling_ns
                                          : kBackTapAccelDelayNs;
                    if (fast_ns < min_d) {
                        fast_ns = min_d;
                    }
                    acc_batch_ns = fast_ns;
                    /* Use 40ms hardware FIFO batching for BackTap keepalive unless an active
                     * external client explicitly requested tighter reporting latency. */
                    acc_report_ns = (ext_active && acc->report_ns >= 0LL &&
                                     acc->report_ns < kBackTapFifoReportLatencyNs)
                                        ? acc->report_ns
                                        : kBackTapFifoReportLatencyNs;
                    need_acc_batch = true;
                    if (!was_active && !was_needed) {
                        need_acc_activate = true;
                        acc_activate_val = true;
                    }
                } else if (!want_active && backtap_.internal_accel_active) {
                    backtap_.internal_accel_active = false;
                    backtap_.internal_accel_batched = false;
                    acc_handle = acc->subhal_handle;
                    if (!IsHandleStillNeededLocked(acc->subhal_handle)) {
                        need_acc_activate = true;
                        acc_activate_val = false;
                    } else if (ext_active) {
                        acc_batch_ns = acc->sampling_ns > 0 ? acc->sampling_ns : 20000000LL;
                        acc_report_ns = acc->report_ns;
                        need_acc_batch = true;
                    }
                }
            }

            /* Co-activate 100Hz Gyroscope whenever back-tap keepalive is active so the
             * strict 0.85 rad/s pre-150ms/post-80ms motion freeze gate is NEVER blind on desktop! */
            RuntimeSensor *gyr = FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE);
            if (gyr != nullptr && gyr->has_subhal && gyr->subhal_handle >= 0) {
                const bool ext_active = (gyr->enabled && !gyr->screen_off_suspended);
                if (want_active && (!backtap_.internal_gyro_active || !backtap_.internal_gyro_batched)) {
                    const bool was_active = backtap_.internal_gyro_active;
                    const bool was_needed = IsHandleStillNeededLocked(gyr->subhal_handle);
                    backtap_.internal_gyro_active = true;
                    backtap_.internal_gyro_batched = true;
                    gyr_handle = gyr->subhal_handle;
                    int64_t min_d = (gyr->meta.min_delay_ns > 0) ? gyr->meta.min_delay_ns : 2500000LL;
                    int64_t fast_ns = (ext_active && gyr->sampling_ns > 0 && gyr->sampling_ns < kBackTapGyroDelayNs)
                                          ? gyr->sampling_ns
                                          : kBackTapGyroDelayNs;
                    if (fast_ns < min_d) {
                        fast_ns = min_d;
                    }
                    gyr_batch_ns = fast_ns;
                    gyr_report_ns = (ext_active && gyr->report_ns >= 0LL &&
                                     gyr->report_ns < kBackTapFifoReportLatencyNs)
                                        ? gyr->report_ns
                                        : kBackTapFifoReportLatencyNs;
                    need_gyr_batch = true;
                    if (!was_active && !was_needed) {
                        need_gyr_activate = true;
                        gyr_activate_val = true;
                    }
                } else if (!want_active && backtap_.internal_gyro_active) {
                    backtap_.internal_gyro_active = false;
                    backtap_.internal_gyro_batched = false;
                    gyr_handle = gyr->subhal_handle;
                    if (!IsHandleStillNeededLocked(gyr->subhal_handle)) {
                        need_gyr_activate = true;
                        gyr_activate_val = false;
                    } else if (ext_active) {
                        gyr_batch_ns = gyr->sampling_ns > 0 ? gyr->sampling_ns : 20000000LL;
                        gyr_report_ns = gyr->report_ns;
                        need_gyr_batch = true;
                    }
                }
            }
        }
        if (need_acc_batch && acc_handle >= 0) {
            (void)CallSubHalBatch(acc_handle, acc_batch_ns, acc_report_ns);
        }
        if (need_acc_activate && acc_handle >= 0) {
            int32_t rc = CallSubHalActivate(acc_handle, acc_activate_val);
            if (acc_activate_val && rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                backtap_.internal_accel_active = false;
                backtap_.internal_accel_batched = false;
            }
            BridgeDiagLog("backtap-accel-keepalive h=%d en=%d batch_ns=%lld rc=%d",
                          acc_handle, acc_activate_val ? 1 : 0,
                          static_cast<long long>(acc_batch_ns), rc);
        }
        if (need_gyr_batch && gyr_handle >= 0) {
            (void)CallSubHalBatch(gyr_handle, gyr_batch_ns, gyr_report_ns);
        }
        if (need_gyr_activate && gyr_handle >= 0) {
            int32_t rc = CallSubHalActivate(gyr_handle, gyr_activate_val);
            if (gyr_activate_val && rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                backtap_.internal_gyro_active = false;
                backtap_.internal_gyro_batched = false;
            }
            BridgeDiagLog("backtap-gyro-keepalive h=%d en=%d batch_ns=%lld rc=%d",
                          gyr_handle, gyr_activate_val ? 1 : 0,
                          static_cast<long long>(gyr_batch_ns), rc);
        }
    }

    void EmitBackTapEvent(uint32_t tap_count, float peak_z, int64_t boot_ts,
                          BackTapAction act, bool act_en) noexcept
    {
        int uinput_rc = 0;
        {
            std::lock_guard<std::mutex> ulk(uinput_mu_);
            if (act_en && act != BackTapAction::kNone) {
                uinput_rc = DispatchBackTapAction(act);
            } else {
                act = BackTapAction::kNone;
            }
        }
        const char *act_name = BackTapActionName(act);

        const char *epath = ::getenv("DIJUN_BACKTAP_EVENT_PATH");
        if (epath == nullptr || epath[0] == '\0') {
            epath = kDefaultBackTapEvtPath;
        }
        int fd = ::open(epath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (fd >= 0) {
            char line[224];
            int len = ::snprintf(line, sizeof(line),
                                 "event=BACK_%s_TAP taps=%u action=%s uinput_rc=%d peak_z=%.2f ts_ns=%lld\n",
                                 (tap_count >= 3U) ? "TRIPLE" : "DOUBLE",
                                 tap_count, act_name, uinput_rc, peak_z,
                                 static_cast<long long>(boot_ts));
            if (len > 0) {
                size_t ulen = (static_cast<size_t>(len) < sizeof(line))
                                  ? static_cast<size_t>(len)
                                  : (sizeof(line) - 1U);
                (void)::write(fd, line, ulen);
            }
            ::close(fd);
        }
        BridgeDiagLog("backtap-trigger taps=%u action=%s uinput_rc=%d peak_z=%.2f ts_ns=%lld",
                      tap_count, act_name, uinput_rc, peak_z, static_cast<long long>(boot_ts));
    }

    static bool IsGravityTiltExceeded(float ax, float ay, float az,
                                      float bx, float by, float bz) noexcept
    {
        const float n1 = ax * ax + ay * ay + az * az;
        const float n2 = bx * bx + by * by + bz * bz;
        if (n1 < 1.0f || n2 < 1.0f) {
            return false;
        }
        const float dot = ax * bx + ay * by + az * bz;
        if (dot <= 0.0f) {
            return true;
        }
        constexpr float kCosMinSq = kBackTapTiltCosMin * kBackTapTiltCosMin;
        return (dot * dot) < (kCosMinSq * n1 * n2);
    }

    void ResetBackTapPendingLocked() noexcept
    {
        backtap_.tap_count = 0U;
        backtap_.in_pulse = false;
        backtap_.pulse_count = 0U;
        backtap_.cur_pulse_peak_z = 0.0f;
        backtap_.pending_cand.active = false;
    }

    bool HasMotionFreezeInWindowLocked(int64_t win_start_ns, int64_t win_end_ns,
                                       float ref_gx, float ref_gy, float ref_gz) const noexcept
    {
        if (backtap_.last_motion_freeze_ts_ns > 0LL &&
            backtap_.last_motion_freeze_ts_ns >= win_start_ns &&
            backtap_.last_motion_freeze_ts_ns <= win_end_ns) {
            return true;
        }
        for (size_t i = 0U; i < backtap_.gyro_ring_count; ++i) {
            const BackTapGyroSample &gs = backtap_.gyro_ring[i];
            if (gs.ts_ns >= win_start_ns && gs.ts_ns <= win_end_ns &&
                gs.norm_sq > kBackTapGyroMaxSq) {
                return true;
            }
        }
        bool have_earliest = false;
        int64_t earliest_ts = 0LL;
        float e_gx = ref_gx;
        float e_gy = ref_gy;
        float e_gz = ref_gz;
        for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
            const BackTapAccSample &as = backtap_.acc_ring[i];
            if (as.ts_ns < win_start_ns || as.ts_ns > win_end_ns) {
                continue;
            }
            if (IsGravityTiltExceeded(ref_gx, ref_gy, ref_gz, as.gx, as.gy, as.gz)) {
                return true;
            }
            if (!have_earliest || as.ts_ns < earliest_ts) {
                have_earliest = true;
                earliest_ts = as.ts_ns;
                e_gx = as.gx;
                e_gy = as.gy;
                e_gz = as.gz;
            }
        }
        if (have_earliest) {
            for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
                const BackTapAccSample &as = backtap_.acc_ring[i];
                if (as.ts_ns < win_start_ns || as.ts_ns > win_end_ns) {
                    continue;
                }
                if (IsGravityTiltExceeded(e_gx, e_gy, e_gz, as.gx, as.gy, as.gz)) {
                    return true;
                }
            }
        }
        return false;
    }

    void ProcessBackTapGyroLocked(const float gvec[3], int64_t sample_ts_ns) noexcept
    {
        const float norm_sq = gvec[0] * gvec[0] + gvec[1] * gvec[1] + gvec[2] * gvec[2];
        backtap_.gyro_ring[backtap_.gyro_ring_head] = { sample_ts_ns, norm_sq };
        backtap_.gyro_ring_head = (backtap_.gyro_ring_head + 1U) % kBackTapGyroRingCap;
        if (backtap_.gyro_ring_count < kBackTapGyroRingCap) {
            backtap_.gyro_ring_count++;
        }
        if (norm_sq > kBackTapGyroMaxSq) {
            backtap_.last_motion_freeze_ts_ns = sample_ts_ns;
            if (backtap_.pending_cand.active || backtap_.tap_count > 0U || backtap_.in_pulse) {
                ResetBackTapPendingLocked();
                backtap_.total_motion_frozen++;
                backtap_.total_suppressed++;
            }
        }
    }

    void CommitConfirmedTapLocked(int64_t tap_ts_ns, float peak_z) noexcept
    {
        if (tap_ts_ns < backtap_.trigger_cool_until_ts_ns) {
            backtap_.total_suppressed++;
            return;
        }
        backtap_.last_accepted_peak_ts_ns = tap_ts_ns;
        if (backtap_.tap_count == 0U) {
            backtap_.tap_count = 1U;
            backtap_.last_valid_tap_ts_ns = tap_ts_ns;
            backtap_.pending_peak_z = peak_z;
            backtap_.pending_boot_ts_ns = tap_ts_ns;
            return;
        }
        const int64_t gap = tap_ts_ns - backtap_.last_valid_tap_ts_ns;
        if (gap >= kBackTapMinGapNs && gap <= kBackTapMaxGapNs) {
            backtap_.tap_count++;
            backtap_.last_valid_tap_ts_ns = tap_ts_ns;
            if (peak_z > backtap_.pending_peak_z) {
                backtap_.pending_peak_z = peak_z;
            }
            backtap_.pending_boot_ts_ns = tap_ts_ns;
            if (backtap_.tap_count >= 3U) {
                backtap_.pending_triple_fire = true;
                backtap_.pending_triple_peak_z = backtap_.pending_peak_z;
                backtap_.pending_triple_boot_ts_ns = backtap_.pending_boot_ts_ns;
                backtap_.tap_count = 0U;
                backtap_.trigger_cool_until_ts_ns = tap_ts_ns + kBackTapTriggerCoolNs;
                backtap_.total_triple_taps++;
            }
        } else if (gap > kBackTapMaxGapNs) {
            backtap_.tap_count = 1U;
            backtap_.last_valid_tap_ts_ns = tap_ts_ns;
            backtap_.pending_peak_z = peak_z;
            backtap_.pending_boot_ts_ns = tap_ts_ns;
        }
        /* Note: if gap < 115ms (e.g. residual ringing), do NOT trigger any typing lockout
         * and do NOT wipe tap_count — the next natural tap in [115ms, 420ms] still matches cleanly. */
    }

    void TryPromoteCandidateLocked(int64_t now_ts_ns) noexcept
    {
        if (!backtap_.pending_cand.active) {
            return;
        }
        const BackTapCandidate &c = backtap_.pending_cand;
        /* Continuous post-80ms watch: abort immediately if gyro or gravity tilt violated */
        if (HasMotionFreezeInWindowLocked(c.peak_ts_ns - kBackTapPreMotionNs, now_ts_ns,
                                          c.ref_gx, c.ref_gy, c.ref_gz)) {
            ResetBackTapPendingLocked();
            backtap_.total_motion_frozen++;
            backtap_.total_suppressed++;
            return;
        }
        if (now_ts_ns < c.confirm_at_ts_ns) {
            return;
        }
        const int64_t peak_ts = c.peak_ts_ns;
        const float peak_z = c.peak_z;
        backtap_.pending_cand.active = false;
        CommitConfirmedTapLocked(peak_ts, peak_z);
    }

    bool EvaluatePulseMorphologyLocked(int64_t pulse_end_ts_ns, float *out_peak_z,
                                       int64_t *out_peak_ts_ns) const noexcept
    {
        if (backtap_.pulse_count < 2U || backtap_.pulse_peak_idx >= backtap_.pulse_count) {
            return false;
        }
        const float peak_z = backtap_.cur_pulse_peak_z;
        if (peak_z < kBackTapPeakThresh) {
            return false;
        }
        const size_t pidx = backtap_.pulse_peak_idx;
        const int64_t peak_ts = backtap_.pulse_pts[pidx].ts_ns;
        const float half_val = peak_z * 0.5f;

        /* 1. Linear-interpolated FWHM (Full Width at Half Maximum) <= 25.0 ms */
        double t_rise_ms = static_cast<double>(backtap_.pulse_pts[0].ts_ns) * 1e-6;
        bool found_rise = false;
        for (size_t k = pidx; k > 0U; --k) {
            const float v_hi = backtap_.pulse_pts[k].abs_z;
            const float v_lo = backtap_.pulse_pts[k - 1U].abs_z;
            if (v_lo < half_val && v_hi >= half_val && (v_hi - v_lo) > 1e-4f) {
                const double t0 = static_cast<double>(backtap_.pulse_pts[k - 1U].ts_ns) * 1e-6;
                const double t1 = static_cast<double>(backtap_.pulse_pts[k].ts_ns) * 1e-6;
                const double frac = static_cast<double>(half_val - v_lo) / static_cast<double>(v_hi - v_lo);
                t_rise_ms = t0 + frac * (t1 - t0);
                found_rise = true;
                break;
            }
        }
        if (!found_rise) {
            t_rise_ms = static_cast<double>(backtap_.pulse_pts[0].ts_ns) * 1e-6;
        }

        double t_fall_ms = static_cast<double>(backtap_.pulse_pts[backtap_.pulse_count - 1U].ts_ns) * 1e-6;
        bool found_fall = false;
        for (size_t k = pidx; k + 1U < backtap_.pulse_count; ++k) {
            const float v_hi = backtap_.pulse_pts[k].abs_z;
            const float v_lo = backtap_.pulse_pts[k + 1U].abs_z;
            if (v_hi >= half_val && v_lo < half_val && (v_hi - v_lo) > 1e-4f) {
                const double t0 = static_cast<double>(backtap_.pulse_pts[k].ts_ns) * 1e-6;
                const double t1 = static_cast<double>(backtap_.pulse_pts[k + 1U].ts_ns) * 1e-6;
                const double frac = static_cast<double>(v_hi - half_val) / static_cast<double>(v_hi - v_lo);
                t_fall_ms = t0 + frac * (t1 - t0);
                found_fall = true;
                break;
            }
        }
        if (!found_fall) {
            t_fall_ms = static_cast<double>(backtap_.pulse_pts[backtap_.pulse_count - 1U].ts_ns) * 1e-6;
        }
        const float fwhm_ms = static_cast<float>(t_fall_ms - t_rise_ms);
        if (fwhm_ms < kBackTapMinFwhmMs || fwhm_ms > kBackTapMaxFwhmMs) {
            return false;
        }

        /* 2. Z-axis HF energy ratio >= 68% within +-15ms around peak */
        float ez = 0.0f;
        float etot = 0.0f;
        const int64_t e_lo = peak_ts - 15000000LL;
        const int64_t e_hi = peak_ts + 15000000LL;
        for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
            const BackTapAccSample &s = backtap_.acc_ring[i];
            if (s.ts_ns >= e_lo && s.ts_ns <= e_hi) {
                const float z2 = s.hp_z * s.hp_z;
                const float tot2 = s.hp_x * s.hp_x + s.hp_y * s.hp_y + z2;
                ez += z2;
                etot += tot2;
            }
        }
        if (etot <= 0.01f || (ez / etot) < kBackTapZEnergyMinRatio) {
            return false;
        }

        /* 3. Local 90ms kurtosis >= 4.2 (strictly < 115ms min inter-tap gap so fast taps never collide) */
        const int64_t k_lo = pulse_end_ts_ns - 90000000LL;
        size_t kn = 0U;
        double sum = 0.0;
        for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
            const BackTapAccSample &s = backtap_.acc_ring[i];
            if (s.ts_ns >= k_lo && s.ts_ns <= pulse_end_ts_ns) {
                sum += static_cast<double>(s.hp_z);
                kn++;
            }
        }
        if (kn >= 8U) {
            const double mean = sum / static_cast<double>(kn);
            double m2 = 0.0;
            double m4 = 0.0;
            for (size_t i = 0U; i < backtap_.acc_ring_count; ++i) {
                const BackTapAccSample &s = backtap_.acc_ring[i];
                if (s.ts_ns >= k_lo && s.ts_ns <= pulse_end_ts_ns) {
                    const double d = static_cast<double>(s.hp_z) - mean;
                    const double d2 = d * d;
                    m2 += d2;
                    m4 += d2 * d2;
                }
            }
            m2 /= static_cast<double>(kn);
            m4 /= static_cast<double>(kn);
            if (m2 > 1e-4) {
                const float kurt = static_cast<float>(m4 / (m2 * m2));
                if (kurt < kBackTapKurtosisMin) {
                    return false;
                }
            }
        }

        *out_peak_z = peak_z;
        *out_peak_ts_ns = peak_ts;
        return true;
    }

    void ProcessBackTapAccelLocked(const float avec[3], int64_t mono_now, int64_t sample_ts_ns) noexcept
    {
        if (!backtap_.initialized ||
            (backtap_.prev_sample_ts_ns > 0LL &&
             (sample_ts_ns < backtap_.prev_sample_ts_ns ||
              (sample_ts_ns - backtap_.prev_sample_ts_ns) > 2000000000LL))) {
            backtap_.initialized = true;
            backtap_.prev_ax = avec[0];
            backtap_.prev_ay = avec[1];
            backtap_.prev_az = avec[2];
            backtap_.hp_x = 0.0f;
            backtap_.hp_y = 0.0f;
            backtap_.hp_z = 0.0f;
            backtap_.grav_x = avec[0];
            backtap_.grav_y = avec[1];
            backtap_.grav_z = avec[2];
            backtap_.prev_abs_z = 0.0f;
            backtap_.prev_sample_ts_ns = sample_ts_ns;
            backtap_.last_sample_ts_ns = sample_ts_ns;
            backtap_.last_sample_mono_ns = mono_now;
            backtap_.acc_ring_head = 0U;
            backtap_.acc_ring_count = 0U;
            ResetBackTapPendingLocked();
            return;
        }

        /* O(1) 200Hz 1st-order high-pass filter removing gravity + LPF gravity tracker */
        backtap_.hp_x = kBackTapHpAlpha * (backtap_.hp_x + avec[0] - backtap_.prev_ax);
        backtap_.hp_y = kBackTapHpAlpha * (backtap_.hp_y + avec[1] - backtap_.prev_ay);
        backtap_.hp_z = kBackTapHpAlpha * (backtap_.hp_z + avec[2] - backtap_.prev_az);
        backtap_.prev_ax = avec[0];
        backtap_.prev_ay = avec[1];
        backtap_.prev_az = avec[2];

        const float prev_gx = backtap_.grav_x;
        const float prev_gy = backtap_.grav_y;
        const float prev_gz = backtap_.grav_z;
        backtap_.grav_x = kBackTapGravLpAlpha * backtap_.grav_x + (1.0f - kBackTapGravLpAlpha) * avec[0];
        backtap_.grav_y = kBackTapGravLpAlpha * backtap_.grav_y + (1.0f - kBackTapGravLpAlpha) * avec[1];
        backtap_.grav_z = kBackTapGravLpAlpha * backtap_.grav_z + (1.0f - kBackTapGravLpAlpha) * avec[2];

        backtap_.acc_ring[backtap_.acc_ring_head] = {
            sample_ts_ns,
            backtap_.hp_x, backtap_.hp_y, backtap_.hp_z,
            backtap_.grav_x, backtap_.grav_y, backtap_.grav_z
        };
        backtap_.acc_ring_head = (backtap_.acc_ring_head + 1U) % kBackTapAccRingCap;
        if (backtap_.acc_ring_count < kBackTapAccRingCap) {
            backtap_.acc_ring_count++;
        }

        const float abs_z = (backtap_.hp_z >= 0.0f) ? backtap_.hp_z : -backtap_.hp_z;
        const float prev_abs = backtap_.prev_abs_z;
        const int64_t prev_ts = backtap_.prev_sample_ts_ns;
        backtap_.prev_abs_z = abs_z;
        backtap_.prev_sample_ts_ns = sample_ts_ns;
        backtap_.last_sample_ts_ns = sample_ts_ns;
        backtap_.last_sample_mono_ns = mono_now;

        /* Gate 1 & 2: Screen must be ON and not near ear (proximity) */
        if (!IsScreenOnCachedLocked(mono_now) || als_aux_.prox_near) {
            ResetBackTapPendingLocked();
            return;
        }

        /* Promote any prior candidate whose post-80ms window has cleanly elapsed */
        TryPromoteCandidateLocked(sample_ts_ns);

        /* Pulse envelope capture starting at kBackTapPulseEnterThresh (2.0 m/s^2) */
        if (abs_z >= kBackTapPulseEnterThresh) {
            if (!backtap_.in_pulse) {
                backtap_.in_pulse = true;
                backtap_.pulse_count = 0U;
                backtap_.cur_pulse_start_ts_ns = sample_ts_ns;
                backtap_.cur_pulse_start_gx = prev_gx;
                backtap_.cur_pulse_start_gy = prev_gy;
                backtap_.cur_pulse_start_gz = prev_gz;
                if (prev_ts > 0LL && (sample_ts_ns - prev_ts) <= 25000000LL) {
                    backtap_.pulse_pts[backtap_.pulse_count++] = { prev_ts, prev_abs };
                }
                backtap_.pulse_peak_idx = backtap_.pulse_count;
                backtap_.cur_pulse_peak_z = abs_z;
                backtap_.pulse_pts[backtap_.pulse_count++] = { sample_ts_ns, abs_z };
            } else if (backtap_.pulse_count + 1U < kBackTapPulseCap) {
                if (abs_z > backtap_.cur_pulse_peak_z) {
                    backtap_.cur_pulse_peak_z = abs_z;
                    backtap_.pulse_peak_idx = backtap_.pulse_count;
                }
                backtap_.pulse_pts[backtap_.pulse_count++] = { sample_ts_ns, abs_z };
            } else {
                /* Impulse exceeded 150ms -> definitely wide motion/bump, abort */
                backtap_.in_pulse = false;
                backtap_.pulse_count = 0U;
                backtap_.cur_pulse_peak_z = 0.0f;
                backtap_.total_morph_rejected++;
                backtap_.total_suppressed++;
            }
            return;
        }
        if (!backtap_.in_pulse) {
            return;
        }

        /* Falling edge: append tail sample for linear-interpolated FWHM, then evaluate morphology */
        if (backtap_.pulse_count < kBackTapPulseCap) {
            backtap_.pulse_pts[backtap_.pulse_count++] = { sample_ts_ns, abs_z };
        }
        backtap_.in_pulse = false;

        float peak_z = 0.0f;
        int64_t peak_ts = sample_ts_ns;
        const bool morph_ok = EvaluatePulseMorphologyLocked(sample_ts_ns, &peak_z, &peak_ts);
        backtap_.pulse_count = 0U;
        backtap_.cur_pulse_peak_z = 0.0f;
        if (!morph_ok) {
            if (peak_z >= kBackTapPulseEnterThresh) {
                backtap_.total_morph_rejected++;
            }
            return;
        }

        /* Absorb single-tap mechanical bipolar rebound (< 75ms after primary peak) */
        if (backtap_.pending_cand.active &&
            (peak_ts - backtap_.pending_cand.peak_ts_ns) < kBackTapRefractoryNs) {
            if (peak_z > backtap_.pending_cand.peak_z) {
                backtap_.pending_cand.peak_z = peak_z;
            }
            return;
        }
        if (backtap_.last_accepted_peak_ts_ns > 0LL &&
            (peak_ts - backtap_.last_accepted_peak_ts_ns) < kBackTapRefractoryNs) {
            return;
        }

        /* Pre-150ms strict motion & gravity-tilt silence gate */
        if (HasMotionFreezeInWindowLocked(backtap_.cur_pulse_start_ts_ns - kBackTapPreMotionNs,
                                          sample_ts_ns,
                                          backtap_.cur_pulse_start_gx,
                                          backtap_.cur_pulse_start_gy,
                                          backtap_.cur_pulse_start_gz)) {
            ResetBackTapPendingLocked();
            backtap_.total_motion_frozen++;
            backtap_.total_suppressed++;
            return;
        }

        if (peak_ts < backtap_.trigger_cool_until_ts_ns) {
            backtap_.total_suppressed++;
            return;
        }

        /* If an older candidate was waiting >= 80ms, promote it first before staging this new tap */
        if (backtap_.pending_cand.active) {
            TryPromoteCandidateLocked(peak_ts);
        }

        /* Stage candidate for post-80ms motion-silence confirmation */
        backtap_.pending_cand.active = true;
        backtap_.pending_cand.peak_ts_ns = peak_ts;
        backtap_.pending_cand.confirm_at_ts_ns = peak_ts + kBackTapPostMotionNs;
        backtap_.pending_cand.peak_z = peak_z;
        backtap_.pending_cand.ref_gx = backtap_.cur_pulse_start_gx;
        backtap_.pending_cand.ref_gy = backtap_.cur_pulse_start_gy;
        backtap_.pending_cand.ref_gz = backtap_.cur_pulse_start_gz;
    }

    void FlushPendingBackTapAt(int64_t now_ts_ns) noexcept
    {
        uint32_t fire_taps = 0U;
        float fire_peak = 0.0f;
        int64_t fire_ts = 0LL;
        BackTapAction fire_act = BackTapAction::kNone;
        bool fire_act_en = true;
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        {
            std::lock_guard<std::mutex> lk(mu_);
            RefreshBackTapConfigLocked(mono_now);
            TryPromoteCandidateLocked(now_ts_ns);

            if (backtap_.pending_triple_fire) {
                backtap_.pending_triple_fire = false;
                fire_taps = 3U;
                fire_peak = backtap_.pending_triple_peak_z;
                fire_ts = backtap_.pending_triple_boot_ts_ns;
                fire_act = backtap_.triple_action;
                fire_act_en = backtap_.action_enabled;
            } else if (backtap_.tap_count == 2U &&
                       !backtap_.pending_cand.active &&
                       !backtap_.in_pulse &&
                       (now_ts_ns - backtap_.last_valid_tap_ts_ns) >= kBackTapConfirmNs) {
                fire_taps = 2U;
                fire_peak = backtap_.pending_peak_z;
                fire_ts = backtap_.pending_boot_ts_ns;
                fire_act = backtap_.double_action;
                fire_act_en = backtap_.action_enabled;
                backtap_.tap_count = 0U;
                backtap_.trigger_cool_until_ts_ns = now_ts_ns + kBackTapTriggerCoolNs;
                backtap_.total_double_taps++;
            } else if (backtap_.tap_count == 1U &&
                       !backtap_.pending_cand.active &&
                       !backtap_.in_pulse &&
                       (now_ts_ns - backtap_.last_valid_tap_ts_ns) > kBackTapMaxGapNs) {
                backtap_.tap_count = 0U;
            }
        }
        if (fire_taps >= 2U) {
            EmitBackTapEvent(fire_taps, fire_peak, fire_ts, fire_act, fire_act_en);
        }
    }

    void FlushPendingBackTap() noexcept
    {
        int64_t now_ts = NowNs(CLOCK_BOOTTIME);
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (backtap_.last_sample_ts_ns > now_ts) {
                now_ts = backtap_.last_sample_ts_ns;
            }
        }
        FlushPendingBackTapAt(now_ts);
    }

    static BridgeCallbackObject *CallbackFromSubObj(void *refbase_ptr) noexcept
    {
        uint8_t *p = static_cast<uint8_t *>(refbase_ptr);
        return reinterpret_cast<BridgeCallbackObject *>(p - offsetof(BridgeCallbackObject, refbase_storage));
    }

private:
    struct ClientConn {
        int fd;
        uid_t uid;
        pid_t pid;
        bool subscribed;
        bool pickup_subscribed;
        int32_t group_id;
    };

    using FnGetSubHal21 = void *(*)(uint32_t *version);
    using FnSubHalActivate = HidlReturnResult (*)(void *self, int32_t sensor_handle, bool enabled);
    using FnSubHalBatch = HidlReturnResult (*)(void *self, int32_t sensor_handle, int64_t sampling_ns, int64_t report_ns);
    using FnSubHalFlush = HidlReturnResult (*)(void *self, int32_t sensor_handle);
    using FnSubHalGetSensorsList = HidlReturnVoid (*)(void *self, const Libcxx1FuncSensorList &cb);
    using FnSubHalInitialize = HidlReturnResult (*)(void *self, void *const *sp_callback);

    static constexpr size_t kSlotActivate = 0x78U / sizeof(void *);         /* 15 */
    static constexpr size_t kSlotBatch = 0x88U / sizeof(void *);            /* 17 */
    static constexpr size_t kSlotFlush = 0x90U / sizeof(void *);            /* 18 */
    static constexpr size_t kSlotGetSensorsList21 = 0xb8U / sizeof(void *); /* 23 */
    static constexpr size_t kSlotInitialize = 0xd8U / sizeof(void *);       /* 27 */

    static void RefBaseDtor0(void *refbase_ptr) noexcept
    {
        BridgeCallbackObject *obj = CallbackFromSubObj(refbase_ptr);
        if (obj->ref_fns.refbase_dtor != nullptr) {
            obj->ref_fns.refbase_dtor(refbase_ptr);
        }
    }

    static void RefBaseDtor1(void *refbase_ptr) noexcept
    {
        BridgeCallbackObject *obj = CallbackFromSubObj(refbase_ptr);
        if (obj->ref_fns.refbase_dtor != nullptr) {
            obj->ref_fns.refbase_dtor(refbase_ptr);
        }
        delete obj;
    }

    static void RefBaseOnFirstRef(void *) noexcept {}
    static void RefBaseOnLastStrongRef(void *, const void *) noexcept {}
    static bool RefBaseOnIncStrongAttempted(void *, uint32_t, const void *) noexcept { return true; }
    static void RefBaseOnLastWeakRef(void *, const void *) noexcept {}

    static RefBaseVtableBlock &RefBaseVtable() noexcept
    {
        static RefBaseVtableBlock vt = {{
            reinterpret_cast<void *>(&RefBaseDtor0),
            reinterpret_cast<void *>(&RefBaseDtor1),
            reinterpret_cast<void *>(&RefBaseOnFirstRef),
            reinterpret_cast<void *>(&RefBaseOnLastStrongRef),
            reinterpret_cast<void *>(&RefBaseOnIncStrongAttempted),
            reinterpret_cast<void *>(&RefBaseOnLastWeakRef),
        }};
        return vt;
    }

    static void CbUnusedMethod() noexcept {}

    static void CbPostEvents(BridgeCallbackObject *cb, const Libcxx1VectorSpan *events_vec,
                             ScopedWakelockAbi /*wakelock_by_ptr_or_value*/ *) noexcept
    {
        if (cb != nullptr && cb->server != nullptr) {
            cb->server->HandleSubHalEvents(events_vec);
        }
    }

    static ScopedWakelockAbi CbCreateScopedWakelock(BridgeCallbackObject *cb, bool lock) noexcept
    {
        (void)lock;
        ScopedWakelockAbi wl {};
        if (cb != nullptr && cb->ref_fns.wakelock_ctor != nullptr) {
            cb->ref_fns.wakelock_ctor(&wl, nullptr, false);
        }
        return wl;
    }

    static BridgeCallbackVtableBlock &CallbackVtable() noexcept
    {
        static BridgeCallbackVtableBlock blk = []() {
            BridgeCallbackVtableBlock b {};
            b.vbase_offset = static_cast<int64_t>(offsetof(BridgeCallbackObject, refbase_storage));
            b.top_offset = 0;
            b.rtti = nullptr;
            for (size_t i = 0; i < 20U; ++i) {
                b.slots[i] = reinterpret_cast<void *>(&CbUnusedMethod);
            }
            /* IHalProxyCallback slots verified in xr_sensor_hal.so:0x299ac (+0x88) and 0x299cc (+0x80) */
            b.slots[0x80U / sizeof(void *)] = reinterpret_cast<void *>(&CbPostEvents);
            b.slots[0x88U / sizeof(void *)] = reinterpret_cast<void *>(&CbCreateScopedWakelock);
            return b;
        }();
        return blk;
    }

    BridgeCallbackObject *CreateCallbackObject() noexcept
    {
        BridgeCallbackObject *obj = new (std::nothrow) BridgeCallbackObject{};
        if (obj == nullptr) {
            return nullptr;
        }
        obj->vptr = CallbackVtable().slots;
        obj->server = this;
        std::memset(obj->refbase_storage, 0, sizeof(obj->refbase_storage));

        obj->ref_fns.utils_dl = ::dlopen("libutils.so", RTLD_NOLOAD | RTLD_LAZY);
        obj->ref_fns.wakelock_dl = ::dlopen("android.hardware.sensors@2.0-ScopedWakelock.so", RTLD_NOLOAD | RTLD_LAZY);

        if (obj->ref_fns.utils_dl != nullptr) {
            obj->ref_fns.refbase_ctor = reinterpret_cast<void (*)(void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZN7android7RefBaseC2Ev"));
            obj->ref_fns.refbase_dtor = reinterpret_cast<void (*)(void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZN7android7RefBaseD2Ev"));
            obj->ref_fns.refbase_inc_strong = reinterpret_cast<void (*)(const void *, const void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZNK7android7RefBase9incStrongEPKv"));
            obj->ref_fns.refbase_dec_strong = reinterpret_cast<void (*)(const void *, const void *)>(
                ::dlsym(obj->ref_fns.utils_dl, "_ZNK7android7RefBase9decStrongEPKv"));
        }
        if (obj->ref_fns.wakelock_dl != nullptr) {
            obj->ref_fns.wakelock_ctor = reinterpret_cast<void (*)(void *, void *, bool)>(
                ::dlsym(obj->ref_fns.wakelock_dl,
                        "_ZN7android8hardware7sensors4V2_014implementation14ScopedWakelockC2EPNS3_25IScopedWakelockRefCounterEb"));
        }

        if (obj->ref_fns.refbase_ctor != nullptr && obj->ref_fns.refbase_inc_strong != nullptr &&
            obj->ref_fns.refbase_dec_strong != nullptr && obj->ref_fns.refbase_dtor != nullptr) {
            obj->ref_fns.refbase_ctor(obj->refbase_storage);
            *reinterpret_cast<void **>(obj->refbase_storage) = RefBaseVtable().slots;
            obj->ref_fns.refbase_inc_strong(obj->refbase_storage, obj);
        } else {
            obj->fallback_strong.store(1, std::memory_order_release);
        }
        return obj;
    }

    void ReleaseCallbackObject(BridgeCallbackObject *obj) noexcept
    {
        if (obj == nullptr) {
            return;
        }
        if (obj->ref_fns.refbase_dec_strong != nullptr) {
            obj->ref_fns.refbase_dec_strong(obj->refbase_storage, obj);
        } else {
            if (obj->fallback_strong.fetch_sub(1, std::memory_order_acq_rel) <= 1) {
                delete obj;
            }
        }
    }

    void **SubHalVtable() const noexcept
    {
        return (subhal_iface_ != nullptr) ? *reinterpret_cast<void ***>(subhal_iface_) : nullptr;
    }

    int32_t CallSubHalActivate(int32_t handle, bool enabled) noexcept
    {
        std::lock_guard<std::mutex> slk(subhal_call_mu_);
        void **vt = SubHalVtable();
        if (vt == nullptr || vt[kSlotActivate] == nullptr) {
            return -ENOSYS;
        }
        auto fn = reinterpret_cast<FnSubHalActivate>(vt[kSlotActivate]);
        HidlReturnResult ret = fn(subhal_iface_, handle, enabled);
        return (ret.val == 0) ? 0 : -EIO;
    }

    int32_t CallSubHalBatch(int32_t handle, int64_t sampling_ns, int64_t report_ns) noexcept
    {
        std::lock_guard<std::mutex> slk(subhal_call_mu_);
        void **vt = SubHalVtable();
        if (vt == nullptr || vt[kSlotBatch] == nullptr) {
            return -ENOSYS;
        }
        auto fn = reinterpret_cast<FnSubHalBatch>(vt[kSlotBatch]);
        HidlReturnResult ret = fn(subhal_iface_, handle, sampling_ns, report_ns);
        return (ret.val == 0) ? 0 : -EIO;
    }

    int32_t CallSubHalFlush(int32_t handle) noexcept
    {
        std::lock_guard<std::mutex> slk(subhal_call_mu_);
        void **vt = SubHalVtable();
        if (vt == nullptr || vt[kSlotFlush] == nullptr) {
            return -ENOSYS;
        }
        auto fn = reinterpret_cast<FnSubHalFlush>(vt[kSlotFlush]);
        HidlReturnResult ret = fn(subhal_iface_, handle);
        return (ret.val == 0) ? 0 : -EIO;
    }

    static bool ParseFlatGravHoldConf(const char *text) noexcept
    {
        if (text == nullptr) {
            return false;
        }
        bool enabled = false;
        const char *p = text;
        while (*p != '\0') {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                ++p;
            }
            if (*p == '\0') {
                break;
            }
            if (*p == '#') {
                while (*p != '\0' && *p != '\n') {
                    ++p;
                }
                continue;
            }
            static constexpr const char kKey[] = "flat_grav_hold";
            static constexpr size_t kKeyLen = sizeof(kKey) - 1U;
            if (std::strncmp(p, kKey, kKeyLen) == 0) {
                const char *q = p + kKeyLen;
                while (*q == ' ' || *q == '\t') {
                    ++q;
                }
                if (*q == '=') {
                    ++q;
                    while (*q == ' ' || *q == '\t') {
                        ++q;
                    }
                    if ((*q == '0' || *q == '1') &&
                        (q[1] == '\0' || q[1] == ' ' || q[1] == '\t' ||
                         q[1] == '\r' || q[1] == '\n' || q[1] == '#')) {
                        enabled = (*q == '1');
                    }
                }
            }
            while (*p != '\0' && *p != '\n') {
                ++p;
            }
        }
        return enabled;
    }

    static bool ParseDevOrientSwapConf(const char *text) noexcept
    {
        if (text == nullptr) {
            return true;
        }
        bool enabled = true;
        const char *p = text;
        while (*p != '\0') {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                ++p;
            }
            if (*p == '\0') {
                break;
            }
            if (*p == '#') {
                while (*p != '\0' && *p != '\n') {
                    ++p;
                }
                continue;
            }
            static constexpr const char kKey[] = "dev_orient_swap_90_270";
            static constexpr size_t kKeyLen = sizeof(kKey) - 1U;
            if (std::strncmp(p, kKey, kKeyLen) == 0) {
                const char *q = p + kKeyLen;
                while (*q == ' ' || *q == '\t') {
                    ++q;
                }
                if (*q == '=') {
                    ++q;
                    while (*q == ' ' || *q == '\t') {
                        ++q;
                    }
                    if ((*q == '0' || *q == '1') &&
                        (q[1] == '\0' || q[1] == ' ' || q[1] == '\t' ||
                         q[1] == '\r' || q[1] == '\n' || q[1] == '#')) {
                        enabled = (*q == '1');
                    }
                }
            }
            while (*p != '\0' && *p != '\n') {
                ++p;
            }
        }
        return enabled;
    }

    void RefreshSensorRotationConfLocked(int64_t mono_now) noexcept
    {
        if (rot_conf_poll_mono_ns_ > 0LL && mono_now >= rot_conf_poll_mono_ns_ &&
            (mono_now - rot_conf_poll_mono_ns_) < kSensorRotationConfPollNs) {
            return;
        }
        rot_conf_poll_mono_ns_ = mono_now;
        const char *rpath = ::getenv("DIJUN_SENSOR_ROTATION_CONF");
        if (rpath == nullptr || rpath[0] == '\0') {
            rpath = kDefaultSensorRotationConfPath;
        }
        int fd = ::open(rpath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            flat_grav_hold_enabled_ = false;
            dev_orient_swap_90_270_ = true;
            rot_conf_size_ = -1;
            rot_conf_ino_ = 0;
            rot_conf_mtime_sec_ = 0;
            rot_conf_mtime_nsec_ = 0;
            return;
        }
        struct stat st {};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            ::close(fd);
            flat_grav_hold_enabled_ = false;
            dev_orient_swap_90_270_ = true;
            rot_conf_size_ = -1;
            rot_conf_ino_ = 0;
            rot_conf_mtime_sec_ = 0;
            rot_conf_mtime_nsec_ = 0;
            return;
        }
        const time_t msec = st.st_mtim.tv_sec;
        const long mnsec = st.st_mtim.tv_nsec;
        if (st.st_ino != rot_conf_ino_ || st.st_size != rot_conf_size_ ||
            msec != rot_conf_mtime_sec_ || mnsec != rot_conf_mtime_nsec_) {
            char buf[4096] {};
            size_t total = 0U;
            while (total + 1U < sizeof(buf)) {
                ssize_t n = ::read(fd, buf + total, sizeof(buf) - 1U - total);
                if (n > 0) {
                    total += static_cast<size_t>(n);
                    continue;
                }
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            if (total > 0U) {
                buf[total] = '\0';
                flat_grav_hold_enabled_ = ParseFlatGravHoldConf(buf);
                dev_orient_swap_90_270_ = ParseDevOrientSwapConf(buf);
            } else {
                flat_grav_hold_enabled_ = false;
                dev_orient_swap_90_270_ = true;
            }
            rot_conf_ino_ = st.st_ino;
            rot_conf_size_ = st.st_size;
            rot_conf_mtime_sec_ = msec;
            rot_conf_mtime_nsec_ = mnsec;
        }
        ::close(fd);
    }

    bool IsDevOrientGravFreshLocked(int64_t mono_now) const noexcept
    {
        return (last_grav_mono_ns_ > 0LL) &&
               (mono_now >= last_grav_mono_ns_) &&
               ((mono_now - last_grav_mono_ns_) <= kDevOrientGravFreshNs);
    }

    static bool IsGravFlatEnterCond(float z, float norm) noexcept
    {
        const float az = std::fabs(z);
        return (az > kDevOrientFlatEnterZ) ||
               (norm > kDevOrientFlatEnterMinNorm && (az / norm) > kDevOrientFlatEnterCos);
    }

    void UpdateDevOrientFlatStateLocked(int64_t mono_now, const float *raw_grav_vec3) noexcept
    {
        if (!IsDevOrientGravFreshLocked(mono_now)) {
            flat_enter_since_mono_ns_ = 0LL;
            flat_upright_since_mono_ns_ = 0LL;
            flat_latched_ = false;
            has_held_grav_ = false;
            flat_exit_pending_valid_ = false;
            flat_exit_pending_since_mono_ns_ = 0LL;
            has_suppressed_dev_orient_ = false;
            return;
        }
        const float az = std::fabs(last_grav_z_);
        if (!flat_latched_) {
            if (IsGravFlatEnterCond(last_grav_z_, last_grav_norm_)) {
                if (flat_enter_since_mono_ns_ <= 0LL) {
                    flat_enter_since_mono_ns_ = mono_now;
                }
                if (mono_now >= flat_enter_since_mono_ns_ &&
                    (mono_now - flat_enter_since_mono_ns_) >= kDevOrientFlatEnterHoldNs) {
                    flat_latched_ = true;
                    flat_upright_since_mono_ns_ = 0LL;
                    flat_exit_pending_valid_ = false;
                    flat_exit_pending_since_mono_ns_ = 0LL;
                    has_suppressed_dev_orient_ = false;
                    if (raw_grav_vec3 != nullptr) {
                        held_grav_[0] = raw_grav_vec3[0];
                        held_grav_[1] = raw_grav_vec3[1];
                        held_grav_[2] = raw_grav_vec3[2];
                        has_held_grav_ = true;
                    }
                }
            } else {
                flat_enter_since_mono_ns_ = 0LL;
                has_held_grav_ = false;
            }
        } else {
            if (az >= kDevOrientFlatExitZ) {
                flat_upright_since_mono_ns_ = 0LL;
                flat_exit_pending_valid_ = false;
                flat_exit_pending_since_mono_ns_ = 0LL;
                /* Preserve has_suppressed_dev_orient_ so single on-change 279 rotation while flat
                 * is armed for 250ms debounce once the user lifts the device below |z| < 7.8. */
                if (!has_held_grav_ && raw_grav_vec3 != nullptr) {
                    held_grav_[0] = raw_grav_vec3[0];
                    held_grav_[1] = raw_grav_vec3[1];
                    held_grav_[2] = raw_grav_vec3[2];
                    has_held_grav_ = true;
                }
            } else {
                has_held_grav_ = false;
                if (!flat_exit_pending_valid_ && has_valid_dev_orient_ &&
                    has_suppressed_dev_orient_ &&
                    suppressed_dev_orient_code_ != last_valid_dev_orient_code_) {
                    flat_exit_pending_valid_ = true;
                    flat_exit_pending_code_ = suppressed_dev_orient_code_;
                    flat_exit_pending_val_ = suppressed_dev_orient_val_;
                    flat_exit_pending_since_mono_ns_ = mono_now;
                    flat_upright_since_mono_ns_ = 0LL;
                } else if (flat_exit_pending_valid_) {
                    flat_upright_since_mono_ns_ = 0LL;
                } else {
                    if (flat_upright_since_mono_ns_ <= 0LL) {
                        flat_upright_since_mono_ns_ = mono_now;
                    } else if (mono_now >= flat_upright_since_mono_ns_ &&
                               (mono_now - flat_upright_since_mono_ns_) >= kDevOrientFlatExitHoldNs) {
                        flat_latched_ = false;
                        flat_enter_since_mono_ns_ = 0LL;
                        flat_upright_since_mono_ns_ = 0LL;
                        has_held_grav_ = false;
                        has_suppressed_dev_orient_ = false;
                    }
                }
            }
        }
    }

    void RecordDevOrientGravitySampleLocked(int32_t sensor_id,
                                            float x, float y, float z,
                                            int64_t mono_now) noexcept
    {
        if (!IsFiniteFloat(x) || !IsFiniteFloat(y) || !IsFiniteFloat(z)) {
            return;
        }
        const float norm = std::sqrt(x * x + y * y + z * z);
        /* Ignore [0, 0, 0] SensorHub warmup frames so valid gravity is never clobbered. */
        if (!IsFiniteFloat(norm) || norm <= 1e-3f) {
            return;
        }
        if (sensor_id == DIJUN_OHOS_SENSOR_GRAVITY) {
            last_grav_z_ = z;
            last_grav_norm_ = norm;
            last_grav_mono_ns_ = mono_now;
            last_grav_from_native_mono_ns_ = mono_now;
            const float rv[3] {x, y, z};
            UpdateDevOrientFlatStateLocked(mono_now, rv);
            MaybeUpdateAudioRotationFromGravityLocked(x, y, z, mono_now);
        } else if (sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
            const bool native_fresh =
                (last_grav_from_native_mono_ns_ > 0LL) &&
                (mono_now >= last_grav_from_native_mono_ns_) &&
                ((mono_now - last_grav_from_native_mono_ns_) <= kDevOrientGravFreshNs);
            if (!native_fresh) {
                last_grav_z_ = z;
                last_grav_norm_ = norm;
                last_grav_mono_ns_ = mono_now;
                UpdateDevOrientFlatStateLocked(mono_now, nullptr);
                MaybeUpdateAudioRotationFromGravityLocked(x, y, z, mono_now);
            }
        }
    }

    bool FilterDeviceOrientationLocked(float raw_val, int64_t mono_now, float *out_val) noexcept
    {
        int32_t code = 0;
        if (!NormalizeRawDevOrientCode(raw_val, &code)) {
            dev_orient_invalid_cnt_++;
            if (has_valid_dev_orient_) {
                dev_orient_suppressed_cnt_++;
                return false;
            }
            code = 0;
        }
        raw_val = static_cast<float>(code);
        UpdateDevOrientFlatStateLocked(mono_now, nullptr);

        /* Always pass the very first frame through and latch last_valid_dev_orient_. */
        if (!has_valid_dev_orient_) {
            has_valid_dev_orient_ = true;
            last_valid_dev_orient_ = raw_val;
            last_valid_dev_orient_code_ = code;
            flat_exit_pending_valid_ = false;
            flat_exit_pending_since_mono_ns_ = 0LL;
            has_suppressed_dev_orient_ = false;
            *out_val = raw_val;
            return true;
        }

        if (!flat_latched_) {
            last_valid_dev_orient_ = raw_val;
            last_valid_dev_orient_code_ = code;
            flat_exit_pending_valid_ = false;
            flat_exit_pending_since_mono_ns_ = 0LL;
            has_suppressed_dev_orient_ = false;
            *out_val = raw_val;
            return true;
        }

        /* Inside flat deadzone (with fresh gravity <= 1000 ms). */
        if (std::fabs(last_grav_z_) >= kDevOrientFlatExitZ) {
            if (code != last_valid_dev_orient_code_) {
                has_suppressed_dev_orient_ = true;
                suppressed_dev_orient_code_ = code;
                suppressed_dev_orient_val_ = raw_val;
            } else {
                has_suppressed_dev_orient_ = false;
            }
            flat_upright_since_mono_ns_ = 0LL;
            flat_exit_pending_valid_ = false;
            flat_exit_pending_since_mono_ns_ = 0LL;
            dev_orient_suppressed_cnt_++;
            return false;
        }

        /* |z| < 7.8 m/s^2: require new discrete orientation stable >= 250 ms to exit. */
        if (code == last_valid_dev_orient_code_) {
            if (flat_exit_pending_valid_ || has_suppressed_dev_orient_) {
                flat_upright_since_mono_ns_ = mono_now;
            }
            flat_exit_pending_valid_ = false;
            flat_exit_pending_since_mono_ns_ = 0LL;
            has_suppressed_dev_orient_ = false;
            return false;
        }
        has_suppressed_dev_orient_ = true;
        suppressed_dev_orient_code_ = code;
        suppressed_dev_orient_val_ = raw_val;
        flat_upright_since_mono_ns_ = 0LL;
        if (!flat_exit_pending_valid_ || flat_exit_pending_code_ != code) {
            flat_exit_pending_valid_ = true;
            flat_exit_pending_code_ = code;
            flat_exit_pending_val_ = raw_val;
            flat_exit_pending_since_mono_ns_ = mono_now;
            dev_orient_suppressed_cnt_++;
            return false;
        }
        if (mono_now >= flat_exit_pending_since_mono_ns_ &&
            (mono_now - flat_exit_pending_since_mono_ns_) >= kDevOrientFlatExitHoldNs) {
            flat_latched_ = false;
            flat_enter_since_mono_ns_ = 0LL;
            flat_upright_since_mono_ns_ = 0LL;
            has_held_grav_ = false;
            flat_exit_pending_valid_ = false;
            flat_exit_pending_since_mono_ns_ = 0LL;
            has_suppressed_dev_orient_ = false;
            last_valid_dev_orient_ = raw_val;
            last_valid_dev_orient_code_ = code;
            *out_val = raw_val;
            return true;
        }
        dev_orient_suppressed_cnt_++;
        return false;
    }

    bool MaybeFlushPendingDevOrientExitLocked(int64_t ts_ns, int64_t mono_now,
                                              struct dijun_sensor_event_wire *out) noexcept
    {
        if (out == nullptr || !flat_latched_ || !flat_exit_pending_valid_) {
            return false;
        }
        if (!IsDevOrientGravFreshLocked(mono_now) ||
            std::fabs(last_grav_z_) >= kDevOrientFlatExitZ) {
            return false;
        }
        if (mono_now < flat_exit_pending_since_mono_ns_ ||
            (mono_now - flat_exit_pending_since_mono_ns_) < kDevOrientFlatExitHoldNs) {
            return false;
        }
        const float commit_val = flat_exit_pending_val_;
        const int32_t commit_code = flat_exit_pending_code_;
        flat_latched_ = false;
        flat_enter_since_mono_ns_ = 0LL;
        flat_upright_since_mono_ns_ = 0LL;
        has_held_grav_ = false;
        flat_exit_pending_valid_ = false;
        flat_exit_pending_since_mono_ns_ = 0LL;
        has_suppressed_dev_orient_ = false;
        has_valid_dev_orient_ = true;
        last_valid_dev_orient_ = commit_val;
        last_valid_dev_orient_code_ = commit_code;

        RuntimeSensor *dev_orient = FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        if (dev_orient == nullptr || !dev_orient->enabled) {
            return false;
        }
        RefreshSensorRotationConfLocked(mono_now);
        const int32_t ohos_code = MapDevOrientCodeForOhos(commit_code, dev_orient_swap_90_270_);
        struct dijun_sensor_event_wire w {};
        w.sensor_id = DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION;
        w.version = 1;
        w.timestamp_ns = ts_ns;
        w.option = dev_orient->option;
        w.mode = dev_orient->mode;
        w.values[0] = static_cast<float>(ohos_code);
        w.data_len = sizeof(float);
        dev_orient->last_client_emit_mono_ns = mono_now;
        LogSubHalSampleLocked(dev_orient, w);
        /* Keep raw SubHAL quadrant (1=90 CCW left-earpiece, 3=270 CW right-earpiece) for audio L/R. */
        const int32_t deg = MapDevOrientValToAudioDeg(commit_val);
        if (deg >= 0) {
            MaybeNotifyAudioRotationLocked(deg, mono_now);
        }
        *out = w;
        return true;
    }

    void ResetDevOrientDeadzoneLocked(bool clear_grav_cache) noexcept
    {
        has_valid_dev_orient_ = false;
        last_valid_dev_orient_ = 0.0f;
        last_valid_dev_orient_code_ = 0;
        flat_exit_pending_valid_ = false;
        flat_exit_pending_val_ = 0.0f;
        flat_exit_pending_code_ = 0;
        flat_exit_pending_since_mono_ns_ = 0LL;
        has_suppressed_dev_orient_ = false;
        suppressed_dev_orient_val_ = 0.0f;
        suppressed_dev_orient_code_ = 0;
        if (clear_grav_cache) {
            last_grav_z_ = 0.0f;
            last_grav_norm_ = 0.0f;
            last_grav_mono_ns_ = 0LL;
            last_grav_from_native_mono_ns_ = 0LL;
            flat_enter_since_mono_ns_ = 0LL;
            flat_upright_since_mono_ns_ = 0LL;
            flat_latched_ = false;
            has_held_grav_ = false;
            held_grav_[0] = 0.0f;
            held_grav_[1] = 0.0f;
            held_grav_[2] = 0.0f;
        }
    }

    void WriteBaroAltSnapshotLocked(float hpa, int64_t mono_now, bool force) noexcept
    {
        if (!IsFiniteFloat(hpa) || hpa < 200.0f || hpa > 1200.0f) {
            return;
        }
        if (!force &&
            (als_aux_.baro_export_mono_ns > 0LL) &&
            ((mono_now - als_aux_.baro_export_mono_ns) < 5000000000LL) &&
            (AbsDiff(hpa, als_aux_.baro_export_last_hpa) < 0.30f)) {
            return;
        }
        const char *bpath = ::getenv("DIJUN_GNSS_BARO_ALT_PATH");
        if (bpath == nullptr || bpath[0] == '\0') {
            bpath = kDefaultBaroAltPath;
        }
        char tmp_p[288] {};
        int bfd = -1;
        for (unsigned tries = 0U; tries < 4U; ++tries) {
            const uint32_t seq = ++als_aux_.baro_export_seq;
            int tn = std::snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%d.%u",
                                   bpath, static_cast<int>(::getpid()), seq);
            if (tn <= 0 || static_cast<size_t>(tn) >= sizeof(tmp_p)) {
                return;
            }
            bfd = ::open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
            if (bfd >= 0 || errno != EEXIST) {
                break;
            }
        }
        if (bfd < 0) {
            return;
        }
        char lbuf[64] {};
        int ln = std::snprintf(lbuf, sizeof(lbuf), "%.2f,%.1f,%lld\n",
                               hpa, ComputeIsaAltitudeMeters(hpa),
                               static_cast<long long>(mono_now / 1000000000LL));
        bool ok = false;
        if (ln > 0 && static_cast<size_t>(ln) < sizeof(lbuf)) {
            ssize_t wr = ::write(bfd, lbuf, static_cast<size_t>(ln));
            ok = (wr == static_cast<ssize_t>(ln));
        }
        if (::close(bfd) != 0) {
            ok = false;
        }
        if (!ok || ::rename(tmp_p, bpath) != 0) {
            (void)::unlink(tmp_p);
            return;
        }
        als_aux_.baro_export_mono_ns = mono_now;
        als_aux_.baro_export_last_hpa = hpa;
    }

    void SyncBaroBgSnapshot() noexcept
    {
        if (active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        int32_t op_handle = -1;
        bool need_batch = false;
        bool need_act = false;
        bool act_val = false;
        {
            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
            std::lock_guard<std::mutex> lk(mu_);
            RuntimeSensor *baro = FindSensorLocked(DIJUN_OHOS_SENSOR_BAROMETER);
            if (baro == nullptr || !baro->has_subhal || baro->subhal_handle < 0) {
                als_aux_.baro_bg_active = false;
                return;
            }
            const bool screen_on = IsScreenOnCachedLocked(mono_now);
            if (!screen_on || baro->enabled) {
                if (als_aux_.baro_bg_active || als_aux_.baro_bg_need_deact) {
                    als_aux_.baro_bg_active = false;
                    als_aux_.baro_bg_need_deact = false;
                    if (!baro->enabled && !IsHandleStillNeededLocked(baro->subhal_handle)) {
                        op_handle = baro->subhal_handle;
                        need_act = true;
                        act_val = false;
                    }
                }
            } else if (als_aux_.baro_bg_need_deact) {
                als_aux_.baro_bg_need_deact = false;
                if (!IsHandleStillNeededLocked(baro->subhal_handle)) {
                    op_handle = baro->subhal_handle;
                    need_act = true;
                    act_val = false;
                }
            } else if (als_aux_.baro_bg_active) {
                if ((mono_now - als_aux_.baro_bg_start_mono_ns) >= kBaroBgSampleTimeoutNs) {
                    als_aux_.baro_bg_active = false;
                    als_aux_.baro_bg_last_poll_mono_ns = mono_now;
                    if (!IsHandleStillNeededLocked(baro->subhal_handle)) {
                        op_handle = baro->subhal_handle;
                        need_act = true;
                        act_val = false;
                    }
                }
            } else {
                const bool never_sampled =
                    (als_aux_.baro_bg_last_poll_mono_ns <= 0LL && als_aux_.baro_export_mono_ns <= 0LL);
                const bool period_due =
                    (als_aux_.baro_bg_last_poll_mono_ns > 0LL &&
                     (mono_now - als_aux_.baro_bg_last_poll_mono_ns) >= kBaroBgPollPeriodNs);
                if (never_sampled || period_due) {
                    const bool was_needed = IsHandleStillNeededLocked(baro->subhal_handle);
                    als_aux_.baro_bg_active = true;
                    als_aux_.baro_bg_start_mono_ns = mono_now;
                    als_aux_.baro_bg_last_poll_mono_ns = mono_now;
                    op_handle = baro->subhal_handle;
                    need_batch = true;
                    need_act = !was_needed;
                    act_val = true;
                }
            }
        }
        if (op_handle >= 0) {
            if (need_batch) {
                (void)CallSubHalBatch(op_handle, 200000000LL, 0LL);
            }
            if (need_act) {
                int32_t rc = CallSubHalActivate(op_handle, act_val);
                if (rc == 0 && act_val) {
                    (void)CallSubHalFlush(op_handle);
                } else if (rc != 0 && act_val) {
                    std::lock_guard<std::mutex> lk(mu_);
                    als_aux_.baro_bg_active = false;
                    als_aux_.baro_bg_need_deact = false;
                }
                BridgeDiagLog("baro-bg-snapshot h=%d act=%d rc=%d",
                              op_handle, act_val ? 1 : 0, rc);
            }
        }
    }

    bool PackSubHalEventLocked(const RuntimeSensor *rt, const Event2_1Abi &hev,
                               int64_t fallback_ts, int64_t mono_now,
                               struct dijun_sensor_event_wire *out,
                               struct dijun_sensor_event_wire *out_opt_prox = nullptr,
                               bool *out_has_opt_prox = nullptr) noexcept
    {
        if (rt == nullptr || out == nullptr) {
            return false;
        }
        struct dijun_sensor_event_wire w {};
        w.sensor_id = rt->meta.sensor_id;
        w.version = 1;
        w.timestamp_ns = (hev.timestamp > 0) ? hev.timestamp : fallback_ts;
        w.option = rt->option;
        w.mode = rt->mode;

        switch (rt->meta.sensor_id) {
            case DIJUN_OHOS_SENSOR_ACCELEROMETER:
            case DIJUN_OHOS_SENSOR_GYROSCOPE:
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD:
            case DIJUN_OHOS_SENSOR_ORIENTATION:
            case DIJUN_OHOS_SENSOR_GRAVITY:
            case DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION: {
                float vec3[3] {};
                std::memcpy(vec3, hev.payload, sizeof(vec3));
                int8_t raw_status = 0;
                std::memcpy(&raw_status, hev.payload + 12U, sizeof(raw_status));
                const uint32_t acc = (raw_status < 0)
                                         ? 0U
                                         : (raw_status > 3 ? 3U : static_cast<uint32_t>(raw_status));
                w.option = acc;
                const float fx = IsFiniteFloat(vec3[0]) ? vec3[0] : 0.0f;
                const float fy = IsFiniteFloat(vec3[1]) ? vec3[1] : 0.0f;
                const float fz = IsFiniteFloat(vec3[2]) ? vec3[2] : 0.0f;
                /* STRICT INVARIANT: Never negate ACCEL(1)/GYRO(2)/MAG(6)/ROTV(259)/GRAVITY(257). */
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) {
                    fusion_.last_mag_accuracy = acc;
                    fusion_.has_mag_accuracy = true;
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY) {
                    fusion_.last_native_grav_mono_ns = mono_now;
                    if (IsFiniteFloat(vec3[0]) && IsFiniteFloat(vec3[1]) && IsFiniteFloat(vec3[2])) {
                        RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY,
                                                           vec3[0], vec3[1], vec3[2], mono_now);
                    }
                    RefreshSensorRotationConfLocked(mono_now);
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                    if (IsFiniteFloat(vec3[0]) && IsFiniteFloat(vec3[1]) && IsFiniteFloat(vec3[2])) {
                        RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER,
                                                           vec3[0], vec3[1], vec3[2], mono_now);
                    }
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION) {
                    fusion_.last_native_linacc_mono_ns = mono_now;
                }
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY &&
                    flat_grav_hold_enabled_ && flat_latched_ && has_held_grav_ &&
                    std::fabs(last_grav_z_) >= kDevOrientFlatExitZ) {
                    w.values[0] = held_grav_[0];
                    w.values[1] = held_grav_[1];
                    w.values[2] = held_grav_[2];
                } else {
                    w.values[0] = fx;
                    w.values[1] = fy;
                    w.values[2] = fz;
                }
                w.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR: {
                float norm_q[4] {};
                NormalizeSubHalQuaternion(hev.payload, norm_q);
                w.values[0] = norm_q[0];
                w.values[1] = norm_q[1];
                w.values[2] = norm_q[2];
                w.values[3] = norm_q[3];
                w.data_len = 4U * sizeof(float);
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) {
                    std::memcpy(fusion_.last_quat, norm_q, sizeof(norm_q));
                    fusion_.has_rotv = true;
                    fusion_.last_native_rotv_mono_ns = mono_now;
                } else if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR) {
                    fusion_.last_native_gamerotv_mono_ns = mono_now;
                }
                if (rt->meta.sensor_id == DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR) {
                    w.option = 3U;
                } else if (fusion_.has_mag_accuracy) {
                    w.option = fusion_.last_mag_accuracy;
                } else {
                    float heading_err = -1.0f;
                    std::memcpy(&heading_err, hev.payload + 16U, sizeof(heading_err));
                    if (IsFiniteFloat(heading_err) && heading_err >= 0.0f) {
                        w.option = (heading_err <= 0.27f) ? 3U : ((heading_err <= 0.62f) ? 2U : ((heading_err <= 1.05f) ? 1U : 0U));
                    } else {
                        w.option = 3U;
                    }
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED: {
                float vec6[6] {};
                std::memcpy(vec6, hev.payload, sizeof(vec6));
                for (size_t k = 0U; k < 6U; ++k) {
                    w.values[k] = IsFiniteFloat(vec6[k]) ? vec6[k] : 0.0f;
                }
                w.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_AMBIENT_LIGHT: {
                float lux = 0.0f;
                std::memcpy(&lux, hev.payload, sizeof(lux));
                als_aux_.primary_sample_gen = als_aux_.enable_gen;
                als_aux_.primary_last_mono_ns = mono_now;
                als_aux_.primary_last_event_ts_ns = hev.timestamp;
                if (!IsFiniteFloat(lux) || lux < 0.0f) {
                    als_aux_.primary_has_sample = false;
                    als_aux_.primary_sample_state = AlsSampleState::kInvalid;
                    als_aux_.primary_last_lux = 0.0f;
                    if (!als_aux_.fallback_enabled) {
                        return false;
                    }
                } else {
                    als_aux_.primary_has_sample = true;
                    als_aux_.primary_sample_state =
                        (lux >= 0.01f) ? AlsSampleState::kValidPos : AlsSampleState::kValidZero;
                    als_aux_.primary_last_lux = lux;
                    als_aux_.sim_aux_exhausted = false;
                    if (lux >= 0.01f) {
                        als_aux_.primary_last_nonzero_mono_ns = mono_now;
                    }
                    NoteFrontCalibSampleLocked(lux, mono_now, true);
                }
                if (als_aux_.fallback_enabled) {
                    struct dijun_sensor_event_wire prox_w {};
                    if (MaybeUpdateOpticalProximityLocked(hev.timestamp, fallback_ts, mono_now, &prox_w)) {
                        /* Never call BroadcastEvent() while mu_ is held (self-deadlock on non-recursive mutex);
                         * defer emission to caller after releasing mu_. */
                        if (out_opt_prox != nullptr && out_has_opt_prox != nullptr) {
                            *out_opt_prox = prox_w;
                            *out_has_opt_prox = true;
                        }
                    }
                    struct dijun_sensor_event_wire fused_w {};
                    if (MaybeBuildAuxFusedAlsLocked(hev.timestamp, fallback_ts, mono_now, &fused_w)) {
                        w = fused_w;
                        break;
                    }
                    return false;
                }
                const bool lux_valid = IsFiniteFloat(lux) && (lux >= 0.0f);
                const float cal_lux = lux_valid ? CompressHighLux(CalibrateFrontUnderDisplayLux(lux)) : 0.0f;
                w.values[0] = cal_lux;
                w.values[1] = als_aux_.last_cct_kelvin;
                /* HMOS libbrightness_wrapper UpdateMultipleLuxBuffer (0xbfa88..0xbfb6c) tests bit 1 */
                w.values[2] = lux_valid ? 2.0f : 0.0f;
                w.data_len = 3U * sizeof(float);
                als_aux_.has_emitted = true;
                als_aux_.front_emitted_in_session = true;
                als_aux_.last_emitted_lux = w.values[0];
                als_aux_.last_emit_mono_ns = mono_now;
                als_aux_.persistent_front_valid = true;
                als_aux_.persistent_front_lux = w.values[0];
                als_aux_.persistent_front_cct = als_aux_.last_cct_kelvin;
                als_aux_.persistent_front_mono_ns = mono_now;
                if (als_aux_.bootstrap_awaiting_real_hw) {
                    if (als_aux_.stale_bootstrap) {
                        als_aux_.color_force_override = true;
                    }
                    als_aux_.bootstrap_awaiting_real_hw = false;
                    als_aux_.stale_bootstrap = false;
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_COLOR: {
                if (!CanEmitColorLocked(mono_now)) {
                    return false;
                }
                float vals[2] {};
                std::memcpy(vals, hev.payload, sizeof(vals));
                float cct_k = als_aux_.last_cct_kelvin;
                if (IsFiniteFloat(vals[0]) && vals[0] >= 1000.0f && vals[0] <= 25000.0f) {
                    cct_k = vals[0];
                } else if (IsFiniteFloat(vals[1]) && vals[1] >= 1000.0f && vals[1] <= 25000.0f) {
                    cct_k = vals[1];
                }
                if (cfg_.requested_backend != 1 && !als_aux_.has_emitted && !als_aux_.persistent_front_valid) {
                    als_aux_.color_deferred_until_front = true;
                    return false;
                }
                const float front_lux = als_aux_.has_emitted
                                            ? als_aux_.last_emitted_lux
                                            : (als_aux_.persistent_front_valid
                                                   ? als_aux_.persistent_front_lux
                                                   : kAlsDefaultColdStartLux);
                const float back_lux = ResolveBackLuxForColorLocked(mono_now, front_lux);
                FillColorEventPayload(w, cct_k, front_lux, back_lux);
                als_aux_.last_color_emit_mono_ns = mono_now;
                als_aux_.last_color_front_lux = front_lux;
                als_aux_.last_color_back_lux = back_lux;
                als_aux_.color_deferred_until_front = false;
                break;
            }
            case DIJUN_OHOS_SENSOR_BAROMETER: {
                float vals[2] {};
                std::memcpy(vals, hev.payload, sizeof(vals));
                if (!IsFiniteFloat(vals[0]) || vals[0] <= 0.0f) {
                    /* Drop unready 0.0 hPa warm-up sentinel frame so first-event logs actual pressure */
                    return false;
                }
                float hpa = vals[0];
                if (hpa > 2000.0f && hpa <= 120000.0f) {
                    hpa /= 100.0f; /* Normalize Pa -> hPa */
                }
                if (hpa < 200.0f || hpa > 1200.0f) {
                    return false;
                }
                w.values[0] = hpa;
                w.values[1] = (IsFiniteFloat(vals[1]) && vals[1] != 0.0f) ? vals[1] : 25.0f;
                w.data_len = 2U * sizeof(float);
                /* Rate-limited atomic ISA altitude snapshot for compass & indoor NLP calibration */
                WriteBaroAltSnapshotLocked(hpa, mono_now, false);
                if (als_aux_.baro_bg_active) {
                    als_aux_.baro_bg_active = false;
                    als_aux_.baro_bg_last_poll_mono_ns = mono_now;
                    if (!rt->enabled) {
                        als_aux_.baro_bg_need_deact = true;
                        return false;
                    }
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_PEDOMETER: {
                uint64_t raw_steps = 0ULL;
                std::memcpy(&raw_steps, hev.payload, sizeof(raw_steps));
                if (pedometer_.has_baseline && raw_steps < pedometer_.last_raw_steps) {
                    pedometer_.step_offset = pedometer_.max_emitted_steps;
                }
                pedometer_.last_raw_steps = raw_steps;
                pedometer_.has_baseline = true;
                uint64_t total_steps = pedometer_.step_offset + raw_steps;
                if (total_steps < pedometer_.max_emitted_steps) {
                    total_steps = pedometer_.max_emitted_steps;
                }
                pedometer_.max_emitted_steps = total_steps;
                w.values[0] = static_cast<float>(total_steps);
                w.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_PROXIMITY: {
                float val = 5.0f;
                std::memcpy(&val, hev.payload, sizeof(val));
                const float near_thresh = (rt->meta.max_range > 1.0f && rt->meta.max_range <= 10.0f)
                                              ? (rt->meta.max_range * 0.5f)
                                              : 1.0f;
                const bool hw_near = IsFiniteFloat(val) && (val >= 0.0f) && (val < near_thresh);
                /* Exact .115 libpowermgrservice.z.so:0xb2b38 proximity contract:
                 * fcvtzs w20, s0 -> 0=OnClose (screen off), 5=OnAway (wake), dataLen=4B */
                w.values[0] = hw_near ? 0.0f : 5.0f;
                w.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION: {
                RefreshSensorRotationConfLocked(mono_now);
                float raw_val = 0.0f;
                std::memcpy(&raw_val, hev.payload, sizeof(raw_val));
                float filtered = 0.0f;
                if (!FilterDeviceOrientationLocked(raw_val, mono_now, &filtered)) {
                    return false;
                }
                const int32_t raw_code = static_cast<int32_t>(std::lround(filtered));
                const int32_t ohos_code = MapDevOrientCodeForOhos(raw_code, dev_orient_swap_90_270_);
                w.values[0] = static_cast<float>(ohos_code);
                w.data_len = sizeof(float);
                /* Keep raw SubHAL quadrant (1=90 CCW left-earpiece, 3=270 CW right-earpiece) for audio L/R. */
                const int32_t deg = MapDevOrientValToAudioDeg(filtered);
                if (deg >= 0) {
                    MaybeNotifyAudioRotationLocked(deg, mono_now);
                }
                break;
            }
            case DIJUN_OHOS_SENSOR_SAR:
            case DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION:
            case DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION:
            default: {
                float val = 0.0f;
                std::memcpy(&val, hev.payload, sizeof(val));
                w.values[0] = IsFiniteFloat(val) ? val : 0.0f;
                w.data_len = sizeof(float);
                break;
            }
        }
        *out = w;
        return true;
    }

    void LogSubHalSampleLocked(RuntimeSensor *rt, const struct dijun_sensor_event_wire &w) noexcept
    {
        if (rt == nullptr) {
            return;
        }
        if (!rt->first_event_logged) {
            rt->first_event_logged = true;
            BridgeDiagLog("subhal-first id=%d h=%d len=%u v=(%.4f,%.4f,%.4f,%.4f)",
                          w.sensor_id, rt->subhal_handle, w.data_len,
                          w.values[0], w.values[1], w.values[2], w.values[3]);
        }
        if (w.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
            !rt->als_nonzero_logged && IsFiniteFloat(w.values[0]) && w.values[0] >= 0.01f) {
            rt->als_nonzero_logged = true;
            BridgeDiagLog("subhal-als-nonzero lux=%.4f cct=%.1f conf=%.1f",
                          w.values[0], w.values[1], w.values[2]);
        }
        if (w.sensor_id == DIJUN_OHOS_SENSOR_BAROMETER &&
            !rt->baro_valid_logged && w.values[0] >= 200.0f && w.values[0] <= 1200.0f) {
            rt->baro_valid_logged = true;
            BridgeDiagLog("subhal-baro-valid hpa=%.3f alt_m=%.1f temp_c=%.1f",
                          w.values[0], ComputeIsaAltitudeMeters(w.values[0]), w.values[1]);
        }
    }

    void InitCatalog() noexcept
    {
        const bool mock_flag = (cfg_.requested_backend == 1);
        auto set_s = [&](size_t idx, const char *nm, const char *vnd, const char *fw, const char *hw,
                         int32_t id, float range, float acc, float pwr, int64_t min_d, int64_t max_d, uint32_t fifo) {
            if (idx >= kSensorCount) {
                return;
            }
            RuntimeSensor &r = sensors_[idx];
            std::memset(&r, 0, sizeof(r));
            CopyStr(r.meta.sensor_name, sizeof(r.meta.sensor_name), nm);
            CopyStr(r.meta.vendor_name, sizeof(r.meta.vendor_name), vnd);
            CopyStr(r.meta.firmware_ver, sizeof(r.meta.firmware_ver), fw);
            CopyStr(r.meta.hardware_ver, sizeof(r.meta.hardware_ver), hw);
            r.meta.sensor_type_id = id;
            r.meta.sensor_id = id;
            r.meta.max_range = range;
            r.meta.accuracy = acc;
            r.meta.power = pwr;
            r.meta.min_delay_ns = min_d;
            r.meta.max_delay_ns = max_d;
            r.meta.fifo_max_events = fifo;
            r.meta.is_mock = mock_flag ? 1U : 0U;
            r.enabled = false;
            r.has_subhal = false;
            r.alias_uses_rotv = false;
            r.derived_from_rotv = false;
            r.derived_from_accmag = false;
            r.first_event_logged = false;
            r.als_nonzero_logged = false;
            r.subhal_handle = -1;
            r.android_type = 0;
            r.subhal_flags = 0U;
            r.sampling_ns = (min_d > 0) ? min_d : 20000000LL;
            r.report_ns = 0LL;
            r.mode = DIJUN_SENSOR_MODE_REALTIME;
            r.option = 0U;
            r.next_due_mono_ns = 0LL;
            r.emitted_count = 0ULL;
        };

        set_s(0,  "LSM6DSV320X Accelerometer", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_ACCELEROMETER, 156.9064f, 0.004788f, 0.19f, 2500000LL, 200000000LL, 4096U);
        set_s(1,  "LSM6DSV320X Gyroscope", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_GYROSCOPE, 34.906585f, 0.001222f, 0.65f, 2500000LL, 200000000LL, 4096U);
        set_s(2,  "TCS3720 Ambient Light Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-ALS",
              DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 65535.0f, 0.1f, 0.12f, 10000000LL, 1000000000LL, 0U);
        set_s(3,  "ict1531x Magnetometer", "TDK", "1.0.2", "O1-ICT1531X",
              DIJUN_OHOS_SENSOR_MAGNETIC_FIELD, 3000.0f, 0.15f, 0.25f, 20000000LL, 200000000LL, 512U);
        set_s(4,  "SPL07 Barometer", "Goertek", "1.0.1", "O1-SPL07",
              DIJUN_OHOS_SENSOR_BAROMETER, 1100.0f, 0.001f, 0.05f, 40000000LL, 1000000000LL, 256U);
        set_s(5,  "TCS3720 Proximity Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-PROX",
              DIJUN_OHOS_SENSOR_PROXIMITY, 5.0f, 5.0f, 0.15f, 100000000LL, 1000000000LL, 0U);
        set_s(6,  "TCS3720 Color Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-CCT",
              DIJUN_OHOS_SENSOR_COLOR, 65535.0f, 1.0f, 0.12f, 100000000LL, 1000000000LL, 0U);
        set_s(7,  "XRING SAR Sensor", "XRING-SensorHub", "4.0.5", "O1-SHUB-SAR",
              DIJUN_OHOS_SENSOR_SAR, 5.0f, 1.0f, 0.05f, 0LL, 0LL, 0U);
        set_s(8,  "XRING Orientation", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_ORIENTATION, 360.0f, 0.01f, 0.90f, 5000000LL, 200000000LL, 256U);
        set_s(9,  "XRING Gravity", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_GRAVITY, 19.6133f, 0.004788f, 0.45f, 5000000LL, 200000000LL, 256U);
        set_s(10, "XRING Linear Acceleration", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION, 156.9064f, 0.004788f, 0.45f, 5000000LL, 200000000LL, 256U);
        set_s(11, "XRING Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_ROTATION_VECTOR, 1.0f, 0.001f, 0.90f, 5000000LL, 200000000LL, 256U);
        set_s(12, "ict1531x Uncalibrated Magnetometer", "TDK", "1.0.2", "O1-ICT1531X",
              DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED, 3000.0f, 0.15f, 0.25f, 20000000LL, 200000000LL, 512U);
        set_s(13, "XRING Game Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR, 1.0f, 0.001f, 0.70f, 5000000LL, 200000000LL, 256U);
        set_s(14, "LSM6DSV320X Uncalibrated Gyroscope", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED, 34.906585f, 0.001222f, 0.65f, 2500000LL, 200000000LL, 4096U);
        set_s(15, "XRING Significant Motion", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION, 1.0f, 1.0f, 0.03f, 0LL, 0LL, 0U);
        set_s(16, "XRING Step Detector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION, 1.0f, 1.0f, 0.03f, 0LL, 0LL, 0U);
        set_s(17, "XRING Step Counter", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_PEDOMETER, 4294967296.0f, 1.0f, 0.03f, 0LL, 0LL, 0U);
        set_s(18, "XRING Geomagnetic Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR, 1.0f, 0.001f, 0.45f, 10000000LL, 200000000LL, 256U);
        set_s(19, "XRING Device Orientation", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
              DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION, 3.0f, 1.0f, 0.05f, 0LL, 0LL, 0U);
        set_s(20, "LSM6DSV320X Uncalibrated Accelerometer", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
              DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED, 156.9064f, 0.004788f, 0.19f, 2500000LL, 200000000LL, 4096U);
    }

    static bool IsForkPreflightForcedEnv() noexcept
    {
        const char *env = ::getenv("DIJUN_SENSOR_FORCE_FORK_PREFLIGHT");
        return env != nullptr && env[0] == '1';
    }

    static bool IsExitOnEmptySubHalEnabledEnv(bool default_val) noexcept
    {
        const char *env = ::getenv("DIJUN_SENSOR_EXIT_ON_EMPTY");
        if (env != nullptr && env[0] != '\0') {
            return env[0] != '0';
        }
        return default_val;
    }

    static int ResolvePreflightWaitMsEnv(uint32_t timeout_streak) noexcept
    {
        const char *env = ::getenv("DIJUN_SENSOR_PREFLIGHT_WAIT_MS");
        if (env != nullptr && env[0] != '\0') {
            long v = ::strtol(env, nullptr, 10);
            if (v >= 100L && v <= 65000L) {
                return static_cast<int>(v);
            }
        }
        /* XRING xr_sensor_hal.so SensorsHal::initConnect enumerates ~30 sensor factories;
         * 8..12 foldable/dual-screen channels time out at 1000ms each in getSensorInfo(),
         * requiring ~8..14s normal startup. On Boot 1 cold-boot contention (calib_runner rc=124),
         * allow extra headroom on timeout retries (37000ms > 35s child alarm) so SensorHub
         * finishes enumerating cleanly instead of perpetually deferring with wst=0xe. */
        return (timeout_streak > 0U) ? 37000 : 26000;
    }

    static unsigned ResolvePreflightChildAlarmSec(uint32_t timeout_streak) noexcept
    {
        const char *env_sec = ::getenv("DIJUN_SENSOR_PROBE_TIMEOUT_SEC");
        if (env_sec != nullptr && env_sec[0] != '\0') {
            long sv = ::strtol(env_sec, nullptr, 10);
            if (sv >= 1L && sv <= 60L) {
                return static_cast<unsigned>(sv);
            }
        }
        return (timeout_streak > 0U) ? 35U : 25U;
    }

    bool PreflightSubHalViaExec() noexcept
    {
        const char *probe_exe = ::getenv("DIJUN_SENSOR_PROBE_EXE_PATH");
        if (probe_exe == nullptr || probe_exe[0] == '\0') {
            probe_exe = "/proc/self/exe";
        }
        if (::access(probe_exe, X_OK) != 0) {
            probe_exe = "/vendor/bin/dijun_sensor_bridge";
            if (::access(probe_exe, X_OK) != 0) {
                return true; /* fallback to direct load if self-exe unreadable in synthetic sandbox */
            }
        }

        const uint32_t tmo_streak = subhal_preflight_timeout_streak_.load(std::memory_order_relaxed);
        const unsigned child_sec = ResolvePreflightChildAlarmSec(tmo_streak);
        char child_sec_buf[16];
        std::snprintf(child_sec_buf, sizeof(child_sec_buf), "%u", child_sec);

        char *const pargv[] = {
            const_cast<char *>("dijun_sensor_bridge"),
            const_cast<char *>("--probe-subhal-only"),
            const_cast<char *>("--subhal-path"),
            const_cast<char *>(cfg_.subhal_path),
            const_cast<char *>("--probe-timeout-sec"),
            child_sec_buf,
            nullptr
        };

        pid_t cpid = ::fork();
        if (cpid < 0) {
            BridgeDiagLog("subhal-preflight fork errno=%d", errno);
            return false;
        }
        if (cpid == 0) {
            /* Strictly async-signal-safe calls between fork() and execve() (TSan-clean) */
            (void)::setpgid(0, 0);
            ::execve(probe_exe, pargv, environ);
            ::_exit(127);
        }
        (void)::setpgid(cpid, cpid);

        int wst = 0;
        bool reaped = false;
        const int max_wait_ms = ResolvePreflightWaitMsEnv(tmo_streak);
        const int max_ticks = (max_wait_ms + 14) / 15;
        for (int tick = 0; tick < max_ticks; ++tick) {
            if (IsStopping()) {
                break;
            }
            pid_t w = ::waitpid(cpid, &wst, WNOHANG);
            if (w == cpid) {
                reaped = true;
                break;
            }
            if (w < 0 && errno != EINTR) {
                break;
            }
            struct timespec ts { 0, 15000000L };
            (void)::nanosleep(&ts, nullptr);
        }
        if (!reaped) {
            (void)::kill(-cpid, SIGKILL);
            (void)::kill(cpid, SIGKILL);
            while (::waitpid(cpid, &wst, 0) < 0 && errno == EINTR) {}
        }
        (void)::kill(-cpid, SIGKILL);

        if (WIFEXITED(wst) && WEXITSTATUS(wst) == 0) {
            subhal_preflight_timeout_streak_.store(0U, std::memory_order_relaxed);
            return true;
        }
        const bool timed_out = (!IsStopping()) &&
                               ((!reaped) || (WIFSIGNALED(wst) && WTERMSIG(wst) == SIGALRM));
        if (timed_out) {
            subhal_preflight_timeout_streak_.fetch_add(1U, std::memory_order_relaxed);
        } else {
            subhal_preflight_timeout_streak_.store(0U, std::memory_order_relaxed);
        }
        BridgeDiagLog("subhal-preflight defer wst=0x%x attempts=%u tmo_streak=%u wait_ms=%d child_sec=%u (parent clean)",
                      wst, subhal_reprobe_attempts_.load(std::memory_order_relaxed),
                      subhal_preflight_timeout_streak_.load(std::memory_order_relaxed),
                      max_wait_ms, child_sec);
        return false;
    }

    static bool CheckShubModuleInitStateLive(const char *env_key, const char *default_path,
                                             const char *mod_label) noexcept
    {
        const char *p = (env_key != nullptr) ? ::getenv(env_key) : nullptr;
        if (p == nullptr || p[0] == '\0') {
            p = default_path;
        }
        int fd = ::open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            /* Fail-open when sysfs initstate is absent or restricted in sandbox/host tests. */
            return true;
        }
        char buf[32] {};
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (n <= 0) {
            return true;
        }
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
            buf[--n] = '\0';
        }
        if (std::strcmp(buf, "live") != 0) {
            BridgeDiagLog("subhal skip: shub module %s initstate=%s",
                          mod_label, buf[0] ? buf : "empty");
            return false;
        }
        return true;
    }

    static bool CheckSubHalDevNodesAccessible() noexcept
    {
        const char *ar_path = ::getenv("DIJUN_SENSOR_APP_ROUTER_DEV");
        if (ar_path == nullptr || ar_path[0] == '\0') {
            ar_path = "/dev/app_router_hal";
        }
        const char *dc_path = ::getenv("DIJUN_SENSOR_DIRECT_CH_DEV");
        if (dc_path == nullptr || dc_path[0] == '\0') {
            dc_path = "/dev/direct_channel";
        }
        int rfd = ::open(ar_path, O_RDWR | O_CLOEXEC);
        if (rfd < 0) {
            BridgeDiagLog("subhal skip: open(%s) errno=%d", ar_path, errno);
            return false;
        }
        ::close(rfd);
        /* shub_direct_channel.ko::direct_channel_open_lock is side-effect-free (only sets private_data=NULL)
         * and open() checks both node presence and BPF_CGROUP_DEVICE permission before a 35s probe. */
        int dfd = ::open(dc_path, O_RDWR | O_CLOEXEC);
        if (dfd < 0) {
            BridgeDiagLog("subhal skip: open(%s) errno=%d", dc_path, errno);
            return false;
        }
        ::close(dfd);
        /* Verify SHUB handshake modules are live (e.g. skip 35s hang if shub_app_router is stuck in coming). */
        if (!CheckShubModuleInitStateLive("DIJUN_SENSOR_SHUB_BOOT_INITSTATE",
                                          "/sys/module/shub_boot/initstate", "shub_boot")) {
            return false;
        }
        if (!CheckShubModuleInitStateLive("DIJUN_SENSOR_SHUB_ROUTER_INITSTATE",
                                          "/sys/module/shub_app_router/initstate", "shub_app_router")) {
            return false;
        }
        return true;
    }

    bool TryLoadXringSubHal() noexcept
    {
        const bool is_default_hal = (std::strcmp(cfg_.subhal_path, kDefaultSubHalPath) == 0);
        const bool dev_check_env = (::getenv("DIJUN_SENSOR_DIRECT_CH_DEV") != nullptr ||
                                    ::getenv("DIJUN_SENSOR_APP_ROUTER_DEV") != nullptr ||
                                    ::getenv("DIJUN_SENSOR_SHUB_BOOT_INITSTATE") != nullptr ||
                                    ::getenv("DIJUN_SENSOR_SHUB_ROUTER_INITSTATE") != nullptr);
        if (is_default_hal) {
#if defined(DIJUN_HOST_TEST)
            return false;
#else
            if (!CheckSubHalDevNodesAccessible()) {
                return false;
            }
#endif
        } else if (dev_check_env) {
            if (!CheckSubHalDevNodesAccessible()) {
                return false;
            }
        }

        /* W49C (FINDING-W49B-LIVE-01): xr_sensor_hal.so constructs a static singleton in
         * sensorsHalGetSubHal_2_1() that queries SensorHub ONLY once inside its constructor.
         * Probe in an isolated fork+exec child BEFORE dlopen(..., RTLD_NODELETE) in parent so
         * an unready 0-sensor response dies with the child and never poisons parent memory! */
        if (!in_probe_child_ && subhal_dl_ == nullptr &&
            (is_default_hal || IsForkPreflightForcedEnv())) {
            if (!PreflightSubHalViaExec()) {
                return false;
            }
        }

        void *dl = ::dlopen(cfg_.subhal_path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
        if (dl == nullptr) {
            BridgeDiagLog("subhal dlopen failed: %s", cfg_.subhal_path);
            return false;
        }
        void *sym = ::dlsym(dl, "sensorsHalGetSubHal_2_1");
        if (sym == nullptr) {
            ::dlclose(dl);
            return false;
        }

        uint32_t subhal_ver = 0U;
        auto get_subhal = reinterpret_cast<FnGetSubHal21>(sym);
        void *iface = get_subhal(&subhal_ver);
        if (iface == nullptr || (subhal_ver & kSubHal21VersionMajorMask) != kSubHal21ExpectedMajor) {
            ::dlclose(dl);
            return false;
        }

        void **vt = *reinterpret_cast<void ***>(iface);
        if (vt == nullptr || vt[kSlotInitialize] == nullptr || vt[kSlotGetSensorsList21] == nullptr) {
            ::dlclose(dl);
            return false;
        }

        BridgeCallbackObject *cb_obj = CreateCallbackObject();
        if (cb_obj == nullptr) {
            ::dlclose(dl);
            return false;
        }

        subhal_dl_ = dl;
        subhal_fn_ = sym;
        subhal_iface_ = iface;
        cb_obj_ = cb_obj;

        void *cb_raw_ptr = static_cast<void *>(cb_obj);
        auto init_fn = reinterpret_cast<FnSubHalInitialize>(vt[kSlotInitialize]);
        HidlReturnResult init_ret = init_fn(iface, &cb_raw_ptr);
        if (init_ret.val != 0) {
            TeardownSubHal();
            return false;
        }

        std::vector<SensorInfo2_1Abi> listed;
        std::vector<char> str_arena;
        HidlSensorListCallable callable {g_callable_vtable, &listed, &str_arena};
        Libcxx1FuncSensorList fn_arg {};
        fn_arg.f_ptr = &callable;

        auto list_fn = reinterpret_cast<FnSubHalGetSensorsList>(vt[kSlotGetSensorsList21]);
        (void)list_fn(iface, fn_arg);

        size_t mapped_count = 0U;
        {
            std::lock_guard<std::mutex> lk(mu_);
            mapped_count = ApplyEnumeratedSubHalListLocked(listed, str_arena);
        }

        BridgeDiagLog("subhal-%s total_listed=%zu mapped=%zu als_fallback=%d",
                      in_probe_child_ ? "preflight-child" : "ready",
                      listed.size(), mapped_count, als_aux_.fallback_enabled ? 1 : 0);
        if (mapped_count == 0U) {
            TeardownSubHal();
            if (!in_probe_child_ && IsExitOnEmptySubHalEnabledEnv(is_default_hal)) {
                BridgeDiagLog("subhal-empty-guard exiting after RTLD_NODELETE mapped=0 so supervisor respawns clean process");
                g_sig_stop.store(true, std::memory_order_release);
            }
            return false;
        }
        return true;
    }

    size_t ApplyEnumeratedSubHalListLocked(const std::vector<SensorInfo2_1Abi> &listed,
                                           const std::vector<char> &str_arena) noexcept
    {
        size_t mapped_count = 0U;
        const bool prev_prox_init = als_aux_.prox_initialized;
        const bool prev_prox_near = als_aux_.prox_near;
        als_aux_ = AlsAuxHandles{};
        als_aux_.fallback_enabled = IsAuxAlsFallbackEnabledEnv();
        als_aux_.prox_initialized = prev_prox_init;
        als_aux_.prox_near = prev_prox_near;
        const uint32_t prev_flk_seq = flicker_.write_seq;
        flicker_ = FlickerSubState{};
        flicker_.write_seq = prev_flk_seq;
        pickup_ = ShubPickupSubState{};
        fusion_.has_rotv = false;
        for (const auto &info : listed) {
                const char *nm = str_arena.data() + reinterpret_cast<uintptr_t>(info.name.mBuffer);
                const char *vn = str_arena.data() + reinterpret_cast<uintptr_t>(info.vendor.mBuffer);
                const char *ts = str_arena.data() + reinterpret_cast<uintptr_t>(info.typeAsString.mBuffer);

                /* Enumerate SHUB hardware Wakeup pickup candidates and select highest priority match */
                const int32_t pickup_score = ScoreShubPickupCandidate(info.type, ts, nm, info.flags);
                if (pickup_score > 0 || IsShubPickupDiagCatalogCandidate(info.type, ts, nm)) {
                    BridgeDiagLog("shub-pickup-catalog atype=%d h=%d wakeup=%u flags=0x%x score=%d min_us=%d ts=%.40s name=%.40s",
                                  info.type, info.sensorHandle, ((info.flags & 1U) != 0U) ? 1U : 0U,
                                  info.flags, pickup_score, info.minDelay, ts, nm);
                }
                if (pickup_score > pickup_.priority) {
                    pickup_.available = true;
                    pickup_.handle = info.sensorHandle;
                    pickup_.android_type = info.type;
                    pickup_.flags = info.flags;
                    pickup_.priority = pickup_score;
                    pickup_.min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : 0LL;
                    pickup_.max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 0LL;
                    CopyStr(pickup_.name, sizeof(pickup_.name), nm);
                    CopyStr(pickup_.type_as_str, sizeof(pickup_.type_as_str), ts);
                }

                /* Track auxiliary TCS3720 / XRING optical channels for ALS fusion (prefer Non-wakeup handle) */
                AlsAuxChannel *aux_ch = FindAuxChannelByTypeLocked(info.type);
                if (aux_ch != nullptr) {
                    const bool new_wakeup = (info.flags & 1U) != 0U;
                    const bool cur_wakeup = (aux_ch->flags & 1U) != 0U;
                    const bool should_take = (aux_ch->handle < 0) || (cur_wakeup && !new_wakeup);
                    if (should_take) {
                        aux_ch->handle = info.sensorHandle;
                        aux_ch->flags = info.flags;
                        aux_ch->min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : kAlsAuxMinEmitNs;
                        aux_ch->max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 1000000000LL;
                    }
                    BridgeDiagLog("aux-als %s h=%d wakeup=%u picked_h=%d maxRange=%.2f minDelay_us=%d name=%.40s",
                                  aux_ch->label, info.sensorHandle, new_wakeup ? 1U : 0U, aux_ch->handle,
                                  info.maxRange, info.minDelay, nm);
                } else if (info.type == kXrTypeCct) {
                    als_aux_.cct_handle = info.sensorHandle;
                } else if (info.type == kXrTypeFlicker ||
                           (ts != nullptr && std::strcmp(ts, "xiaomi.sensor.flicker") == 0)) {
                    const bool new_wakeup = (info.flags & 1U) != 0U;
                    const bool cur_wakeup = (flicker_.flicker_flags & 1U) != 0U;
                    const bool should_take = (flicker_.flicker_handle < 0) || (cur_wakeup && !new_wakeup);
                    if (should_take) {
                        flicker_.flicker_handle = info.sensorHandle;
                        flicker_.flicker_flags = info.flags;
                        flicker_.flicker_min_delay_ns =
                            (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : kFlickerBatchDelayNs;
                        flicker_.flicker_max_delay_ns =
                            (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 1000000000LL;
                    }
                    BridgeDiagLog("flicker-subhal type=%d h=%d wakeup=%u picked_h=%d minDelay_us=%d name=%.40s",
                                  info.type, info.sensorHandle, new_wakeup ? 1U : 0U,
                                  flicker_.flicker_handle, info.minDelay, nm);
                } else if (info.type == kXrTypeBackCct || info.type == kXrTypeBackCctStrm) {
                    const bool new_wakeup = (info.flags & 1U) != 0U;
                    const bool cur_wakeup = (flicker_.back_cct_flags & 1U) != 0U;
                    const bool prefer_type = (flicker_.back_cct_type != kXrTypeBackCct &&
                                              info.type == kXrTypeBackCct);
                    const bool should_take = (flicker_.back_cct_handle < 0) ||
                                             (cur_wakeup && !new_wakeup) ||
                                             (cur_wakeup == new_wakeup && prefer_type);
                    if (should_take) {
                        flicker_.back_cct_handle = info.sensorHandle;
                        flicker_.back_cct_type = info.type;
                        flicker_.back_cct_flags = info.flags;
                        flicker_.back_cct_min_delay_ns =
                            (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : kFlickerBatchDelayNs;
                        flicker_.back_cct_max_delay_ns =
                            (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 1000000000LL;
                    }
                    BridgeDiagLog("back-cct-subhal type=%d h=%d wakeup=%u picked_h=%d minDelay_us=%d name=%.40s",
                                  info.type, info.sensorHandle, new_wakeup ? 1U : 0U,
                                  flicker_.back_cct_handle, info.minDelay, nm);
                }

                int32_t ohos_id = MapAndroidTypeToOhosId(info.type, ts, nm);
                if (ohos_id < 0) {
                    continue;
                }
                /* SENS-BUG-04: Never let a rear/back light channel claim primary front AMBIENT_LIGHT(5) */
                if (ohos_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                    (ContainsAsciiNoCase(nm, "back") || ContainsAsciiNoCase(nm, "rear") ||
                     ContainsAsciiNoCase(ts, "back") || ContainsAsciiNoCase(ts, "rear"))) {
                    AlsAuxChannel &bk = als_aux_.channels[kAuxSlotBackLight];
                    if (bk.handle < 0) {
                        bk.handle = info.sensorHandle;
                        bk.flags = info.flags;
                        bk.min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : kAlsAuxMinEmitNs;
                        bk.max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 1000000000LL;
                    }
                    continue;
                }
                RuntimeSensor *rt = FindSensorLocked(ohos_id);
                if (rt == nullptr) {
                    continue;
                }
                const bool new_is_wakeup = (info.flags & 1U) != 0U;
                const bool cur_is_wakeup = (rt->subhal_flags & 1U) != 0U;
                if (rt->has_subhal) {
                    if (ohos_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                        /* Prefer standard Android TYPE_PROXIMITY(8) WAKE_UP handle over custom handles */
                        if (rt->android_type == 8 && info.type != 8) {
                            continue;
                        }
                        if (rt->android_type == info.type && cur_is_wakeup && !new_is_wakeup) {
                            continue;
                        }
                    } else if (!cur_is_wakeup && new_is_wakeup) {
                        continue; /* prefer non-wakeup primary sensor handle */
                    }
                } else {
                    ++mapped_count;
                }

                rt->has_subhal = true;
                rt->alias_uses_rotv = false;
                rt->derived_from_rotv = false;
                rt->derived_from_accmag = false;
                rt->subhal_handle = info.sensorHandle;
                rt->android_type = info.type;
                rt->subhal_flags = info.flags;
                CopyStr(rt->meta.sensor_name, sizeof(rt->meta.sensor_name), nm);
                CopyStr(rt->meta.vendor_name, sizeof(rt->meta.vendor_name), vn);
                if (ohos_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                    BridgeDiagLog("prox-catalog h=%d wakeup=%u maxRange=%.2f name=%.40s",
                                  info.sensorHandle, new_is_wakeup ? 1U : 0U, info.maxRange, nm);
                }

                float eff_range = info.maxRange;
                if (ohos_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                    (!IsFiniteFloat(eff_range) || eff_range <= 1000.0f)) {
                    BridgeDiagLog("als max_range_raw=%.2f -> reported=65535.00 (prevent truncation)",
                                  info.maxRange);
                    eff_range = 65535.0f;
                }
                rt->meta.max_range = eff_range;
                rt->meta.accuracy = info.resolution;
                rt->meta.power = info.power;
                rt->meta.min_delay_ns = (info.minDelay > 0) ? (static_cast<int64_t>(info.minDelay) * 1000LL) : 0LL;
                rt->meta.max_delay_ns = (info.maxDelay > 0) ? (static_cast<int64_t>(info.maxDelay) * 1000LL) : 0LL;
                rt->meta.fifo_max_events = info.fifoMaxEventCount;
                rt->meta.is_mock = 0U;
                BridgeDiagLog("subhal-map ohos=%d <= atype=%d h=%d range=%.2f min_ns=%lld name=%.40s",
                              ohos_id, info.type, info.sensorHandle, eff_range,
                              static_cast<long long>(rt->meta.min_delay_ns), nm);
            }

            /* Alias GEOMAGNETIC_ROTATION_VECTOR(277) onto Rotv(259) if SubHAL did not expose type 20 */
            RuntimeSensor *gm = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
            RuntimeSensor *rv = FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
            if (gm != nullptr && !gm->has_subhal && rv != nullptr && rv->has_subhal) {
                gm->alias_uses_rotv = true;
                gm->subhal_handle = rv->subhal_handle;
                gm->android_type = rv->android_type;
                gm->meta.min_delay_ns = rv->meta.min_delay_ns;
                gm->meta.max_delay_ns = rv->meta.max_delay_ns;
                gm->meta.is_mock = 0U;
                BridgeDiagLog("subhal-alias ohos=277 -> Rotv(ohos=259 h=%d)", rv->subhal_handle);
            }

            /* SENS-BUG-01: Derive ORIENTATION(256) from ROTATION_VECTOR(259) or ACCEL(1)+MAG(6)
             * when OS4 xr_sensor_hal.so omits deprecated Android type 3 */
            RuntimeSensor *ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
            RuntimeSensor *acc = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
            RuntimeSensor *mag = FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD);
            if (ori != nullptr && !ori->has_subhal) {
                if (rv != nullptr && rv->has_subhal) {
                    ori->derived_from_rotv = true;
                    ori->meta.min_delay_ns = rv->meta.min_delay_ns > 0 ? rv->meta.min_delay_ns : 5000000LL;
                    ori->meta.max_delay_ns = rv->meta.max_delay_ns > 0 ? rv->meta.max_delay_ns : 200000000LL;
                    ori->meta.is_mock = 0U;
                    BridgeDiagLog("subhal-derive ohos=256 <= Rotv(ohos=259 h=%d)", rv->subhal_handle);
                } else if (acc != nullptr && acc->has_subhal && mag != nullptr && mag->has_subhal) {
                    ori->derived_from_accmag = true;
                    ori->meta.min_delay_ns = mag->meta.min_delay_ns > 0 ? mag->meta.min_delay_ns : 20000000LL;
                    ori->meta.max_delay_ns = mag->meta.max_delay_ns > 0 ? mag->meta.max_delay_ns : 200000000LL;
                    ori->meta.is_mock = 0U;
                    BridgeDiagLog("subhal-derive ohos=256 <= Accel(h=%d)+Mag(h=%d)",
                                  acc->subhal_handle, mag->subhal_handle);
                }
            }
            BridgeDiagLog("shub-pickup-catalog selected=%d atype=%d h=%d wakeup=%u flags=0x%x score=%d name=%.40s total_listed=%zu",
                          pickup_.available ? 1 : 0, pickup_.android_type, pickup_.handle,
                          ((pickup_.flags & 1U) != 0U) ? 1U : 0U, pickup_.flags, pickup_.priority,
                          pickup_.available ? pickup_.name : "none", listed.size());
        return mapped_count;
    }

    static constexpr int64_t kNativeFusionStallNs = 250000000LL; /* 250ms silent native -> real IMU Mahony takeover */
    static constexpr int64_t kNativeFusionAliveNs = 500000000LL; /* 500ms recent native frame suppresses duplicate sw frame */

    void UpdateMahonyFromAccelLocked(const float avec[3], int64_t sample_ts) noexcept
    {
        if (!fusion_.mahony6_init) {
            if (InitQuaternionFromAccelOnly(avec, fusion_.q6)) {
                fusion_.mahony6_init = true;
            }
        }
        if (!fusion_.mahony9_init) {
            if (fusion_.has_mag) {
                (void)InitQuaternionFromAccelMag(avec, fusion_.last_mag, fusion_.q9);
                fusion_.mahony9_mag_aligned = true;
            } else {
                (void)InitQuaternionFromAccelOnly(avec, fusion_.q9);
            }
            fusion_.mahony9_init = true;
        }
        /* When Gyro is absent or slower than 150ms, still step tilt/compass attitude from Accel(+Mag) */
        const bool gyro_fresh = fusion_.has_gyro && fusion_.mahony_last_ts_ns > 0LL &&
                                (sample_ts - fusion_.mahony_last_ts_ns) < 150000000LL;
        if (!gyro_fresh) {
            const float zero_gyro[3] {0.0f, 0.0f, 0.0f};
            StepMahonyFilter(fusion_.q6, fusion_.err_int6, zero_gyro, avec, nullptr, 0.02f, 4.0f, 0.0f, 0.0f);
            if (fusion_.has_mag) {
                StepMahonyFilter(fusion_.q9, fusion_.err_int9, zero_gyro, avec, fusion_.last_mag, 0.02f, 4.0f, 3.0f, 0.0f);
                fusion_.mahony9_mag_aligned = true;
            } else {
                std::memcpy(fusion_.q9, fusion_.q6, sizeof(fusion_.q9));
            }
        }
    }

    void UpdateMahonyFromMagLocked(const float mvec[3]) noexcept
    {
        if (fusion_.has_acc && !fusion_.mahony9_mag_aligned) {
            if (InitQuaternionFromAccelMag(fusion_.last_acc, mvec, fusion_.q9)) {
                fusion_.mahony9_init = true;
                fusion_.mahony9_mag_aligned = true;
            }
        }
    }

    void UpdateMahonyFromGyroLocked(const float gvec[3], int64_t sample_ts, int64_t mono_now) noexcept
    {
        if (!fusion_.has_acc) {
            /* Strict Fail-Closed: do not integrate blind attitude before at least 1 real Accel frame */
            fusion_.mahony_last_ts_ns = sample_ts;
            return;
        }
        if (!fusion_.mahony6_init) {
            (void)InitQuaternionFromAccelOnly(fusion_.last_acc, fusion_.q6);
            fusion_.mahony6_init = true;
        }
        if (!fusion_.mahony9_init) {
            if (fusion_.has_mag) {
                (void)InitQuaternionFromAccelMag(fusion_.last_acc, fusion_.last_mag, fusion_.q9);
                fusion_.mahony9_mag_aligned = true;
            } else {
                std::memcpy(fusion_.q9, fusion_.q6, sizeof(fusion_.q9));
            }
            fusion_.mahony9_init = true;
        }
        float dt_sec = 0.01f;
        if (fusion_.mahony_last_ts_ns > 0LL && sample_ts > fusion_.mahony_last_ts_ns) {
            dt_sec = static_cast<float>(sample_ts - fusion_.mahony_last_ts_ns) * 1e-9f;
            if (dt_sec > 0.25f) {
                dt_sec = 0.02f;
            }
        }
        fusion_.mahony_last_ts_ns = sample_ts;
        const bool acc_fresh = (mono_now - fusion_.last_acc_mono_ns) <= 500000000LL;
        const bool mag_fresh = fusion_.has_mag && ((mono_now - fusion_.last_mag_mono_ns) <= 1000000000LL);
        const float *acc_ptr = acc_fresh ? fusion_.last_acc : nullptr;
        const float *mag_ptr = mag_fresh ? fusion_.last_mag : nullptr;
        StepMahonyFilter(fusion_.q6, fusion_.err_int6, gvec, acc_ptr, nullptr, dt_sec, 2.2f, 0.0f, 0.02f);
        StepMahonyFilter(fusion_.q9, fusion_.err_int9, gvec, acc_ptr, mag_ptr, dt_sec, 2.2f, 1.8f, 0.02f);
    }

    bool SensorNeedsSoftwareFusionLocked(const RuntimeSensor *s, int64_t last_native_mono_ns, int64_t mono_now) const noexcept
    {
        if (s == nullptr || !s->enabled) {
            return false;
        }
        if (!s->has_subhal && !s->alias_uses_rotv) {
            return true;
        }
        if (last_native_mono_ns > 0LL && (mono_now - last_native_mono_ns) <= kNativeFusionAliveNs) {
            return false;
        }
        /* Native virtual fusion handle exists in catalog, check if stalled >= 250ms since enable */
        if (s->next_due_mono_ns > 0LL && (mono_now - s->next_due_mono_ns) >= kNativeFusionStallNs) {
            return true;
        }
        return false;
    }

    bool NeedsSoftwareImuTriggerLocked(int32_t trigger_sid, int64_t mono_now) noexcept
    {
        if (trigger_sid != DIJUN_OHOS_SENSOR_ROTATION_VECTOR &&
            trigger_sid != DIJUN_OHOS_SENSOR_ACCELEROMETER &&
            trigger_sid != DIJUN_OHOS_SENSOR_GYROSCOPE &&
            trigger_sid != DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) {
            return false;
        }
        const RuntimeSensor *ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
        const RuntimeSensor *rv = FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
        const RuntimeSensor *grv = FindSensorLocked(DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR);
        const RuntimeSensor *gmrv = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
        const RuntimeSensor *grav = FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        const RuntimeSensor *lacc = FindSensorLocked(DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION);
        const RuntimeSensor *gyr_u = FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED);
        const RuntimeSensor *mag_u = FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED);
        const RuntimeSensor *acc_u = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED);

        if (ori != nullptr && ori->enabled && !ori->has_subhal) return true;
        if (SensorNeedsSoftwareFusionLocked(rv, fusion_.last_native_rotv_mono_ns, mono_now)) return true;
        if (SensorNeedsSoftwareFusionLocked(grv, fusion_.last_native_gamerotv_mono_ns, mono_now)) return true;
        if (SensorNeedsSoftwareFusionLocked(gmrv, fusion_.last_native_rotv_mono_ns, mono_now)) return true;
        if (SensorNeedsSoftwareFusionLocked(grav, fusion_.last_native_grav_mono_ns, mono_now)) return true;
        if (SensorNeedsSoftwareFusionLocked(lacc, fusion_.last_native_linacc_mono_ns, mono_now)) return true;
        if (trigger_sid == DIJUN_OHOS_SENSOR_GYROSCOPE && gyr_u != nullptr && gyr_u->enabled && !gyr_u->has_subhal) return true;
        if (trigger_sid == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD && mag_u != nullptr && mag_u->enabled && !mag_u->has_subhal) return true;
        if (trigger_sid == DIJUN_OHOS_SENSOR_ACCELEROMETER && acc_u != nullptr && acc_u->enabled && !acc_u->has_subhal) return true;
        return false;
    }

    static bool RateGateAllowLocked(RuntimeSensor *s, int64_t mono_now) noexcept
    {
        if (s == nullptr || !s->enabled) {
            return false;
        }
        if (s->sampling_ns > 0LL && s->last_client_emit_mono_ns > 0LL) {
            const int64_t min_gap = (s->sampling_ns * 85LL) / 100LL;
            if ((mono_now - s->last_client_emit_mono_ns) < min_gap) {
                return false;
            }
        }
        s->last_client_emit_mono_ns = mono_now;
        return true;
    }

    void AppendSoftwareDerivedEventsLocked(int32_t trigger_sid, int64_t sample_ts, int64_t mono_now,
                                           std::vector<struct dijun_sensor_event_wire> *out_frames) noexcept
    {
        if (out_frames == nullptr) {
            return;
        }

        /* 1. Uncalibrated fallback from real calibrated hardware + estimated bias when SubHAL omits 14/16/35 */
        if (trigger_sid == DIJUN_OHOS_SENSOR_GYROSCOPE && fusion_.has_gyro) {
            RuntimeSensor *gyr_u = FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED);
            if (gyr_u != nullptr && !gyr_u->has_subhal && RateGateAllowLocked(gyr_u, mono_now)) {
                struct dijun_sensor_event_wire w {};
                w.sensor_id = DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED;
                w.version = 1;
                w.timestamp_ns = sample_ts;
                w.option = 3U;
                w.mode = gyr_u->mode;
                w.values[0] = fusion_.last_gyro[0] - fusion_.err_int9[0];
                w.values[1] = fusion_.last_gyro[1] - fusion_.err_int9[1];
                w.values[2] = fusion_.last_gyro[2] - fusion_.err_int9[2];
                w.values[3] = -fusion_.err_int9[0];
                w.values[4] = -fusion_.err_int9[1];
                w.values[5] = -fusion_.err_int9[2];
                w.data_len = 6U * sizeof(float);
                LogSubHalSampleLocked(gyr_u, w);
                out_frames->push_back(w);
            }
        } else if (trigger_sid == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD && fusion_.has_mag) {
            RuntimeSensor *mag_u = FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED);
            if (mag_u != nullptr && !mag_u->has_subhal && RateGateAllowLocked(mag_u, mono_now)) {
                struct dijun_sensor_event_wire w {};
                w.sensor_id = DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED;
                w.version = 1;
                w.timestamp_ns = sample_ts;
                w.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : 3U;
                w.mode = mag_u->mode;
                w.values[0] = fusion_.last_mag[0];
                w.values[1] = fusion_.last_mag[1];
                w.values[2] = fusion_.last_mag[2];
                w.values[3] = 0.0f;
                w.values[4] = 0.0f;
                w.values[5] = 0.0f;
                w.data_len = 6U * sizeof(float);
                LogSubHalSampleLocked(mag_u, w);
                out_frames->push_back(w);
            }
        } else if (trigger_sid == DIJUN_OHOS_SENSOR_ACCELEROMETER && fusion_.has_acc) {
            RuntimeSensor *acc_u = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED);
            if (acc_u != nullptr && !acc_u->has_subhal && RateGateAllowLocked(acc_u, mono_now)) {
                struct dijun_sensor_event_wire w {};
                w.sensor_id = DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED;
                w.version = 1;
                w.timestamp_ns = sample_ts;
                w.option = 3U;
                w.mode = acc_u->mode;
                w.values[0] = fusion_.last_acc[0];
                w.values[1] = fusion_.last_acc[1];
                w.values[2] = fusion_.last_acc[2];
                w.values[3] = 0.0f;
                w.values[4] = 0.0f;
                w.values[5] = 0.0f;
                w.data_len = 6U * sizeof(float);
                LogSubHalSampleLocked(acc_u, w);
                out_frames->push_back(w);
            }
        }

        /* 2. Attitude / Gravity / LinearAccel require genuine hardware Accel (strict Fail-Closed otherwise) */
        const bool is_imu_tick = (trigger_sid == DIJUN_OHOS_SENSOR_GYROSCOPE) ||
                                 (!fusion_.has_gyro && (trigger_sid == DIJUN_OHOS_SENSOR_ACCELEROMETER ||
                                                        trigger_sid == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD));

        /* ORIENTATION(256): prefer native Rotv(259) when alive, else real Mahony9 / Accel+Mag */
        RuntimeSensor *ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
        if (ori != nullptr && ori->enabled && !ori->has_subhal) {
            const bool native_rotv_fresh =
                fusion_.has_rotv && fusion_.last_native_rotv_mono_ns > 0LL &&
                (mono_now - fusion_.last_native_rotv_mono_ns) <= kNativeFusionAliveNs;
            float deg[3] {};
            bool have_deg = false;
            if (native_rotv_fresh && trigger_sid == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) {
                QuaternionToOrientationDeg(fusion_.last_quat, deg);
                have_deg = true;
            } else if (!native_rotv_fresh && is_imu_tick && fusion_.has_acc && fusion_.mahony9_init) {
                if (fusion_.has_gyro || !fusion_.has_mag) {
                    QuaternionToOrientationDeg(fusion_.q9, deg);
                    have_deg = true;
                } else {
                    have_deg = AccelMagToOrientationDeg(fusion_.last_acc, fusion_.last_mag, deg);
                }
            }
            if (have_deg && RateGateAllowLocked(ori, mono_now)) {
                struct dijun_sensor_event_wire w {};
                w.sensor_id = DIJUN_OHOS_SENSOR_ORIENTATION;
                w.version = 1;
                w.timestamp_ns = sample_ts;
                w.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : 3U;
                w.mode = ori->mode;
                w.values[0] = deg[0];
                w.values[1] = deg[1];
                w.values[2] = deg[2];
                w.data_len = 3U * sizeof(float);
                LogSubHalSampleLocked(ori, w);
                out_frames->push_back(w);
            }
        }

        if (!is_imu_tick || !fusion_.has_acc || !fusion_.mahony6_init) {
            return;
        }

        /* ROTATION_VECTOR(259) & GEOMAGNETIC_ROTATION_VECTOR(277) via 9-DoF Mahony when native missing/stalled */
        RuntimeSensor *rv = FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
        if (fusion_.mahony9_init && SensorNeedsSoftwareFusionLocked(rv, fusion_.last_native_rotv_mono_ns, mono_now) &&
            RateGateAllowLocked(rv, mono_now)) {
            struct dijun_sensor_event_wire w {};
            w.sensor_id = DIJUN_OHOS_SENSOR_ROTATION_VECTOR;
            w.version = 1;
            w.timestamp_ns = sample_ts;
            w.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : 3U;
            w.mode = rv->mode;
            std::memcpy(w.values, fusion_.q9, 4U * sizeof(float));
            w.data_len = 4U * sizeof(float);
            LogSubHalSampleLocked(rv, w);
            out_frames->push_back(w);
        }

        RuntimeSensor *gmrv = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
        if (fusion_.mahony9_init && SensorNeedsSoftwareFusionLocked(gmrv, fusion_.last_native_rotv_mono_ns, mono_now) &&
            RateGateAllowLocked(gmrv, mono_now)) {
            struct dijun_sensor_event_wire w {};
            w.sensor_id = DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR;
            w.version = 1;
            w.timestamp_ns = sample_ts;
            w.option = fusion_.has_mag_accuracy ? fusion_.last_mag_accuracy : 3U;
            w.mode = gmrv->mode;
            std::memcpy(w.values, fusion_.q9, 4U * sizeof(float));
            w.data_len = 4U * sizeof(float);
            LogSubHalSampleLocked(gmrv, w);
            out_frames->push_back(w);
        }

        /* GAME_ROTATION_VECTOR(262) via 6-DoF magnetic-immune Mahony when native missing/stalled */
        RuntimeSensor *grv = FindSensorLocked(DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR);
        if (SensorNeedsSoftwareFusionLocked(grv, fusion_.last_native_gamerotv_mono_ns, mono_now) &&
            RateGateAllowLocked(grv, mono_now)) {
            struct dijun_sensor_event_wire w {};
            w.sensor_id = DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR;
            w.version = 1;
            w.timestamp_ns = sample_ts;
            w.option = 3U;
            w.mode = grv->mode;
            std::memcpy(w.values, fusion_.q6, 4U * sizeof(float));
            w.data_len = 4U * sizeof(float);
            LogSubHalSampleLocked(grv, w);
            out_frames->push_back(w);
        }

        /* GRAVITY(257) & LINEAR_ACCELERATION(258) from 6-DoF q6 + real Accel */
        float g_body[3] {};
        QuaternionToGravityBody(fusion_.q6, g_body);

        RuntimeSensor *grav = FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        if (SensorNeedsSoftwareFusionLocked(grav, fusion_.last_native_grav_mono_ns, mono_now) &&
            RateGateAllowLocked(grav, mono_now)) {
            struct dijun_sensor_event_wire w {};
            w.sensor_id = DIJUN_OHOS_SENSOR_GRAVITY;
            w.version = 1;
            w.timestamp_ns = sample_ts;
            w.option = 3U;
            w.mode = grav->mode;
            w.values[0] = g_body[0];
            w.values[1] = g_body[1];
            w.values[2] = g_body[2];
            w.data_len = 3U * sizeof(float);
            LogSubHalSampleLocked(grav, w);
            out_frames->push_back(w);
        }

        RuntimeSensor *lacc = FindSensorLocked(DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION);
        if (SensorNeedsSoftwareFusionLocked(lacc, fusion_.last_native_linacc_mono_ns, mono_now) &&
            RateGateAllowLocked(lacc, mono_now)) {
            struct dijun_sensor_event_wire w {};
            w.sensor_id = DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION;
            w.version = 1;
            w.timestamp_ns = sample_ts;
            w.option = 3U;
            w.mode = lacc->mode;
            w.values[0] = fusion_.last_acc[0] - g_body[0];
            w.values[1] = fusion_.last_acc[1] - g_body[1];
            w.values[2] = fusion_.last_acc[2] - g_body[2];
            w.data_len = 3U * sizeof(float);
            LogSubHalSampleLocked(lacc, w);
            out_frames->push_back(w);
        }
    }

    static bool KeepImuScreenOffEnabled() noexcept
    {
        const char *v = ::getenv("DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF");
        return (v != nullptr && v[0] == '1' && v[1] == '\0');
    }

    static bool IsNonWakeupScreenOffSuspendableSensor(int32_t sid) noexcept
    {
        switch (sid) {
            case DIJUN_OHOS_SENSOR_ACCELEROMETER:
            case DIJUN_OHOS_SENSOR_GYROSCOPE:
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD:
            case DIJUN_OHOS_SENSOR_ORIENTATION:
            case DIJUN_OHOS_SENSOR_GRAVITY:
            case DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION:
            case DIJUN_OHOS_SENSOR_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED:
            case DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION:
                return true;
            default:
                return false;
        }
    }

    bool QueryEffectiveScreenOn() noexcept
    {
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        std::lock_guard<std::mutex> lk(mu_);
        return KeepImuScreenOffEnabled() || IsScreenOnCachedLocked(mono_now);
    }

    bool HasPickupSubscriberLocked() const noexcept
    {
        for (const auto &c : clients_) {
            if (c.pickup_subscribed && c.fd >= 0) {
                return true;
            }
        }
        return false;
    }

    void HandleShubPickupEventLocked(const Event2_1Abi &hev, int64_t mono_now,
                                     std::vector<struct dijun_pickup_event_wire> *out_pickups,
                                     bool *out_need_wake_main = nullptr) noexcept
    {
        if (out_pickups == nullptr || !pickup_.available || pickup_.handle < 0) {
            return;
        }
        /* Android SENSOR_FLAG_ONE_SHOT_MODE ((flags & 0xE) == 4): xr_sensor_hal.so
         * HubSensor::hubEventCallback (0x30e98) auto-deactivates the sensor after posting a
         * sample. Mark activated=false and wake RunLoop to re-arm off-callback if still needed. */
        if ((pickup_.flags & 0xEU) == 4U) {
            pickup_.activated = false;
            if (out_need_wake_main != nullptr) {
                *out_need_wake_main = true;
            }
        }
        float pval = 0.0f;
        std::memcpy(&pval, hev.payload, sizeof(pval));
        if (!IsShubPickupTriggerValue(pickup_.android_type, pval)) {
            ++pickup_.ignored_value_cnt;
            return;
        }
        if (!HasPickupSubscriberLocked()) {
            return;
        }
        /* Hardware pickup is rare human-gesture rate: force-invalidate the 500ms screen cache so
         * a recent power-button/FOD wake can never emit a stale SCREEN_OFF_CONFIRMED 0x0081 frame. */
        backtap_.screen_cache_mono_ns = 0LL;
        if (IsScreenOnCachedLocked(mono_now)) {
            ++pickup_.suppressed_screen_on_cnt;
            if (out_need_wake_main != nullptr) {
                *out_need_wake_main = true;
            }
            BridgeDiagLog("shub-pickup-suppress reason=screen_on atype=%d h=%d val=%.2f",
                          pickup_.android_type, pickup_.handle, pval);
            return;
        }
        if (als_aux_.prox_near) {
            ++pickup_.suppressed_prox_cnt;
            BridgeDiagLog("shub-pickup-suppress reason=prox_near atype=%d h=%d val=%.2f",
                          pickup_.android_type, pickup_.handle, pval);
            return;
        }
        if (pickup_.has_emitted && mono_now >= pickup_.last_emit_mono_ns &&
            (mono_now - pickup_.last_emit_mono_ns) < kShubPickupCooldownNs) {
            ++pickup_.suppressed_throttle_cnt;
            const int64_t rem_ms =
                (kShubPickupCooldownNs - (mono_now - pickup_.last_emit_mono_ns) + 999999LL) / 1000000LL;
            BridgeDiagLog("shub-pickup-suppress reason=cooldown rem_ms=%lld atype=%d h=%d",
                          static_cast<long long>(rem_ms), pickup_.android_type, pickup_.handle);
            return;
        }
        pickup_.has_emitted = true;
        pickup_.last_emit_mono_ns = mono_now;
        ++pickup_.emitted_cnt;

        struct dijun_pickup_event_wire pev {};
        pev.monotonic_ns = (mono_now > 0LL) ? static_cast<uint64_t>(mono_now) : 0ULL;
        pev.flags = DIJUN_PICKUP_FLAG_HW_SHUB_WAKEUP |
                    DIJUN_PICKUP_FLAG_SCREEN_OFF_CONFIRMED |
                    DIJUN_PICKUP_FLAG_PROX_CLEAR_CONFIRMED;
        pev.source_atype = static_cast<uint32_t>(pickup_.android_type);
        pev.cooldown_ms = 0U;
        pev.reserved = 0U;
        out_pickups->push_back(pev);
        BridgeDiagLog("shub-pickup-emit atype=%u h=%d flags=0x%x val=%.2f cnt=%llu",
                      pev.source_atype, pickup_.handle, pev.flags, pval,
                      static_cast<unsigned long long>(pickup_.emitted_cnt));
    }

    void SyncShubPickupSubscription() noexcept
    {
        if (active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        bool toggle_pickup = false;
        bool want_pickup_en = false;
        int32_t pickup_h = -1;
        int64_t pickup_batch_ns = kShubPickupDefaultBatchNs;
        bool toggle_prox = false;
        bool want_prox_en = false;
        int32_t prox_h = -1;
        int64_t prox_batch_ns = 200000000LL;
        {
            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
            std::lock_guard<std::mutex> lk(mu_);
            const bool raw_screen_on = IsScreenOnCachedLocked(mono_now);
            const bool want_pickup = pickup_.available && pickup_.handle >= 0 &&
                                     HasPickupSubscriberLocked() && !raw_screen_on;
            if (want_pickup != pickup_.activated) {
                toggle_pickup = true;
                want_pickup_en = want_pickup;
                pickup_h = pickup_.handle;
                int64_t pk_ns = kShubPickupDefaultBatchNs;
                if (pickup_.min_delay_ns > 0LL && pk_ns < pickup_.min_delay_ns) {
                    pk_ns = pickup_.min_delay_ns;
                }
                if (pickup_.max_delay_ns > 0LL && pickup_.max_delay_ns >= pickup_.min_delay_ns &&
                    pk_ns > pickup_.max_delay_ns) {
                    pk_ns = pickup_.max_delay_ns;
                }
                pickup_batch_ns = pk_ns;
                pickup_.activated = want_pickup;
            }
            RuntimeSensor *prox = FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
            const bool has_wakeup_prox = (prox != nullptr && prox->has_subhal &&
                                          prox->subhal_handle >= 0 && (prox->subhal_flags & 1U) != 0U);
            if (want_pickup && has_wakeup_prox && !pickup_.prox_internal_active) {
                const bool was_needed = IsHandleStillNeededLocked(prox->subhal_handle);
                pickup_.prox_internal_active = true;
                if (!was_needed) {
                    toggle_prox = true;
                    want_prox_en = true;
                    prox_h = prox->subhal_handle;
                    /* Use low-power 200ms period clamped to [min_delay_ns, max_delay_ns]
                     * (never pass h=29's 1ms min_delay_ns during screen-off sleep!). */
                    int64_t p_ns = 200000000LL;
                    if (prox->meta.min_delay_ns > 0LL && p_ns < prox->meta.min_delay_ns) {
                        p_ns = prox->meta.min_delay_ns;
                    }
                    if (prox->meta.max_delay_ns > 0LL &&
                        prox->meta.max_delay_ns >= prox->meta.min_delay_ns &&
                        p_ns > prox->meta.max_delay_ns) {
                        p_ns = prox->meta.max_delay_ns;
                    }
                    prox_batch_ns = p_ns;
                }
            } else if (!want_pickup && pickup_.prox_internal_active) {
                pickup_.prox_internal_active = false;
                if (has_wakeup_prox && !IsHandleStillNeededLocked(prox->subhal_handle)) {
                    toggle_prox = true;
                    want_prox_en = false;
                    prox_h = prox->subhal_handle;
                }
            }
        }
        if (toggle_prox && prox_h >= 0) {
            if (want_prox_en) {
                (void)CallSubHalBatch(prox_h, prox_batch_ns, 0LL);
            }
            int32_t prc = CallSubHalActivate(prox_h, want_prox_en);
            if (want_prox_en && prc == 0) {
                (void)CallSubHalFlush(prox_h);
            } else if (want_prox_en && prc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                pickup_.prox_internal_active = false;
            }
            BridgeDiagLog("shub-pickup-prox h=%d en=%d rc=%d", prox_h, want_prox_en ? 1 : 0, prc);
        }
        if (toggle_pickup && pickup_h >= 0) {
            if (want_pickup_en) {
                (void)CallSubHalBatch(pickup_h, pickup_batch_ns, 0LL);
            }
            int32_t rc = CallSubHalActivate(pickup_h, want_pickup_en);
            if (want_pickup_en && rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                pickup_.activated = false;
            }
            BridgeDiagLog("shub-pickup-activate h=%d en=%d rc=%d", pickup_h, want_pickup_en ? 1 : 0, rc);
        }
    }

    void SyncScreenStateDependentSubHal(bool screen_on) noexcept
    {
        if (screen_on) {
            SyncShubPickupSubscription();
            SyncScreenOffNonWakeupSubHal();
            SyncBackTapAccelKeepalive();
            SyncFlickerSubscription();
            SyncAmbientCctSubscription();
            SyncDerivedOrientationDeps();
            SyncBaroBgSnapshot();
        } else {
            SyncBaroBgSnapshot();
            SyncBackTapAccelKeepalive();
            SyncAmbientCctSubscription();
            SyncFlickerSubscription();
            SyncDerivedOrientationDeps();
            SyncScreenOffNonWakeupSubHal();
            SyncShubPickupSubscription();
        }
    }

    void SyncScreenOffNonWakeupSubHal() noexcept
    {
        if (active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        struct SuspendOp {
            int32_t handle;
            bool enable;
            bool need_activate;
            int64_t sampling_ns;
            int64_t report_ns;
        };
        std::vector<SuspendOp> ops;
        bool screen_on = true;
        {
            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
            std::lock_guard<std::mutex> lk(mu_);
            screen_on = KeepImuScreenOffEnabled() || IsScreenOnCachedLocked(mono_now);
            if (!screen_on) {
                for (size_t i = 0U; i < kSensorCount; ++i) {
                    RuntimeSensor &s = sensors_[i];
                    if (!s.enabled || s.screen_off_suspended ||
                        (!s.has_subhal && !s.alias_uses_rotv) || s.subhal_handle < 0) {
                        continue;
                    }
                    if (!IsNonWakeupScreenOffSuspendableSensor(s.meta.sensor_id) ||
                        (s.subhal_flags & 1U) != 0U) {
                        continue;
                    }
                    s.screen_off_suspended = true;
                    if (!IsHandleStillNeededLocked(s.subhal_handle)) {
                        bool dup = false;
                        for (const auto &op : ops) {
                            if (op.handle == s.subhal_handle) {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup) {
                            ops.push_back({s.subhal_handle, false, true, 0LL, 0LL});
                        }
                    }
                }
            } else {
                for (size_t i = 0U; i < kSensorCount; ++i) {
                    RuntimeSensor &s = sensors_[i];
                    if (!s.screen_off_suspended) {
                        continue;
                    }
                    const bool has_ref = (s.has_subhal || s.alias_uses_rotv) && (s.subhal_handle >= 0);
                    const bool was_needed = has_ref ? IsHandleStillNeededLocked(s.subhal_handle) : false;
                    s.screen_off_suspended = false;
                    if (!s.enabled || !has_ref) {
                        continue;
                    }
                    int64_t min_ns = s.meta.min_delay_ns > 0 ? s.meta.min_delay_ns : 1000000LL;
                    int64_t def_ns = min_ns > 20000000LL ? min_ns : 20000000LL;
                    int64_t eff_ns = s.sampling_ns > 0 ? s.sampling_ns : def_ns;
                    if (eff_ns < min_ns) {
                        eff_ns = min_ns;
                    }
                    if (s.meta.max_delay_ns > 0 && s.meta.max_delay_ns >= min_ns && eff_ns > s.meta.max_delay_ns) {
                        eff_ns = s.meta.max_delay_ns;
                    }
                    s.sampling_ns = eff_ns;
                    s.last_client_emit_mono_ns = 0LL;
                    bool merged = false;
                    for (auto &op : ops) {
                        if (op.handle == s.subhal_handle) {
                            if (eff_ns < op.sampling_ns) {
                                op.sampling_ns = eff_ns;
                            }
                            if (s.report_ns < op.report_ns) {
                                op.report_ns = s.report_ns;
                            }
                            merged = true;
                            break;
                        }
                    }
                    if (!merged) {
                        ops.push_back({s.subhal_handle, true, !was_needed, eff_ns, s.report_ns});
                    }
                }
            }
        }
        for (const auto &op : ops) {
            if (op.enable) {
                (void)CallSubHalBatch(op.handle, op.sampling_ns, op.report_ns);
                int32_t rc = 0;
                if (op.need_activate) {
                    rc = CallSubHalActivate(op.handle, true);
                    if (rc == 0) {
                        (void)CallSubHalFlush(op.handle);
                    }
                }
                BridgeDiagLog("screen-on-imu-resume h=%d ns=%lld act=%d rc=%d",
                              op.handle, static_cast<long long>(op.sampling_ns),
                              op.need_activate ? 1 : 0, rc);
            } else {
                int32_t rc = CallSubHalActivate(op.handle, false);
                BridgeDiagLog("screen-off-imu-suspend h=%d rc=%d", op.handle, rc);
            }
        }
    }

    void SyncDerivedOrientationDeps() noexcept
    {
        if (active_backend_.load(std::memory_order_acquire) != DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        struct DepOp {
            int32_t handle;
            int64_t batch_ns;
            bool need_batch;
            bool need_act;
            bool act_val;
        };
        std::vector<DepOp> ops;
        {
            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
            std::lock_guard<std::mutex> lk(mu_);
            const bool screen_on = KeepImuScreenOffEnabled() || IsScreenOnCachedLocked(mono_now);
            int64_t min_req_ns = 20000000LL;
            auto note_rate = [&](const RuntimeSensor *s) {
                if (s != nullptr && s->enabled && s->sampling_ns > 0 && s->sampling_ns < min_req_ns) {
                    min_req_ns = s->sampling_ns;
                }
            };

            RuntimeSensor *ori = FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
            RuntimeSensor *rv = FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
            RuntimeSensor *grv = FindSensorLocked(DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR);
            RuntimeSensor *gmrv = FindSensorLocked(DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR);
            RuntimeSensor *grav = FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
            RuntimeSensor *lacc = FindSensorLocked(DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION);
            RuntimeSensor *gyr_u = FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED);
            RuntimeSensor *mag_u = FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED);
            RuntimeSensor *acc_u = FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED);
            RuntimeSensor *dev_orient = FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);

            const bool want_ori = screen_on && (ori != nullptr && ori->enabled && !ori->has_subhal);
            const bool sw_rv = screen_on && SensorNeedsSoftwareFusionLocked(rv, fusion_.last_native_rotv_mono_ns, mono_now);
            const bool sw_grv = screen_on && SensorNeedsSoftwareFusionLocked(grv, fusion_.last_native_gamerotv_mono_ns, mono_now);
            const bool sw_gmrv = screen_on && SensorNeedsSoftwareFusionLocked(gmrv, fusion_.last_native_rotv_mono_ns, mono_now);
            const bool sw_grav = screen_on && SensorNeedsSoftwareFusionLocked(grav, fusion_.last_native_grav_mono_ns, mono_now);
            const bool sw_lacc = screen_on && SensorNeedsSoftwareFusionLocked(lacc, fusion_.last_native_linacc_mono_ns, mono_now);
            const bool sw_gyr_u = screen_on && (gyr_u != nullptr && gyr_u->enabled && !gyr_u->has_subhal);
            const bool sw_mag_u = screen_on && (mag_u != nullptr && mag_u->enabled && !mag_u->has_subhal);
            const bool sw_acc_u = screen_on && (acc_u != nullptr && acc_u->enabled && !acc_u->has_subhal);
            const bool want_do_companion = screen_on && (dev_orient != nullptr && dev_orient->enabled);
            const bool has_hw_grav = (grav != nullptr && grav->has_subhal && grav->subhal_handle >= 0);

            if (want_ori) note_rate(ori);
            if (sw_rv) note_rate(rv);
            if (sw_grv) note_rate(grv);
            if (sw_gmrv) note_rate(gmrv);
            if (sw_grav) note_rate(grav);
            if (sw_lacc) note_rate(lacc);
            if (sw_gyr_u) note_rate(gyr_u);
            if (sw_mag_u) note_rate(mag_u);
            if (sw_acc_u) note_rate(acc_u);

            const bool native_rotv_alive =
                (rv != nullptr && rv->has_subhal) &&
                !(fusion_.internal_rotv_active && fusion_.last_native_rotv_mono_ns == 0LL &&
                  ori != nullptr && ori->next_due_mono_ns > 0LL &&
                  (mono_now - ori->next_due_mono_ns) >= kNativeFusionStallNs);

            const bool need_9dof = sw_rv || sw_gmrv || (want_ori && !native_rotv_alive);
            const bool need_6dof = need_9dof || sw_grv || sw_grav || sw_lacc;

            const bool want_rotv = want_ori && ori->derived_from_rotv && native_rotv_alive;
            const bool want_grav = want_do_companion && has_hw_grav;
            const bool want_do_acc_fallback = want_do_companion && !has_hw_grav;
            const bool want_acc = need_6dof || sw_acc_u || want_do_acc_fallback;
            const bool want_gyro = need_6dof || sw_gyr_u;
            const bool want_mag = need_9dof || sw_mag_u || (want_ori && ori->derived_from_rotv);
            const int64_t acc_override_ns =
                (need_6dof || sw_acc_u)
                    ? 0LL
                    : (want_do_acc_fallback ? kDevOrientCompanionDelayNs : 0LL);

            auto sync_one = [&](int32_t sid, bool want_dep, bool &internal_flag,
                                int64_t override_delay_ns = 0LL) {
                RuntimeSensor *dep = FindSensorLocked(sid);
                if (dep == nullptr || !dep->has_subhal || dep->subhal_handle < 0) {
                    return;
                }
                auto clamp_dep_delay = [&](int64_t ns) noexcept -> int64_t {
                    int64_t min_d = dep->meta.min_delay_ns > 0 ? dep->meta.min_delay_ns : 5000000LL;
                    int64_t out_ns = ns;
                    if (out_ns < min_d) {
                        out_ns = min_d;
                    }
                    if (dep->meta.max_delay_ns > 0 && dep->meta.max_delay_ns >= min_d &&
                        out_ns > dep->meta.max_delay_ns) {
                        out_ns = dep->meta.max_delay_ns;
                    }
                    return out_ns;
                };
                auto compute_delay = [&]() noexcept -> int64_t {
                    int64_t target_ns = (override_delay_ns > 0LL) ? override_delay_ns : min_req_ns;
                    int64_t b_ns = (dep->enabled && dep->sampling_ns > 0 && dep->sampling_ns < target_ns)
                                       ? dep->sampling_ns
                                       : target_ns;
                    if (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER && backtap_.internal_accel_active &&
                        b_ns > kBackTapAccelDelayNs) {
                        b_ns = kBackTapAccelDelayNs;
                    } else if (sid == DIJUN_OHOS_SENSOR_GYROSCOPE && backtap_.internal_gyro_active &&
                               b_ns > kBackTapGyroDelayNs) {
                        b_ns = kBackTapGyroDelayNs;
                    }
                    return clamp_dep_delay(b_ns);
                };
                const int64_t internal_req_ns =
                    clamp_dep_delay((override_delay_ns > 0LL) ? override_delay_ns : min_req_ns);
                if (want_dep && !internal_flag) {
                    const bool was_needed = IsHandleStillNeededLocked(dep->subhal_handle);
                    internal_flag = true;
                    const int64_t b_ns = compute_delay();
                    if (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                        fusion_.internal_acc_delay_ns = b_ns;
                        fusion_.internal_acc_req_ns = internal_req_ns;
                    } else if (sid == DIJUN_OHOS_SENSOR_GRAVITY) {
                        fusion_.internal_grav_delay_ns = b_ns;
                    }
                    ops.push_back({dep->subhal_handle, b_ns, true, !was_needed, true});
                } else if (want_dep && internal_flag &&
                           (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER ||
                            sid == DIJUN_OHOS_SENSOR_GRAVITY)) {
                    /* Upgrade/relax batch period across companion(200ms), fusion(20ms) and external clients. */
                    const int64_t b_ns = compute_delay();
                    if (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                        fusion_.internal_acc_req_ns = internal_req_ns;
                        if (fusion_.internal_acc_delay_ns != b_ns) {
                            fusion_.internal_acc_delay_ns = b_ns;
                            ops.push_back({dep->subhal_handle, b_ns, true, false, true});
                        }
                    } else if (fusion_.internal_grav_delay_ns != b_ns) {
                        fusion_.internal_grav_delay_ns = b_ns;
                        ops.push_back({dep->subhal_handle, b_ns, true, false, true});
                    }
                } else if (!want_dep && internal_flag) {
                    int64_t prev_delay = 0LL;
                    internal_flag = false;
                    if (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                        prev_delay = fusion_.internal_acc_delay_ns;
                        fusion_.internal_acc_delay_ns = 0LL;
                        fusion_.internal_acc_req_ns = 0LL;
                    } else if (sid == DIJUN_OHOS_SENSOR_GRAVITY) {
                        prev_delay = fusion_.internal_grav_delay_ns;
                        fusion_.internal_grav_delay_ns = 0LL;
                    }
                    const bool still_needed = IsHandleStillNeededLocked(dep->subhal_handle);
                    if (!still_needed) {
                        ops.push_back({dep->subhal_handle, 0LL, false, true, false});
                    } else if ((sid == DIJUN_OHOS_SENSOR_GRAVITY ||
                                (sid == DIJUN_OHOS_SENSOR_ACCELEROMETER &&
                                 !backtap_.internal_accel_active)) &&
                               dep->enabled && dep->sampling_ns > 0LL &&
                               prev_delay > 0LL && dep->sampling_ns > prev_delay) {
                        const int64_t restore_ns = clamp_dep_delay(dep->sampling_ns);
                        if (restore_ns != prev_delay) {
                            ops.push_back({dep->subhal_handle, restore_ns, true, false, true});
                        }
                    }
                }
            };

            sync_one(DIJUN_OHOS_SENSOR_ROTATION_VECTOR, want_rotv, fusion_.internal_rotv_active);
            sync_one(DIJUN_OHOS_SENSOR_GRAVITY, want_grav, fusion_.internal_grav_active,
                     kDevOrientCompanionDelayNs);
            sync_one(DIJUN_OHOS_SENSOR_ACCELEROMETER, want_acc, fusion_.internal_acc_active,
                     acc_override_ns);
            sync_one(DIJUN_OHOS_SENSOR_GYROSCOPE, want_gyro, fusion_.internal_gyro_active);
            sync_one(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD, want_mag, fusion_.internal_mag_active);
        }
        for (const auto &op : ops) {
            if (op.need_batch) {
                (void)CallSubHalBatch(op.handle, op.batch_ns, 0LL);
            }
            if (op.need_act) {
                (void)CallSubHalActivate(op.handle, op.act_val);
            }
        }
    }

    int64_t ComputeSubHalReprobeDelayNs() const noexcept
    {
        const char *env_ms = ::getenv("DIJUN_SENSOR_REPROBE_INTERVAL_MS");
        if (env_ms != nullptr && env_ms[0] != '\0') {
            long v = ::strtol(env_ms, nullptr, 10);
            if (v >= 10L && v <= 60000L) {
                return static_cast<int64_t>(v) * 1000000LL;
            }
        }
        int64_t delay_ns = 0LL;
        const uint32_t tmo = subhal_preflight_timeout_streak_.load(std::memory_order_relaxed);
        if (tmo > 0U) {
            /* Step back cleanly on repeated SIGALRM timeouts so Boot 1 SCP/SensorHub contention
             * can settle without non-stop 25s preflight thrashing. */
            static constexpr int64_t kTmoBackoffMs[5] = {2000LL, 4000LL, 8000LL, 15000LL, 30000LL};
            size_t tidx = ((tmo - 1U) < 5U) ? static_cast<size_t>(tmo - 1U) : 4U;
            delay_ns = kTmoBackoffMs[tidx] * 1000000LL;
        } else {
            static constexpr int64_t kBackoffMs[4] = {1000LL, 2000LL, 3000LL, 5000LL};
            uint32_t att = subhal_reprobe_attempts_.load(std::memory_order_relaxed);
            size_t idx = (att < 4U) ? att : 3U;
            delay_ns = kBackoffMs[idx] * 1000000LL;
        }
        if (!screen_on_hint_.load(std::memory_order_acquire)) {
            const int64_t off_floor_ns = static_cast<int64_t>(kRunLoopPollScreenOffMs) * 1000000LL;
            if (delay_ns < off_floor_ns) {
                delay_ns = off_floor_ns;
            }
        }
        return delay_ns;
    }

    void ClampReprobeDeadlineForScreenOn(int64_t mono_now) noexcept
    {
        if (!subhal_reprobe_pending_.load(std::memory_order_acquire)) {
            return;
        }
        const int64_t on_due = mono_now + ComputeSubHalReprobeDelayNs();
        int64_t cur_due = next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire);
        while (cur_due > on_due &&
               !next_subhal_reprobe_mono_ns_.compare_exchange_weak(
                   cur_due, on_due, std::memory_order_acq_rel, std::memory_order_acquire)) {
        }
    }

    void ScheduleNextSubHalReprobe(int64_t mono_now) noexcept
    {
        if (cfg_.requested_backend == 1) {
            subhal_reprobe_pending_.store(false, std::memory_order_release);
            return;
        }
        subhal_reprobe_pending_.store(true, std::memory_order_release);
        next_subhal_reprobe_mono_ns_.store(mono_now + ComputeSubHalReprobeDelayNs(), std::memory_order_release);
        subhal_reprobe_attempts_.fetch_add(1U, std::memory_order_relaxed);
    }

    static void *SubHalLoaderEntry(void *arg) noexcept
    {
#ifdef __linux__
        (void)::pthread_setname_np(::pthread_self(), "dijun_sns_ldr");
#endif
        static_cast<SensorBridgeServer *>(arg)->SubHalLoaderLoop();
        return nullptr;
    }

    void SubHalLoaderLoop() noexcept
    {
        while (!IsStopping()) {
            if (active_backend_.load(std::memory_order_acquire) == DIJUN_SENSOR_BACKEND_SUBHAL ||
                cfg_.requested_backend == 1) {
                return;
            }
            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
            const int64_t due_ns = next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire);
            if (due_ns > mono_now) {
                const int64_t max_wait_ms = screen_on_hint_.load(std::memory_order_acquire)
                                                ? 1000LL
                                                : static_cast<int64_t>(kRunLoopPollScreenOffMs);
                int64_t wait_ms = (due_ns - mono_now) / 1000000LL;
                if (wait_ms < 10LL) wait_ms = 10LL;
                if (wait_ms > max_wait_ms) wait_ms = max_wait_ms;
                struct pollfd pfd { loader_wake_efd_, POLLIN, 0 };
                int prc = ::poll(&pfd, 1U, static_cast<int>(wait_ms));
                if (prc > 0 && (pfd.revents & POLLIN) != 0) {
                    uint64_t v = 0U;
                    (void)::read(loader_wake_efd_, &v, sizeof(v));
                }
                continue;
            }
            if (TryLoadXringSubHal()) {
                ActivateMappedSubHalSubscriptions();
                if (wake_efd_ >= 0) {
                    uint64_t one = 1U;
                    (void)::write(wake_efd_, &one, sizeof(one));
                }
                return;
            }
            ScheduleNextSubHalReprobe(NowNs(CLOCK_MONOTONIC));
        }
    }

    void ActivateMappedSubHalSubscriptions() noexcept
    {
        struct SubHalReplayOp {
            int32_t handle;
            int64_t sampling_ns;
            int64_t report_ns;
        };
        struct AuxReplayOp {
            size_t idx;
            const char *label;
            int32_t handle;
            int64_t batch_ns;
        };
        std::vector<SubHalReplayOp> ops;
        std::vector<AuxReplayOp> aux_ops;
        {
            bool bt_enabled = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                RefreshBackTapConfigLocked(NowNs(CLOCK_MONOTONIC));
                bt_enabled = backtap_.action_enabled;
            }
            if (bt_enabled) {
                std::lock_guard<std::mutex> ulk(uinput_mu_);
                int ufd = EnsureBackTapUinput();
                BridgeDiagLog("backtap-uinput-hotreg fd=%d real=%d", ufd, backtap_uinput_is_real_ ? 1 : 0);
            }
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
            subhal_reprobe_pending_.store(false, std::memory_order_release);
            RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
            RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
            const bool want_aux = als_aux_.fallback_enabled &&
                                  ((als_rt != nullptr && als_rt->enabled) ||
                                   (col_rt != nullptr && col_rt->enabled));
            int64_t aux_ref_ns = (als_rt != nullptr && als_rt->sampling_ns > 0)
                                     ? als_rt->sampling_ns
                                     : 100000000LL;
            const bool screen_on_replay =
                KeepImuScreenOffEnabled() || IsScreenOnCachedLocked(NowNs(CLOCK_MONOTONIC));
            for (size_t i = 0U; i < kSensorCount; ++i) {
                RuntimeSensor &s = sensors_[i];
                if (!s.enabled || (!s.has_subhal && !s.alias_uses_rotv) || s.subhal_handle < 0) {
                    continue;
                }
                if (!screen_on_replay &&
                    IsNonWakeupScreenOffSuspendableSensor(s.meta.sensor_id) &&
                    (s.subhal_flags & 1U) == 0U) {
                    s.screen_off_suspended = true;
                    continue;
                }
                s.screen_off_suspended = false;
                int64_t min_ns = s.meta.min_delay_ns > 0 ? s.meta.min_delay_ns : 1000000LL;
                int64_t def_ns = min_ns > 20000000LL ? min_ns : 20000000LL;
                int64_t eff_ns = s.sampling_ns > 0 ? s.sampling_ns : def_ns;
                if (eff_ns < min_ns) {
                    eff_ns = min_ns;
                }
                if (s.meta.max_delay_ns > 0 && s.meta.max_delay_ns >= min_ns && eff_ns > s.meta.max_delay_ns) {
                    eff_ns = s.meta.max_delay_ns;
                }
                s.sampling_ns = eff_ns;
                s.last_client_emit_mono_ns = 0LL;
                s.first_event_logged = false;

                bool merged = false;
                for (auto &existing : ops) {
                    if (existing.handle == s.subhal_handle) {
                        if (eff_ns < existing.sampling_ns) {
                            existing.sampling_ns = eff_ns;
                        }
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    ops.push_back({s.subhal_handle, eff_ns, s.report_ns});
                }
            }
            if (want_aux) {
                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                    AlsAuxChannel &ch = als_aux_.channels[i];
                    if (ch.handle >= 0 && !ch.activated) {
                        aux_ops.push_back({i, ch.label, ch.handle, ClampAuxBatchNs(ch, aux_ref_ns)});
                    }
                }
            }
        }

        for (const auto &op : ops) {
            (void)CallSubHalBatch(op.handle, op.sampling_ns, op.report_ns);
            int32_t arc = CallSubHalActivate(op.handle, true);
            if (arc == 0) {
                (void)CallSubHalFlush(op.handle);
            }
            BridgeDiagLog("subhal-hot-replay h=%d ns=%lld rc=%d",
                          op.handle, static_cast<long long>(op.sampling_ns), arc);
        }
        for (const auto &aop : aux_ops) {
            (void)CallSubHalBatch(aop.handle, aop.batch_ns, 0LL);
            int32_t arc = CallSubHalActivate(aop.handle, true);
            if (arc == 0) {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    als_aux_.channels[aop.idx].activated = true;
                    als_aux_.aux_activate_mono_ns = NowNs(CLOCK_MONOTONIC);
                }
                (void)CallSubHalFlush(aop.handle);
            }
            BridgeDiagLog("subhal-hot-replay-aux name=%s h=%d rc=%d", aop.label, aop.handle, arc);
        }
        SyncScreenStateDependentSubHal(QueryEffectiveScreenOn());
        WakeSim();
        BridgeDiagLog("subhal-hot-switch sim->subhal attempts=%u replayed=%zu aux=%zu",
                      subhal_reprobe_attempts_.load(std::memory_order_relaxed), ops.size(), aux_ops.size());
    }

    void TryRecoverSubHalIfNeeded() noexcept
    {
        if (!subhal_reprobe_pending_.load(std::memory_order_acquire) || cfg_.requested_backend == 1 ||
            active_backend_.load(std::memory_order_acquire) == DIJUN_SENSOR_BACKEND_SUBHAL) {
            return;
        }
        const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
        const int64_t due_ns = next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire);
        if (due_ns > 0LL && mono_now < due_ns) {
            return;
        }
        if (TryLoadXringSubHal()) {
            ActivateMappedSubHalSubscriptions();
        } else {
            ScheduleNextSubHalReprobe(mono_now);
        }
    }

    void TeardownSubHal() noexcept
    {
        if (subhal_iface_ != nullptr) {
            std::vector<int32_t> active_handles;
            {
                std::lock_guard<std::mutex> lk(mu_);
                for (size_t i = 0U; i < kSensorCount; ++i) {
                    if ((sensors_[i].has_subhal || sensors_[i].alias_uses_rotv) &&
                        sensors_[i].subhal_handle >= 0) {
                        const bool internal_acc =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) &&
                            (backtap_.internal_accel_active || fusion_.internal_acc_active);
                        const bool internal_gyr =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE) &&
                            (backtap_.internal_gyro_active || fusion_.internal_gyro_active);
                        const bool internal_rotv =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR) &&
                            fusion_.internal_rotv_active;
                        const bool internal_mag =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD) &&
                            fusion_.internal_mag_active;
                        const bool internal_grav =
                            (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY) &&
                            fusion_.internal_grav_active;
                        if (sensors_[i].enabled || internal_acc || internal_gyr ||
                            internal_rotv || internal_mag || internal_grav) {
                            bool dup = false;
                            for (int32_t h : active_handles) {
                                if (h == sensors_[i].subhal_handle) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                active_handles.push_back(sensors_[i].subhal_handle);
                            }
                        }
                    }
                }
                backtap_.internal_accel_active = false;
                backtap_.internal_accel_batched = false;
                backtap_.internal_gyro_active = false;
                backtap_.internal_gyro_batched = false;
                fusion_.internal_rotv_active = false;
                fusion_.internal_acc_active = false;
                fusion_.internal_gyro_active = false;
                fusion_.internal_mag_active = false;
                fusion_.internal_grav_active = false;
                fusion_.internal_acc_delay_ns = 0LL;
                fusion_.internal_acc_req_ns = 0LL;
                fusion_.internal_grav_delay_ns = 0LL;
                ResetDevOrientDeadzoneLocked(true);
                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                    if (als_aux_.channels[i].activated && als_aux_.channels[i].handle >= 0) {
                        active_handles.push_back(als_aux_.channels[i].handle);
                        als_aux_.channels[i].activated = false;
                    }
                }
                if (flicker_.flicker_activated && flicker_.flicker_handle >= 0) {
                    active_handles.push_back(flicker_.flicker_handle);
                    flicker_.flicker_activated = false;
                }
                if (flicker_.back_cct_activated && flicker_.back_cct_handle >= 0) {
                    active_handles.push_back(flicker_.back_cct_handle);
                    flicker_.back_cct_activated = false;
                }
                if (ambient_cct_.front_cct_activated && als_aux_.cct_handle >= 0) {
                    active_handles.push_back(als_aux_.cct_handle);
                    ambient_cct_.front_cct_activated = false;
                }
                if (ambient_cct_.back_cct_activated && flicker_.back_cct_handle >= 0) {
                    active_handles.push_back(flicker_.back_cct_handle);
                    ambient_cct_.back_cct_activated = false;
                }
                if (als_aux_.baro_bg_active || als_aux_.baro_bg_need_deact) {
                    RuntimeSensor *baro = FindSensorLocked(DIJUN_OHOS_SENSOR_BAROMETER);
                    if (baro != nullptr && baro->has_subhal && baro->subhal_handle >= 0) {
                        active_handles.push_back(baro->subhal_handle);
                    }
                    als_aux_.baro_bg_active = false;
                    als_aux_.baro_bg_need_deact = false;
                }
                if (pickup_.activated && pickup_.handle >= 0) {
                    active_handles.push_back(pickup_.handle);
                    pickup_.activated = false;
                }
                if (pickup_.prox_internal_active) {
                    RuntimeSensor *prox = FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
                    if (prox != nullptr && prox->has_subhal && prox->subhal_handle >= 0) {
                        bool dup = false;
                        for (int32_t h : active_handles) {
                            if (h == prox->subhal_handle) {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup) {
                            active_handles.push_back(prox->subhal_handle);
                        }
                    }
                    pickup_.prox_internal_active = false;
                }
            }
            for (int32_t h : active_handles) {
                (void)CallSubHalActivate(h, false);
            }

            void **vt = SubHalVtable();
            if (vt != nullptr && vt[kSlotInitialize] != nullptr) {
                void *null_cb = nullptr;
                auto init_fn = reinterpret_cast<FnSubHalInitialize>(vt[kSlotInitialize]);
                (void)init_fn(subhal_iface_, &null_cb);
            }
            subhal_iface_ = nullptr;
        }
        if (cb_obj_ != nullptr) {
            BridgeCallbackObject *tmp = cb_obj_;
            cb_obj_ = nullptr;
            ReleaseCallbackObject(tmp);
        }
        if (subhal_dl_ != nullptr) {
            ::dlclose(subhal_dl_);
            subhal_dl_ = nullptr;
            subhal_fn_ = nullptr;
        }
    }

    void AcceptPending() noexcept
    {
        for (;;) {
            int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (cfd < 0) {
                break;
            }
            uid_t peer_uid = 0U;
            pid_t peer_pid = 0;
            if (!CheckPeerCred(cfd, &peer_uid, &peer_pid)) {
                if (!cfg_.quiet) {
                    std::fprintf(stderr, "[sensor-bridge] REJECT unauthorized peer uid=%u pid=%d\n",
                                 static_cast<unsigned>(peer_uid), static_cast<int>(peer_pid));
                }
                ::close(cfd);
                continue;
            }
            std::lock_guard<std::mutex> lk(mu_);
            if (clients_.size() >= kMaxClients) {
                ::close(cfd);
                continue;
            }
            int sndbuf = 262144;
            (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
            clients_.push_back({cfd, peer_uid, peer_pid, false, false, 0});
        }
    }

    void RemoveClientLocked(int fd, bool *out_had_pickup_sub = nullptr) noexcept
    {
        if (out_had_pickup_sub != nullptr) {
            *out_had_pickup_sub = false;
        }
        for (size_t i = 0U; i < clients_.size(); ++i) {
            if (clients_[i].fd == fd) {
                if (out_had_pickup_sub != nullptr) {
                    *out_had_pickup_sub = clients_[i].pickup_subscribed;
                }
                ::close(clients_[i].fd);
                clients_[i] = clients_.back();
                clients_.pop_back();
                return;
            }
        }
    }

    RuntimeSensor *FindSensorLocked(int32_t sensor_id) noexcept
    {
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if (sensors_[i].meta.sensor_id == sensor_id) {
                return &sensors_[i];
            }
        }
        return nullptr;
    }

    RuntimeSensor *FindSensorBySubHalHandleLocked(int32_t subhal_handle) noexcept
    {
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if (sensors_[i].has_subhal && !sensors_[i].alias_uses_rotv &&
                sensors_[i].subhal_handle == subhal_handle) {
                return &sensors_[i];
            }
        }
        return nullptr;
    }

    bool IsHandleStillNeededLocked(int32_t subhal_handle) const noexcept
    {
        for (size_t i = 0U; i < kSensorCount; ++i) {
            if ((sensors_[i].has_subhal || sensors_[i].alias_uses_rotv) &&
                sensors_[i].subhal_handle == subhal_handle) {
                if (sensors_[i].enabled && !sensors_[i].screen_off_suspended) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER &&
                    (backtap_.internal_accel_active || fusion_.internal_acc_active)) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE &&
                    (backtap_.internal_gyro_active || fusion_.internal_gyro_active)) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_ROTATION_VECTOR &&
                    fusion_.internal_rotv_active) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_MAGNETIC_FIELD &&
                    fusion_.internal_mag_active) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY &&
                    fusion_.internal_grav_active) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_BAROMETER &&
                    als_aux_.baro_bg_active) {
                    return true;
                }
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY &&
                    pickup_.prox_internal_active) {
                    return true;
                }
            }
        }
        if (pickup_.activated && pickup_.handle >= 0 && subhal_handle == pickup_.handle) {
            return true;
        }
        if (ambient_cct_.front_cct_activated && als_aux_.cct_handle >= 0 &&
            subhal_handle == als_aux_.cct_handle) {
            return true;
        }
        if (ambient_cct_.back_cct_activated && flicker_.back_cct_handle >= 0 &&
            subhal_handle == flicker_.back_cct_handle) {
            return true;
        }
        return false;
    }

    void HandleClientIo(int fd, short revents) noexcept
    {
        if ((revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 && (revents & POLLIN) == 0) {
            bool had_pickup = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                RemoveClientLocked(fd, &had_pickup);
            }
            if (had_pickup) {
                SyncShubPickupSubscription();
            }
            NotifySim();
            return;
        }

        uint8_t buf[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD];
        ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            bool had_pickup = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                RemoveClientLocked(fd, &had_pickup);
            }
            if (had_pickup) {
                SyncShubPickupSubscription();
            }
            NotifySim();
            return;
        }
        if (static_cast<size_t>(n) < sizeof(struct dijun_sc_hdr24)) {
            bool had_pickup = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                RemoveClientLocked(fd, &had_pickup);
            }
            if (had_pickup) {
                SyncShubPickupSubscription();
            }
            NotifySim();
            return;
        }

        struct dijun_sc_hdr24 hdr {};
        std::memcpy(&hdr, buf, sizeof(hdr));
        size_t plen = static_cast<size_t>(n) - sizeof(hdr);
        if (hdr.magic != DIJUN_SC_WIRE_MAGIC ||
            hdr.version != DIJUN_SC_WIRE_VERSION ||
            hdr.subsys != DIJUN_SC_SUBSYS_SENSOR ||
            hdr.payload_len != plen) {
            bool had_pickup = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                RemoveClientLocked(fd, &had_pickup);
            }
            if (had_pickup) {
                SyncShubPickupSubscription();
            }
            NotifySim();
            return;
        }

        const uint8_t *payload = buf + sizeof(hdr);
        ProcessCommand(fd, hdr, payload, plen);
    }

    void ProcessCommand(int fd, const struct dijun_sc_hdr24 &hdr,
                        const uint8_t *payload, size_t plen) noexcept
    {
        switch (hdr.opcode) {
            case DIJUN_SENSOR_OP_HELLO: {
                struct dijun_sensor_hello_rsp rsp {};
                rsp.backend_kind = active_backend_;
                rsp.sensor_count = static_cast<uint32_t>(kSensorCount);
                CopyStr(rsp.build_tag, sizeof(rsp.build_tag), kBridgeBuildTag);
                (void)SendWireFrame(fd, DIJUN_SENSOR_OP_HELLO, DIJUN_SC_FLAG_RSP,
                                    hdr.seq_id, 0, &rsp, sizeof(rsp));
                break;
            }
            case DIJUN_SENSOR_OP_GET_SENSORS: {
                struct dijun_sensor_meta_wire metas[kSensorCount];
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    for (size_t i = 0U; i < kSensorCount; ++i) {
                        metas[i] = sensors_[i].meta;
                    }
                }
                (void)SendWireFrame(fd, DIJUN_SENSOR_OP_GET_SENSORS, DIJUN_SC_FLAG_RSP,
                                    hdr.seq_id, 0, metas, sizeof(metas));
                break;
            }
            case DIJUN_SENSOR_OP_SET_BATCH: {
                if (plen != sizeof(struct dijun_sensor_batch_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_batch_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                bool forward_subhal = false;
                int32_t subhal_h = -1;
                int64_t eff_ns = 0;
                int64_t eff_report_ns = req.report_ns;
                struct AuxBatchOp {
                    int32_t handle;
                    int64_t eff_ns;
                };
                std::vector<AuxBatchOp> aux_batches;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr || req.sampling_ns < 0 || req.report_ns < 0) {
                        st = -EINVAL;
                    } else {
                        /* Clamp strictly to per-sensor min_delay_ns (fixing 1ms bug) */
                        int64_t min_ns = s->meta.min_delay_ns > 0 ? s->meta.min_delay_ns : 1000000LL;
                        int64_t default_ns = min_ns > 20000000LL ? min_ns : 20000000LL;
                        eff_ns = req.sampling_ns > 0 ? req.sampling_ns : default_ns;
                        if (eff_ns < min_ns) {
                            eff_ns = min_ns;
                        }
                        if (s->meta.max_delay_ns > 0 && s->meta.max_delay_ns >= min_ns &&
                            eff_ns > s->meta.max_delay_ns) {
                            eff_ns = s->meta.max_delay_ns;
                        }
                        s->sampling_ns = eff_ns;
                        s->report_ns = req.report_ns;
                        const int64_t mono_batch = NowNs(CLOCK_MONOTONIC);
                        s->next_due_mono_ns = mono_batch;
                        s->last_client_emit_mono_ns = 0LL;
                        const bool has_subhal_ref =
                            (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL) &&
                            (s->has_subhal || s->alias_uses_rotv) && (s->subhal_handle >= 0);
                        const bool defer_batch_screen_off =
                            has_subhal_ref &&
                            IsNonWakeupScreenOffSuspendableSensor(s->meta.sensor_id) &&
                            (s->subhal_flags & 1U) == 0U &&
                            !KeepImuScreenOffEnabled() &&
                            !IsScreenOnCachedLocked(mono_batch) &&
                            !IsHandleStillNeededLocked(s->subhal_handle);
                        if (has_subhal_ref && !s->screen_off_suspended && !defer_batch_screen_off) {
                            forward_subhal = true;
                            subhal_h = s->subhal_handle;
                            /* Do not let slow client SetBatch downgrade hardware Accel/Gyro/Gravity
                             * while back-tap keepalive or orientation companion/fusion is active! */
                            if (req.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                                if (backtap_.internal_accel_active) {
                                    if (eff_ns > kBackTapAccelDelayNs) {
                                        eff_ns = (kBackTapAccelDelayNs >= min_ns) ? kBackTapAccelDelayNs : min_ns;
                                    }
                                    if (!s->enabled) {
                                        eff_report_ns = kBackTapFifoReportLatencyNs;
                                    } else if (eff_report_ns > kBackTapFifoReportLatencyNs) {
                                        eff_report_ns = kBackTapFifoReportLatencyNs;
                                    }
                                }
                                if (fusion_.internal_acc_active) {
                                    int64_t req_cap = (fusion_.internal_acc_req_ns > 0LL)
                                                          ? fusion_.internal_acc_req_ns
                                                          : kDevOrientCompanionDelayNs;
                                    if (eff_ns > req_cap) {
                                        eff_ns = (req_cap >= min_ns) ? req_cap : min_ns;
                                    }
                                    fusion_.internal_acc_delay_ns = eff_ns;
                                }
                            } else if (req.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE &&
                                       backtap_.internal_gyro_active) {
                                if (eff_ns > kBackTapGyroDelayNs) {
                                    eff_ns = (kBackTapGyroDelayNs >= min_ns) ? kBackTapGyroDelayNs : min_ns;
                                }
                                if (!s->enabled) {
                                    eff_report_ns = kBackTapFifoReportLatencyNs;
                                } else if (eff_report_ns > kBackTapFifoReportLatencyNs) {
                                    eff_report_ns = kBackTapFifoReportLatencyNs;
                                }
                            } else if (req.sensor_id == DIJUN_OHOS_SENSOR_GRAVITY &&
                                       fusion_.internal_grav_active) {
                                if (eff_ns > kDevOrientCompanionDelayNs) {
                                    eff_ns = (kDevOrientCompanionDelayNs >= min_ns)
                                                 ? kDevOrientCompanionDelayNs
                                                 : min_ns;
                                }
                                fusion_.internal_grav_delay_ns = eff_ns;
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                            active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL &&
                            als_aux_.fallback_enabled) {
                            for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                const AlsAuxChannel &ch = als_aux_.channels[i];
                                if (ch.handle >= 0) {
                                    aux_batches.push_back({ch.handle, ClampAuxBatchNs(ch, eff_ns)});
                                }
                            }
                        }
                    }
                }
                if (forward_subhal) {
                    st = CallSubHalBatch(subhal_h, eff_ns, eff_report_ns);
                }
                for (const auto &ab : aux_batches) {
                    (void)CallSubHalBatch(ab.handle, ab.eff_ns, req.report_ns);
                }
                SyncDerivedOrientationDeps();
                WakeSim();
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_ENABLE: {
                if (plen != sizeof(struct dijun_sensor_enable_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_enable_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                bool forward_subhal = false;
                bool subhal_en = false;
                int32_t subhal_h = -1;
                int64_t subhal_batch_ns = 20000000LL;
                int64_t subhal_report_ns = 0LL;
                bool want_en = (req.enable != 0);
                struct AuxToggleOp {
                    size_t idx;
                    const char *label;
                    int32_t handle;
                    int64_t batch_ns;
                    bool enable;
                };
                std::vector<AuxToggleOp> aux_ops;
                bool emit_initial_prox = false;
                struct dijun_sensor_event_wire init_prox_ev {};
                bool emit_initial_als = false;
                struct dijun_sensor_event_wire init_als_ev {};
                bool emit_initial_color = false;
                struct dijun_sensor_event_wire init_color_ev {};
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr) {
                        st = -EINVAL;
                    } else {
                        const bool has_subhal_ref =
                            (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL) &&
                            (s->has_subhal || s->alias_uses_rotv) && (s->subhal_handle >= 0);
                        const bool was_needed = has_subhal_ref ? IsHandleStillNeededLocked(s->subhal_handle) : false;
                        s->enabled = want_en;
                        if (s->enabled) {
                            const int64_t mono_en = NowNs(CLOCK_MONOTONIC);
                            s->next_due_mono_ns = mono_en;
                            s->last_client_emit_mono_ns = 0LL;
                            s->first_event_logged = false;
                            if (has_subhal_ref &&
                                IsNonWakeupScreenOffSuspendableSensor(s->meta.sensor_id) &&
                                (s->subhal_flags & 1U) == 0U &&
                                !KeepImuScreenOffEnabled() &&
                                !IsScreenOnCachedLocked(mono_en)) {
                                s->screen_off_suspended = true;
                            } else {
                                s->screen_off_suspended = false;
                            }
                        } else {
                            s->screen_off_suspended = false;
                        }
                        if (has_subhal_ref) {
                            subhal_h = s->subhal_handle;
                            subhal_batch_ns = (s->sampling_ns > 0) ? s->sampling_ns : 20000000LL;
                            subhal_report_ns = s->report_ns;
                            const bool now_needed = IsHandleStillNeededLocked(subhal_h);
                            if (!was_needed && now_needed) {
                                forward_subhal = true;
                                subhal_en = true;
                            } else if (was_needed && !now_needed) {
                                forward_subhal = true;
                                subhal_en = false;
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER && backtap_.internal_accel_active) {
                            backtap_.internal_accel_batched = false;
                        } else if (req.sensor_id == DIJUN_OHOS_SENSOR_GYROSCOPE && backtap_.internal_gyro_active) {
                            backtap_.internal_gyro_batched = false;
                        } else if (req.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT ||
                                   req.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                            backtap_.screen_cache_mono_ns = 0LL;
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION) {
                            ResetDevOrientDeadzoneLocked(false);
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_BAROMETER && want_en) {
                            als_aux_.baro_bg_active = false;
                            als_aux_.baro_bg_need_deact = false;
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                            als_aux_.opt_prox_near = false;
                            als_aux_.prox_had_clear = false;
                            als_aux_.prox_near = als_aux_.hw_prox_near;
                            if (want_en) {
                                const uint32_t cur_be = active_backend_.load(std::memory_order_acquire);
                                const bool allow_init_prox =
                                    (cur_be == DIJUN_SENSOR_BACKEND_SUBHAL) || (cfg_.requested_backend == 1);
                                if (allow_init_prox) {
                                    /* Immediately publish initial proximity state (0.0f=NEAR, 5.0f=FAR, 4B)
                                     * so .115 RunningLockMgr::ProximityController synchronizes without delay. */
                                    emit_initial_prox = true;
                                    init_prox_ev.sensor_id = DIJUN_OHOS_SENSOR_PROXIMITY;
                                    init_prox_ev.version = 1;
                                    init_prox_ev.timestamp_ns = NowNs(CLOCK_BOOTTIME);
                                    init_prox_ev.option = s->option;
                                    init_prox_ev.mode = s->mode;
                                    init_prox_ev.data_len = sizeof(float);
                                    init_prox_ev.values[0] = (als_aux_.prox_initialized && als_aux_.prox_near) ? 0.0f : 5.0f;
                                    BridgeDiagLog("prox-enable-init near=%d val=%.1f dataLen=%u",
                                                  (als_aux_.prox_initialized && als_aux_.prox_near) ? 1 : 0,
                                                  init_prox_ev.values[0], init_prox_ev.data_len);
                                } else {
                                    BridgeDiagLog("prox-enable-init-deferred reason=subhal_not_ready req_backend=%d active_backend=%u",
                                                  cfg_.requested_backend, cur_be);
                                }
                            }
                            RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
                            RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
                            const bool any_aux_en = want_en ||
                                                    (als_rt != nullptr && als_rt->enabled) ||
                                                    (col_rt != nullptr && col_rt->enabled);
                            if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL && als_aux_.fallback_enabled) {
                                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                    AlsAuxChannel &ch = als_aux_.channels[i];
                                    if (ch.handle >= 0 && ch.activated != any_aux_en) {
                                        aux_ops.push_back({
                                            i, ch.label, ch.handle,
                                            ClampAuxBatchNs(ch, 50000000LL), any_aux_en
                                        });
                                        if (!any_aux_en) {
                                            ch.activated = false;
                                        }
                                    }
                                }
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_COLOR) {
                            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
                            als_aux_.last_color_emit_mono_ns = 0LL;
                            als_aux_.last_color_back_lux = -1.0f;
                            als_aux_.color_enable_mono_ns = want_en ? mono_now : 0LL;
                            if (want_en) {
                                const uint32_t cur_be = active_backend_.load(std::memory_order_acquire);
                                const bool allow_init_color =
                                    (cur_be == DIJUN_SENSOR_BACKEND_SUBHAL) || (cfg_.requested_backend == 1);
                                /* STRICT ORDERING BARRIER: Never let COLOR(14)/backLux initialize
                                 * DisplayPowerBrightness fusion before real front ALS(5) reports! */
                                if (allow_init_color && als_aux_.front_emitted_in_session) {
                                    const float front_lux = als_aux_.has_emitted
                                                                ? als_aux_.last_emitted_lux
                                                                : als_aux_.persistent_front_lux;
                                    const float back_lux = ResolveBackLuxForColorLocked(mono_now, front_lux);
                                    emit_initial_color = true;
                                    init_color_ev.sensor_id = DIJUN_OHOS_SENSOR_COLOR;
                                    init_color_ev.version = 1;
                                    init_color_ev.timestamp_ns = NowNs(CLOCK_BOOTTIME);
                                    init_color_ev.option = s->option;
                                    init_color_ev.mode = s->mode;
                                    FillColorEventPayload(init_color_ev, als_aux_.last_cct_kelvin, front_lux, back_lux);
                                    als_aux_.last_color_emit_mono_ns = mono_now;
                                    als_aux_.last_color_back_lux = back_lux;
                                    als_aux_.color_deferred_until_front = false;
                                    BridgeDiagLog("color-enable-init cct=%.1f front=%.2f back=%.2f dataLen=%u",
                                                  init_color_ev.values[0], front_lux, back_lux, init_color_ev.data_len);
                                } else {
                                    als_aux_.color_deferred_until_front = true;
                                    BridgeDiagLog("color-enable-deferred waiting-for-front-als5 req_backend=%d active_backend=%u",
                                                  cfg_.requested_backend, cur_be);
                                }
                            } else {
                                als_aux_.color_deferred_until_front = false;
                            }
                            RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
                            RuntimeSensor *prox_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
                            const bool any_als_color_en = want_en ||
                                                          (als_rt != nullptr && als_rt->enabled) ||
                                                          (prox_rt != nullptr && prox_rt->enabled);
                            if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL && als_aux_.fallback_enabled) {
                                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                    AlsAuxChannel &ch = als_aux_.channels[i];
                                    if (ch.handle >= 0 && ch.activated != any_als_color_en) {
                                        aux_ops.push_back({
                                            i, ch.label, ch.handle,
                                            ClampAuxBatchNs(ch, s->sampling_ns), any_als_color_en
                                        });
                                        if (!any_als_color_en) {
                                            ch.activated = false;
                                        }
                                    }
                                }
                            }
                        }
                        if (req.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                            const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
                            const int64_t boot_now = NowNs(CLOCK_BOOTTIME);
                            RuntimeSensor *col_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
                            RuntimeSensor *prox_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
                            const bool keep_aux_for_color =
                                (!want_en && ((col_rt != nullptr && col_rt->enabled) ||
                                              (prox_rt != nullptr && prox_rt->enabled)));
                            float live_aux_lux = -1.0f;
                            if (want_en) {
                                const AlsAuxChannel &ch_strm = als_aux_.channels[kAuxSlotLightStrm];
                                if (ch_strm.activated &&
                                    EvaluateAuxChannelStateLocked(ch_strm, mono_now, kAlsAuxFreshNs) ==
                                        AlsSampleState::kValidPos &&
                                    ch_strm.last_lux >= 0.01f &&
                                    (als_aux_.als_disable_mono_ns <= 0LL ||
                                     IsStrictlyNewerByNs(ch_strm.last_mono_ns, als_aux_.als_disable_mono_ns))) {
                                    live_aux_lux = CalibrateFrontUnderDisplayLux(ch_strm.last_lux);
                                }
                            }
                            ResetAlsSessionEpochLocked(want_en, keep_aux_for_color, false, mono_now);
                            if (want_en) {
                                /* Fail-Closed production rule: NEVER synthesize fake kAlsDefaultColdStartLux (18.0 lux)
                                 * when running production (--backend=auto / subhal) before real SubHAL hardware samples
                                 * exist! Emitting static 18.0 lux locks Auto Brightness at 7/255 whenever SHUB is slow.
                                 * Only explicit --backend=sim (requested_backend==1) or a verified real SubHAL sample
                                 * (live_aux_lux >= 0 or cached persistent_front_valid) may publish an immediate frame. */
                                if (live_aux_lux >= 0.0f) {
                                    als_aux_.persistent_front_valid = true;
                                    als_aux_.persistent_front_lux = live_aux_lux;
                                    als_aux_.persistent_front_mono_ns = mono_now;
                                }
                                const uint32_t cur_be = active_backend_.load(std::memory_order_acquire);
                                const bool is_explicit_sim = (cfg_.requested_backend == 1);
                                const bool cached_front_usable =
                                    als_aux_.persistent_front_valid &&
                                    ((live_aux_lux >= 0.01f) || (als_aux_.persistent_front_lux >= 0.01f));
                                const bool subhal_ready_with_real_lux =
                                    (cur_be == DIJUN_SENSOR_BACKEND_SUBHAL) &&
                                    cached_front_usable;
                                if (!is_explicit_sim && !subhal_ready_with_real_lux) {
                                    als_aux_.bootstrap_awaiting_real_hw = true;
                                    als_aux_.stale_bootstrap = true;
                                    als_aux_.color_force_override = false;
                                    BridgeDiagLog("als-enable-init-suppressed reason=%s req_backend=%d active_backend=%u cached=%d",
                                                  (cur_be != DIJUN_SENSOR_BACKEND_SUBHAL)
                                                      ? "subhal_not_ready"
                                                      : (als_aux_.persistent_front_valid ? "zero_cache_awaiting_hw"
                                                                                         : "awaiting_first_hw_lux"),
                                                  cfg_.requested_backend, cur_be,
                                                  als_aux_.persistent_front_valid ? 1 : 0);
                                } else {
                                    const int64_t stale_ns = ResolveAlsStaleBootstrapNs();
                                    int64_t cache_age = 0LL;
                                    const bool cache_age_stale =
                                        !als_aux_.persistent_front_valid ||
                                        !SafeElapsedNs(mono_now, als_aux_.persistent_front_mono_ns, &cache_age) ||
                                        (cache_age >= stale_ns);
                                    int64_t off_dur = 0LL;
                                    const bool off_dur_stale =
                                        (als_aux_.als_disable_mono_ns > 0LL) &&
                                        (!SafeElapsedNs(mono_now, als_aux_.als_disable_mono_ns, &off_dur) ||
                                         off_dur >= stale_ns);
                                    als_aux_.bootstrap_awaiting_real_hw = (live_aux_lux < 0.0f);
                                    als_aux_.stale_bootstrap = (live_aux_lux < 0.0f) && (cache_age_stale || off_dur_stale);
                                    als_aux_.color_force_override = false;

                                    const float init_front_lux = als_aux_.persistent_front_valid
                                                                     ? als_aux_.persistent_front_lux
                                                                     : kAlsDefaultColdStartLux;
                                    const float init_cct = als_aux_.persistent_front_cct;
                                    emit_initial_als = true;
                                    init_als_ev.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
                                    init_als_ev.version = 1;
                                    init_als_ev.timestamp_ns = boot_now;
                                    init_als_ev.option = s->option;
                                    init_als_ev.mode = s->mode;
                                    init_als_ev.values[0] = init_front_lux;
                                    init_als_ev.values[1] = init_cct;
                                    init_als_ev.values[2] = 2.0f;
                                    init_als_ev.data_len = 3U * sizeof(float);

                                    als_aux_.has_emitted = true;
                                    als_aux_.front_emitted_in_session = true;
                                    als_aux_.last_emitted_lux = init_front_lux;
                                    als_aux_.smooth_lux = init_front_lux;
                                    als_aux_.target_lux = init_front_lux;
                                    als_aux_.last_emit_mono_ns = mono_now;
                                    als_aux_.last_smooth_mono_ns = mono_now;
                                    BridgeDiagLog("als-enable-init-front lux=%.2f cct=%.1f cached=%d stale=%d",
                                                  init_front_lux, init_cct,
                                                  als_aux_.persistent_front_valid ? 1 : 0,
                                                  als_aux_.stale_bootstrap ? 1 : 0);

                                    /* If COLOR(14) was enabled earlier and deferred waiting for front ALS(5),
                                     * build its companion frame NOW so it emits strictly AFTER init_als_ev! */
                                    if (col_rt != nullptr && col_rt->enabled && als_aux_.color_deferred_until_front) {
                                        const float back_lux = ResolveBackLuxForColorLocked(mono_now, init_front_lux);
                                        emit_initial_color = true;
                                        init_color_ev.sensor_id = DIJUN_OHOS_SENSOR_COLOR;
                                        init_color_ev.version = 1;
                                        init_color_ev.timestamp_ns = boot_now + 1000000LL; /* +1ms strictly after sid=5 */
                                        init_color_ev.option = col_rt->option;
                                        init_color_ev.mode = col_rt->mode;
                                        FillColorEventPayload(init_color_ev, init_cct, init_front_lux, back_lux);
                                        als_aux_.last_color_emit_mono_ns = mono_now;
                                        als_aux_.last_color_back_lux = back_lux;
                                        als_aux_.color_deferred_until_front = false;
                                    }
                                }
                            } else {
                                als_aux_.als_disable_mono_ns = mono_now;
                                als_aux_.bootstrap_awaiting_real_hw = false;
                                als_aux_.stale_bootstrap = false;
                                als_aux_.color_force_override = false;
                            }
                            const bool want_aux = want_en || keep_aux_for_color;
                            if (active_backend_ == DIJUN_SENSOR_BACKEND_SUBHAL &&
                                (want_aux ? als_aux_.fallback_enabled : true)) {
                                for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
                                    AlsAuxChannel &ch = als_aux_.channels[i];
                                    if (ch.handle >= 0 && ch.activated != want_aux) {
                                        aux_ops.push_back({
                                            i, ch.label, ch.handle,
                                            ClampAuxBatchNs(ch, s->sampling_ns), want_aux
                                        });
                                        if (!want_aux) {
                                            ch.activated = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (forward_subhal) {
                    if (subhal_en) {
                        (void)CallSubHalBatch(subhal_h, subhal_batch_ns, subhal_report_ns);
                    }
                    st = CallSubHalActivate(subhal_h, subhal_en);
                    if (st == 0 && subhal_en) {
                        (void)CallSubHalFlush(subhal_h);
                    }
                }
                for (const auto &op : aux_ops) {
                    if (op.enable) {
                        (void)CallSubHalBatch(op.handle, op.batch_ns, 0LL);
                    }
                    int32_t arc = CallSubHalActivate(op.handle, op.enable);
                    if (op.enable && arc == 0) {
                        {
                            std::lock_guard<std::mutex> lk(mu_);
                            als_aux_.channels[op.idx].activated = true;
                            als_aux_.aux_activate_mono_ns = NowNs(CLOCK_MONOTONIC);
                        }
                        (void)CallSubHalFlush(op.handle);
                    }
                    BridgeDiagLog("als-aux-activate name=%s h=%d en=%d rc=%d",
                                  op.label, op.handle, op.enable ? 1 : 0, arc);
                }
                SyncScreenStateDependentSubHal(QueryEffectiveScreenOn());
                WakeSim();
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                if (emit_initial_prox && st == 0) {
                    BroadcastEvent(init_prox_ev);
                }
                /* Strictly broadcast front ALS(5) BEFORE any companion COLOR(14)! */
                if (emit_initial_als && st == 0) {
                    BroadcastEvent(init_als_ev);
                }
                if (emit_initial_color && st == 0) {
                    BroadcastEvent(init_color_ev);
                }
                break;
            }
            case DIJUN_SENSOR_OP_SET_MODE: {
                if (plen != sizeof(struct dijun_sensor_mode_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_mode_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr) {
                        st = -EINVAL;
                    } else {
                        s->mode = req.mode;
                    }
                }
                if (st == 0) {
                    NotifySim();
                }
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_SET_OPTION: {
                if (plen != sizeof(struct dijun_sensor_option_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_option_req req {};
                std::memcpy(&req, payload, sizeof(req));
                int32_t st = 0;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    RuntimeSensor *s = FindSensorLocked(req.sensor_id);
                    if (s == nullptr) {
                        st = -EINVAL;
                    } else {
                        s->option = req.option;
                    }
                }
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, st, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_SUBSCRIBE: {
                if (plen != sizeof(struct dijun_sensor_subscribe_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_subscribe_req req {};
                std::memcpy(&req, payload, sizeof(req));
                if (req.subscribe != 0) {
                    /* P1-17: emit SUBSCRIBE RSP strictly BEFORE flipping c.subscribed and waking sim
                     * so no async EVENT packet can race ahead of the SUBSCRIBE response frame. */
                    if (SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, nullptr, 0U)) {
                        {
                            std::lock_guard<std::mutex> lk(mu_);
                            for (auto &c : clients_) {
                                if (c.fd == fd) {
                                    c.subscribed = true;
                                    c.group_id = req.group_id;
                                    break;
                                }
                            }
                        }
                        WakeSim();
                    }
                } else {
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        for (auto &c : clients_) {
                            if (c.fd == fd) {
                                c.subscribed = false;
                                c.group_id = req.group_id;
                                break;
                            }
                        }
                    }
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, nullptr, 0U);
                }
                break;
            }
            case DIJUN_SENSOR_OP_INJECT_EVENT: {
                if (plen != sizeof(struct dijun_sensor_event_wire)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_sensor_event_wire ev {};
                std::memcpy(&ev, payload, sizeof(ev));
                if (ev.timestamp_ns == 0) {
                    ev.timestamp_ns = NowNs(CLOCK_BOOTTIME);
                }
                if (ev.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
                    const bool is_near = IsFiniteFloat(ev.values[0]) && (ev.values[0] >= 0.0f) && (ev.values[0] < 2.5f);
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        als_aux_.prox_initialized = true;
                        als_aux_.hw_prox_near = is_near;
                        als_aux_.prox_near = is_near;
                        als_aux_.prox_last_change_mono_ns = NowNs(CLOCK_MONOTONIC);
                    }
                    ev.values[0] = is_near ? 0.0f : 5.0f;
                    ev.data_len = sizeof(float);
                }
                BroadcastEvent(ev);
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, nullptr, 0U);
                break;
            }
            case DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP: {
                if (plen != sizeof(struct dijun_pickup_subscribe_req)) {
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -EINVAL, nullptr, 0U);
                    break;
                }
                struct dijun_pickup_subscribe_req req {};
                std::memcpy(&req, payload, sizeof(req));
                struct dijun_pickup_subscribe_rsp rsp {};
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    const bool subhal_ready =
                        (active_backend_.load(std::memory_order_acquire) == DIJUN_SENSOR_BACKEND_SUBHAL);
                    rsp.hw_pickup_available = (subhal_ready && pickup_.available) ? 1U : 0U;
                }
                if (req.enable != 0U) {
                    /* Send RSP strictly BEFORE activating pickup subscription so no 0x0081 frame
                     * can race ahead of the 0x0009 reply on the same SEQPACKET socket. */
                    if (SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, &rsp, sizeof(rsp))) {
                        {
                            std::lock_guard<std::mutex> lk(mu_);
                            backtap_.screen_cache_mono_ns = 0LL;
                            for (auto &c : clients_) {
                                if (c.fd == fd) {
                                    c.pickup_subscribed = true;
                                    break;
                                }
                            }
                        }
                        SyncShubPickupSubscription();
                    }
                } else {
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        backtap_.screen_cache_mono_ns = 0LL;
                        for (auto &c : clients_) {
                            if (c.fd == fd) {
                                c.pickup_subscribed = false;
                                break;
                            }
                        }
                    }
                    SyncShubPickupSubscription();
                    (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, 0, &rsp, sizeof(rsp));
                }
                break;
            }
            default:
                (void)SendWireFrame(fd, hdr.opcode, DIJUN_SC_FLAG_RSP, hdr.seq_id, -ENOSYS, nullptr, 0U);
                break;
        }
    }

    void NotifySimLocked() noexcept
    {
        sim_cv_.NotifyAll();
    }

    void NotifySim() noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        sim_cv_.NotifyAll();
    }

    void WakeSim() noexcept
    {
        WakeMainLoop();
        NotifySim();
    }

    void BroadcastEvent(const struct dijun_sensor_event_wire &ev) noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        uint32_t seq = ++event_seq_;
        for (const auto &c : clients_) {
            if (c.subscribed && c.fd >= 0) {
                (void)SendWireFrame(c.fd, DIJUN_SENSOR_OP_EVENT, DIJUN_SC_FLAG_EVENT,
                                    seq, 0, &ev, sizeof(ev));
            }
        }
    }

    void BroadcastInternalProxToPickupClients(const struct dijun_sensor_event_wire &ev) noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        const uint32_t seq = ++event_seq_;
        for (const auto &c : clients_) {
            if (c.subscribed && c.pickup_subscribed && c.fd >= 0) {
                (void)SendWireFrameNonBlocking(c.fd, DIJUN_SENSOR_OP_EVENT, DIJUN_SC_FLAG_EVENT,
                                               seq, 0, &ev, sizeof(ev), nullptr);
            }
        }
    }

    void BroadcastPickupEvent(const struct dijun_pickup_event_wire &pev) noexcept
    {
        bool wake_main = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            const uint32_t seq = ++event_seq_;
            for (auto &c : clients_) {
                if (!c.pickup_subscribed || c.fd < 0) {
                    continue;
                }
                int send_err = 0;
                if (!SendWireFrameNonBlocking(c.fd, DIJUN_SENSOR_OP_PICKUP_EVENT, DIJUN_SC_FLAG_EVENT,
                                              seq, 0, &pev, sizeof(pev), &send_err)) {
                    c.pickup_subscribed = false;
                    ++pickup_.dropped_sub_cnt;
                    wake_main = true;
                    BridgeDiagLog("shub-pickup-drop-sub fd=%d uid=%u err=%d",
                                  c.fd, static_cast<unsigned>(c.uid), send_err);
                }
            }
        }
        if (wake_main) {
            /* NEVER call SyncShubPickupSubscription() / CallSubHalActivate() synchronously from
             * BroadcastPickupEvent() (which runs on xr_sensor_hal.so's HubManager callback thread
             * where HubSensor::deactivate() -> HubManager::sendRequest(wait_resp=1) self-deadlocks).
             * Wake RunLoop so deactivation runs cleanly on the main loop thread. */
            WakeMainLoop();
        }
    }

    struct dijun_sensor_event_wire BuildSynthSampleLocked(RuntimeSensor &s, int64_t boot_ns) noexcept
    {
        struct dijun_sensor_event_wire ev {};
        ev.sensor_id = s.meta.sensor_id;
        ev.version = 1;
        ev.timestamp_ns = boot_ns;
        ev.option = s.option;
        ev.mode = s.mode;

        const uint64_t n = s.emitted_count++;
        switch (s.meta.sensor_id) {
            case DIJUN_OHOS_SENSOR_ACCELEROMETER: {
                bool landscape = false;
                if (cfg_.posture == PostureMode::kLandscape) {
                    landscape = true;
                } else if (cfg_.posture == PostureMode::kCycle && cfg_.switch_frames > 0U) {
                    landscape = ((n / cfg_.switch_frames) % 2ULL) == 1ULL;
                }
                const float micro_ripple = 0.01f * static_cast<float>(static_cast<int>(n % 5ULL) - 2);
                if (!landscape) {
                    ev.values[0] = 0.02f + micro_ripple;
                    ev.values[1] = 9.80665f;
                    ev.values[2] = 0.12f;
                } else {
                    ev.values[0] = 9.80665f;
                    ev.values[1] = 0.02f + micro_ripple;
                    ev.values[2] = 0.12f;
                }
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_GYROSCOPE: {
                ev.values[0] = 0.002f;
                ev.values[1] = -0.001f;
                ev.values[2] = 0.0005f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_AMBIENT_LIGHT: {
                static constexpr float kLuxSteps[4] = {60.0f, 140.0f, 240.0f, 90.0f};
                uint32_t step = (cfg_.switch_frames > 0U)
                                    ? static_cast<uint32_t>((n / (cfg_.switch_frames / 2U + 1U)) % 4ULL)
                                    : static_cast<uint32_t>(n % 4ULL);
                ev.values[0] = kLuxSteps[step] + static_cast<float>(n % 5ULL);
                ev.values[1] = 5200.0f;
                ev.values[2] = 2.0f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD: {
                ev.values[0] = 22.4f;
                ev.values[1] = -6.8f;
                ev.values[2] = -41.2f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_BAROMETER: {
                ev.values[0] = 1013.25f;
                ev.values[1] = 24.8f;
                ev.data_len = 2U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_COLOR: {
                FillColorEventPayload(ev, 5200.0f, 140.0f, 140.0f);
                break;
            }
            case DIJUN_OHOS_SENSOR_ORIENTATION: {
                ev.values[0] = static_cast<float>((n * 5ULL) % 360ULL);
                ev.values[1] = 0.5f;
                ev.values[2] = -0.2f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_GRAVITY: {
                ev.values[0] = 0.0f;
                ev.values[1] = 9.80665f;
                ev.values[2] = 0.0f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION: {
                ev.values[0] = 0.01f;
                ev.values[1] = -0.01f;
                ev.values[2] = 0.02f;
                ev.data_len = 3U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR:
            case DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR: {
                ev.values[0] = 0.0f;
                ev.values[1] = 0.0f;
                ev.values[2] = 0.0f;
                ev.values[3] = 1.0f;
                ev.data_len = 4U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED: {
                ev.values[0] = 22.4f;
                ev.values[1] = -6.8f;
                ev.values[2] = -41.2f;
                ev.values[3] = 0.5f;
                ev.values[4] = -0.2f;
                ev.values[5] = 0.1f;
                ev.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED: {
                ev.values[0] = 0.002f;
                ev.values[1] = -0.001f;
                ev.values[2] = 0.0005f;
                ev.values[3] = 0.0001f;
                ev.values[4] = -0.0001f;
                ev.values[5] = 0.00005f;
                ev.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED: {
                ev.values[0] = 0.02f;
                ev.values[1] = 9.80665f;
                ev.values[2] = 0.12f;
                ev.values[3] = 0.01f;
                ev.values[4] = -0.01f;
                ev.values[5] = 0.005f;
                ev.data_len = 6U * sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_PROXIMITY: {
                ev.values[0] = (als_aux_.prox_initialized && als_aux_.prox_near) ? 0.0f : 5.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_SAR:
            case DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION:
            case DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION: {
                ev.values[0] = 1.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION: {
                ev.values[0] = 0.0f;
                ev.data_len = sizeof(float);
                break;
            }
            case DIJUN_OHOS_SENSOR_PEDOMETER:
            default: {
                ev.values[0] = static_cast<float>(100ULL + n);
                ev.data_len = sizeof(float);
                break;
            }
        }
        return ev;
    }

    static void *SimThreadEntry(void *arg) noexcept
    {
#ifdef __linux__
        (void)::pthread_setname_np(::pthread_self(), "dijun_sns_sim");
#endif
        static_cast<SensorBridgeServer *>(arg)->SimLoop();
        return nullptr;
    }

    bool HasAnyFreshAlsOpticalSampleLocked(int64_t mono_now) const noexcept
    {
        if (IsPrimaryAlsFreshLocked(mono_now, kAlsPrimaryFreshNs)) {
            return true;
        }
        for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
            if (IsAuxChannelFreshLocked(als_aux_.channels[i], mono_now, kAlsAuxFreshNs)) {
                return true;
            }
        }
        return false;
    }

    bool HasSubscribedClientLocked() const noexcept
    {
        for (const auto &c : clients_) {
            if (c.subscribed) {
                return true;
            }
        }
        return false;
    }

    bool ShouldEmitSteadyAlsHeartbeatLocked(int64_t mono_now) noexcept
    {
        if (!als_aux_.fallback_enabled || !als_aux_.has_emitted) {
            return false;
        }
        const RuntimeSensor *als_rt = FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
        if (als_rt == nullptr || !als_rt->enabled) {
            return false;
        }
        if (!HasSubscribedClientLocked()) {
            return false;
        }
        return IsScreenOnCachedLocked(mono_now);
    }

    bool SimHasActiveSynthWorkLocked(int64_t mono_now, bool *out_is_sim_mode,
                                     int64_t *out_wait_ns = nullptr) noexcept
    {
        if (out_wait_ns != nullptr) {
            *out_wait_ns = 100000000LL;
        }
        if (!HasSubscribedClientLocked()) {
            als_aux_.sim_steady_hb_armed = false;
            if (out_is_sim_mode != nullptr) *out_is_sim_mode = false;
            return false;
        }
        const uint32_t backend = active_backend_.load(std::memory_order_acquire);
        if (backend == DIJUN_SENSOR_BACKEND_SIM && cfg_.requested_backend == 1) {
            if (out_is_sim_mode != nullptr) *out_is_sim_mode = true;
            for (size_t i = 0U; i < kSensorCount; ++i) {
                const RuntimeSensor &s = sensors_[i];
                if (!s.enabled) {
                    continue;
                }
                if (s.meta.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY &&
                    s.mode == DIJUN_SENSOR_MODE_ON_CHANGE && s.emitted_count > 0ULL) {
                    continue;
                }
                return true;
            }
            return false;
        }
        if (backend == DIJUN_SENSOR_BACKEND_SUBHAL) {
            if (out_is_sim_mode != nullptr) *out_is_sim_mode = false;
            if (!IsScreenOnCachedLocked(mono_now)) {
                als_aux_.sim_steady_hb_armed = false;
                if (out_wait_ns != nullptr) {
                    *out_wait_ns = static_cast<int64_t>(kRunLoopPollScreenOffMs) * 1000000LL;
                }
                return false;
            }
            const RuntimeSensor *als = nullptr;
            const RuntimeSensor *col = nullptr;
            for (size_t i = 0U; i < kSensorCount; ++i) {
                if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                    als = &sensors_[i];
                } else if (sensors_[i].meta.sensor_id == DIJUN_OHOS_SENSOR_COLOR) {
                    col = &sensors_[i];
                }
            }
            const int64_t heartbeat_ns = ResolveAlsHeartbeatNs();
            bool need_work = false;
            bool steady_hb_armed = false;
            int64_t wait_ns = heartbeat_ns;
            if (als != nullptr && als->enabled && als_aux_.fallback_enabled) {
                if (als_aux_.smooth_pending || HasPendingAlsDebounceLocked(mono_now)) {
                    need_work = true;
                    if (40000000LL < wait_ns) wait_ns = 40000000LL;
                } else if (ShouldEmitSteadyAlsHeartbeatLocked(mono_now)) {
                    need_work = true;
                    steady_hb_armed = true;
                    const bool final_snap =
                        AbsDiff(als_aux_.smooth_lux, als_aux_.last_emitted_lux) >= 0.05f;
                    int64_t target_gap = heartbeat_ns;
                    if (final_snap) {
                        int64_t min_emit = als->sampling_ns;
                        if (min_emit < kAlsAuxMinEmitNs) min_emit = kAlsAuxMinEmitNs;
                        if (min_emit > kAlsAuxMaxEmitNs) min_emit = kAlsAuxMaxEmitNs;
                        if (min_emit < target_gap) target_gap = min_emit;
                    }
                    int64_t emit_el = 0LL;
                    if (!SafeElapsedNs(mono_now, als_aux_.last_emit_mono_ns, &emit_el)) {
                        emit_el = (als_aux_.last_emit_mono_ns <= 0LL) ? target_gap : 0LL;
                    }
                    int64_t rem = target_gap - emit_el;
                    int64_t w = (rem > 10000000LL) ? rem : 20000000LL;
                    if (w < wait_ns) wait_ns = w;
                } else if (HasAnyFreshAlsOpticalSampleLocked(mono_now) && !als_aux_.sim_aux_exhausted &&
                           (!als_aux_.has_emitted || als_aux_.aux_emit_count < 2U)) {
                    need_work = true;
                    if (als_aux_.has_emitted) {
                        int64_t emit_el = 0LL;
                        if (!SafeElapsedNs(mono_now, als_aux_.last_emit_mono_ns, &emit_el)) {
                            emit_el = (als_aux_.last_emit_mono_ns <= 0LL) ? heartbeat_ns : 0LL;
                        }
                        int64_t rem = heartbeat_ns - emit_el;
                        int64_t w = (rem > 10000000LL) ? rem : 40000000LL;
                        if (w < wait_ns) wait_ns = w;
                    } else if (40000000LL < wait_ns) {
                        wait_ns = 40000000LL;
                    }
                }
            }
            als_aux_.sim_steady_hb_armed = steady_hb_armed;
            if (col != nullptr && col->enabled) {
                const bool color_has_front_lux =
                    (cfg_.requested_backend == 1) || als_aux_.has_emitted || als_aux_.persistent_front_valid;
                if (color_has_front_lux && CanEmitColorLocked(mono_now)) {
                    if (als_aux_.last_color_emit_mono_ns <= 0LL ||
                        als_aux_.color_deferred_until_front ||
                        als_aux_.color_force_override) {
                        need_work = true;
                        if (40000000LL < wait_ns) wait_ns = 40000000LL;
                    }
                } else if (color_has_front_lux && !als_aux_.front_emitted_in_session &&
                           !(als != nullptr && als->enabled) &&
                           als_aux_.color_enable_mono_ns > 0LL) {
                    int64_t col_el = 0LL;
                    int64_t rem = SafeElapsedNs(mono_now, als_aux_.color_enable_mono_ns, &col_el)
                                      ? (kAlsColorStandaloneWaitNs - col_el)
                                      : kAlsColorStandaloneWaitNs;
                    int64_t w = (rem > 5000000LL) ? rem : 5000000LL;
                    need_work = true;
                    if (w < wait_ns) wait_ns = w;
                }
            }
            if (out_wait_ns != nullptr) {
                *out_wait_ns = wait_ns;
            }
            return need_work;
        }
        if (out_is_sim_mode != nullptr) *out_is_sim_mode = false;
        return false;
    }

    void SimLoop() noexcept
    {
        std::vector<struct dijun_sensor_event_wire> due_events;
        due_events.reserve(kSensorCount);

        while (!IsStopping()) {
            due_events.clear();
            int64_t sleep_ns = 50000000LL;
            bool should_timed_wait = false;

            {
                std::lock_guard<std::mutex> lk(mu_);
                bool is_sim_mode = false;
                while (!IsStopping() &&
                       !SimHasActiveSynthWorkLocked(NowNs(CLOCK_MONOTONIC), &is_sim_mode)) {
                    sim_idle_waits_.fetch_add(1ULL, std::memory_order_relaxed);
                    sim_cv_.Wait(mu_);
                }
                if (IsStopping()) {
                    break;
                }
                sim_loop_iters_.fetch_add(1ULL, std::memory_order_relaxed);

                const int64_t mono_now = NowNs(CLOCK_MONOTONIC);
                const int64_t boot_now = NowNs(CLOCK_BOOTTIME);
                if (is_sim_mode) {
                    for (size_t i = 0U; i < kSensorCount; ++i) {
                        RuntimeSensor &s = sensors_[i];
                        if (!s.enabled) {
                            continue;
                        }
                        if (s.meta.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY &&
                            s.mode == DIJUN_SENSOR_MODE_ON_CHANGE && s.emitted_count > 0ULL) {
                            continue;
                        }
                        int64_t period = s.sampling_ns > 0 ? s.sampling_ns : 20000000LL;
                        if (s.next_due_mono_ns <= 0 || mono_now >= s.next_due_mono_ns) {
                            due_events.push_back(BuildSynthSampleLocked(s, boot_now));
                            s.next_due_mono_ns = mono_now + period;
                        }
                        int64_t rem = s.next_due_mono_ns - mono_now;
                        if (rem < sleep_ns) {
                            sleep_ns = rem > 500000LL ? rem : 500000LL;
                        }
                    }
                    should_timed_wait = SimHasActiveSynthWorkLocked(mono_now, &is_sim_mode);
                } else if (active_backend_.load(std::memory_order_acquire) == DIJUN_SENSOR_BACKEND_SUBHAL) {
                    struct dijun_sensor_event_wire fused_w {};
                    const bool emitted_als = MaybeBuildAuxFusedAlsLocked(0LL, boot_now, mono_now, &fused_w);
                    if (emitted_als) {
                        due_events.push_back(fused_w);
                    } else if (!als_aux_.smooth_pending &&
                               !HasPendingAlsDebounceLocked(mono_now) &&
                               !ShouldEmitSteadyAlsHeartbeatLocked(mono_now)) {
                        int64_t hb_el = 0LL;
                        if (!als_aux_.has_emitted ||
                            !SafeElapsedNs(mono_now, als_aux_.last_emit_mono_ns, &hb_el) ||
                            hb_el >= ResolveAlsHeartbeatNs()) {
                            /* Optical data absent/unemittable/stale and no active screen-on steady heartbeat:
                             * sleep indefinitely on CV until HandleSubHalEvents() receives a fresh optical sample. */
                            als_aux_.sim_aux_exhausted = true;
                        }
                    }
                    struct dijun_sensor_event_wire color_w {};
                    if (MaybeBuildCompanionColorLocked(0LL, boot_now, mono_now, &color_w)) {
                        due_events.push_back(color_w);
                    }
                    int64_t next_wait_ns = 100000000LL;
                    should_timed_wait = SimHasActiveSynthWorkLocked(mono_now, &is_sim_mode, &next_wait_ns);
                    sleep_ns = next_wait_ns;
                }
            }

            for (const auto &ev : due_events) {
                BroadcastEvent(ev);
            }

            if (should_timed_wait && !IsStopping()) {
                std::lock_guard<std::mutex> lk(mu_);
                bool dummy = false;
                if (!IsStopping() && SimHasActiveSynthWorkLocked(NowNs(CLOCK_MONOTONIC), &dummy)) {
                    sim_cv_.WaitForNs(mu_, sleep_ns);
                }
            }
        }
    }

    BridgeConfig cfg_;
    std::mutex mu_;
    MonotonicCondVar sim_cv_;
    std::atomic<bool> stop_requested_ {false};
    std::atomic<uint64_t> sim_loop_iters_ {0ULL};
    std::atomic<uint64_t> sim_idle_waits_ {0ULL};
    std::mutex uinput_mu_;
    std::mutex subhal_call_mu_;
    int listen_fd_;
    int wake_efd_;
    int loader_wake_efd_ = -1;
    int backtap_uinput_fd_ = -1;
    bool backtap_uinput_is_real_ = false;
    void *subhal_dl_;
    void *subhal_fn_;
    void *subhal_iface_;
    BridgeCallbackObject *cb_obj_;
    std::atomic<uint32_t> active_backend_;
    bool in_probe_child_ = false;
    std::atomic<bool> subhal_reprobe_pending_ {false};
    std::atomic<uint32_t> subhal_reprobe_attempts_ {0U};
    std::atomic<uint32_t> subhal_preflight_timeout_streak_ {0U};
    std::atomic<int64_t> next_subhal_reprobe_mono_ns_ {0LL};
    pthread_t loader_tid_ {};
    bool loader_running_ = false;
    pthread_t sim_tid_ {};
    bool sim_running_;
    uint32_t event_seq_ = 0U;
    AlsAuxHandles als_aux_ {};
    BackTapState backtap_ {};
    OrientationFusionState fusion_ {};
    PedometerBaselineState pedometer_ {};
    FlickerSubState flicker_ {};
    AmbientCctPubState ambient_cct_ {};
    ShubPickupSubState pickup_ {};
    /* DEVICE_ORIENTATION(279) Schmitt-trigger flat deadzone & sensor_rotation.conf state */
    float last_grav_z_ = 0.0f;
    float last_grav_norm_ = 0.0f;
    int64_t last_grav_mono_ns_ = 0LL;
    int64_t last_grav_from_native_mono_ns_ = 0LL;
    int64_t flat_enter_since_mono_ns_ = 0LL;
    int64_t flat_upright_since_mono_ns_ = 0LL;
    bool flat_latched_ = false;
    bool has_valid_dev_orient_ = false;
    float last_valid_dev_orient_ = 0.0f;
    int32_t last_valid_dev_orient_code_ = 0;
    bool has_suppressed_dev_orient_ = false;
    float suppressed_dev_orient_val_ = 0.0f;
    int32_t suppressed_dev_orient_code_ = 0;
    bool flat_exit_pending_valid_ = false;
    float flat_exit_pending_val_ = 0.0f;
    int32_t flat_exit_pending_code_ = 0;
    int64_t flat_exit_pending_since_mono_ns_ = 0LL;
    bool has_held_grav_ = false;
    float held_grav_[3] {0.0f, 0.0f, 0.0f};
    bool flat_grav_hold_enabled_ = false;
    bool dev_orient_swap_90_270_ = true;
    int64_t rot_conf_poll_mono_ns_ = 0LL;
    ino_t rot_conf_ino_ = 0;
    off_t rot_conf_size_ = -1;
    time_t rot_conf_mtime_sec_ = 0;
    long rot_conf_mtime_nsec_ = 0;
    uint64_t dev_orient_suppressed_cnt_ = 0ULL;
    uint64_t dev_orient_invalid_cnt_ = 0ULL;

    /* MOD11-W5: Event-driven screen-on-only landscape dual-speaker L/R rotation producer -> audio.v1 */
    static int AudioV1Rpc(int fd, uint32_t *seq_io, uint16_t opcode,
                          const void *req_pl, uint32_t req_len,
                          void *resp_pl, size_t resp_cap) noexcept
    {
        AudioScHdr24 hdr {};
        hdr.magic = 0x444A5343u; /* "DJSC" */
        hdr.version = 1u;
        hdr.subsys = 4u;         /* DIJUN_SUBSYS_AUDIO */
        hdr.msg_type = 1u;       /* DIJUN_MSG_REQ */
        hdr.opcode = opcode;
        hdr.fd_count = 0u;
        hdr.req_id = ++(*seq_io);
        hdr.payload_len = req_len;
        hdr.status = 0;

        struct iovec iov[2] {};
        iov[0].iov_base = &hdr;
        iov[0].iov_len = sizeof(hdr);
        size_t cnt = 1u;
        if (req_pl && req_len > 0u) {
            iov[1].iov_base = const_cast<void *>(req_pl);
            iov[1].iov_len = req_len;
            cnt = 2u;
        }
        struct msghdr msg {};
        msg.msg_iov = iov;
        msg.msg_iovlen = cnt;
        ssize_t w = -1;
        do {
            w = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
        } while (w < 0 && errno == EINTR);
        if (w != static_cast<ssize_t>(sizeof(hdr) + req_len)) {
            return -EIO;
        }
        struct pollfd pfd { fd, POLLIN, 0 };
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1, 300);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0) {
            return -ETIMEDOUT;
        }
        uint8_t rx[256] {};
        ssize_t r = -1;
        do {
            r = ::recv(fd, rx, sizeof(rx), 0);
        } while (r < 0 && errno == EINTR);
        if (r < static_cast<ssize_t>(sizeof(AudioScHdr24))) {
            return -EPROTO;
        }
        AudioScHdr24 rh {};
        std::memcpy(&rh, rx, sizeof(rh));
        if (rh.magic != 0x444A5343u || rh.status != 0) {
            return (rh.status != 0) ? rh.status : -EPROTO;
        }
        if (resp_pl && resp_cap > 0u) {
            size_t avail = static_cast<size_t>(r) - sizeof(AudioScHdr24);
            size_t cpy = (rh.payload_len < avail) ? rh.payload_len : avail;
            if (cpy > resp_cap) cpy = resp_cap;
            if (cpy > 0u) std::memcpy(resp_pl, rx + sizeof(AudioScHdr24), cpy);
        }
        return 0;
    }

    static bool PushAudioRotationSync(const char *sock_path, uint32_t deg) noexcept
    {
        if (!sock_path || !sock_path[0]) return false;
        int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) return false;
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        if (::strlen(sock_path) >= sizeof(addr.sun_path)) {
            ::close(fd);
            return false;
        }
        std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
        if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            return false;
        }
        uint32_t seq = 0u;
        AudioProfileCfg64 prof {};
        /* Strict read-modify-write: abort if GET_AUDIO_PROFILE fails so user profile is never clobbered */
        int grc = AudioV1Rpc(fd, &seq, 0x0041u /* GET_AUDIO_PROFILE */, nullptr, 0u, &prof, sizeof(prof));
        if (grc != 0) {
            ::close(fd);
            return false;
        }
        prof.rotation_deg = deg;
        int rc = AudioV1Rpc(fd, &seq, 0x0040u /* SET_AUDIO_PROFILE */, &prof, sizeof(prof), nullptr, 0u);
        ::close(fd);
        return (rc == 0);
    }

    static void *AudioRotationWorkerEntry(void *arg) noexcept
    {
        auto *self = static_cast<SensorBridgeServer *>(arg);
        self->AudioRotationWorkerLoop();
        return nullptr;
    }

    static constexpr int64_t kAudioRotRetryCooldownNs = 500000000LL; /* 500ms retry cooldown on boot/IPC failure */

    void AudioRotationWorkerLoop() noexcept
    {
        for (;;) {
            uint32_t target_deg = 0u;
            int64_t req_mono_ns = 0LL;
            char sock_copy[128] {};
            (void)::pthread_mutex_lock(&audio_rot_mu_);
            /* Pure event-driven pthread_cond_wait: ZERO polling, ZERO wakeups when idle/screen-off! */
            while (!audio_rot_stop_ && !audio_rot_pending_) {
                (void)::pthread_cond_wait(&audio_rot_cv_, &audio_rot_mu_);
            }
            if (audio_rot_stop_) {
                (void)::pthread_mutex_unlock(&audio_rot_mu_);
                break;
            }
            target_deg = static_cast<uint32_t>(audio_rot_pending_deg_);
            req_mono_ns = audio_rot_pending_mono_ns_;
            audio_rot_pending_ = false;
            audio_rot_in_flight_ = true;
            audio_rot_in_flight_deg_ = static_cast<int32_t>(target_deg);
            std::snprintf(sock_copy, sizeof(sock_copy), "%s",
                          audio_rot_pending_sock_[0] ? audio_rot_pending_sock_ : kDefaultAudioSockPath);
            (void)::pthread_mutex_unlock(&audio_rot_mu_);

            bool ok = PushAudioRotationSync(sock_copy, target_deg);

            (void)::pthread_mutex_lock(&audio_rot_mu_);
            audio_rot_in_flight_ = false;
            audio_rot_dispatch_cnt_++;
            if (ok) {
                audio_rot_ack_cnt_++;
                audio_rot_last_ack_deg_ = static_cast<int32_t>(target_deg);
                audio_rot_last_fail_deg_ = -1;
            } else {
                audio_rot_last_fail_deg_ = static_cast<int32_t>(target_deg);
                audio_rot_last_fail_mono_ns_ = req_mono_ns;
            }
            (void)::pthread_cond_broadcast(&audio_rot_cv_);
            (void)::pthread_mutex_unlock(&audio_rot_mu_);
        }
    }

    void EnsureAudioRotationWorkerStartedLocked() noexcept
    {
        if (audio_rot_running_ || audio_rot_stop_) return;
        if (::pthread_create(&audio_rot_tid_, nullptr, AudioRotationWorkerEntry, this) == 0) {
#ifdef __linux__
            (void)::pthread_setname_np(audio_rot_tid_, "dijun_sns_arot");
#endif
            audio_rot_running_ = true;
        }
    }

    void StopAudioRotationWorker() noexcept
    {
        bool need_join = false;
        (void)::pthread_mutex_lock(&audio_rot_mu_);
        audio_rot_stop_ = true;
        need_join = audio_rot_running_;
        (void)::pthread_cond_broadcast(&audio_rot_cv_);
        (void)::pthread_mutex_unlock(&audio_rot_mu_);
        if (need_join) {
            (void)::pthread_join(audio_rot_tid_, nullptr);
            (void)::pthread_mutex_lock(&audio_rot_mu_);
            audio_rot_running_ = false;
            (void)::pthread_mutex_unlock(&audio_rot_mu_);
        }
    }

    void MaybeNotifyAudioRotationLocked(int32_t deg, int64_t mono_now) noexcept
    {
        if (deg != 0 && deg != 90 && deg != 180 && deg != 270) return;
        /* #129 hard power invariant: ZERO events, ZERO cond_signal, ZERO IPC when screen is OFF! */
        if (!IsScreenOnCachedLocked(mono_now)) {
            return;
        }
        const char *env_sock = ::getenv("DIJUN_AUDIO_SOCK_PATH");
        const char *sp = (env_sock && env_sock[0]) ? env_sock : kDefaultAudioSockPath;

        (void)::pthread_mutex_lock(&audio_rot_mu_);
        if (audio_rot_last_ack_deg_ == deg && !audio_rot_pending_) {
            (void)::pthread_mutex_unlock(&audio_rot_mu_);
            return;
        }
        if ((audio_rot_pending_ && audio_rot_pending_deg_ == deg) ||
            (audio_rot_in_flight_ && audio_rot_in_flight_deg_ == deg)) {
            (void)::pthread_mutex_unlock(&audio_rot_mu_);
            return;
        }
        if (audio_rot_last_fail_deg_ == deg && mono_now >= audio_rot_last_fail_mono_ns_ &&
            (mono_now - audio_rot_last_fail_mono_ns_) < kAudioRotRetryCooldownNs) {
            (void)::pthread_mutex_unlock(&audio_rot_mu_);
            return;
        }
        audio_rot_has_last_ = true;
        audio_rot_last_deg_ = deg;
        /* Reset any pending gravity hysteresis hold timer so stale pre-transition gravity
         * samples can never fire a phantom rotation right after DEVICE_ORIENTATION updates! */
        audio_grav_cand_deg_ = deg;
        audio_grav_cand_since_ns_ = 0LL;
        EnsureAudioRotationWorkerStartedLocked();
        std::snprintf(audio_rot_pending_sock_, sizeof(audio_rot_pending_sock_), "%s", sp);
        audio_rot_pending_deg_ = deg;
        audio_rot_pending_mono_ns_ = mono_now;
        audio_rot_pending_ = true;
        (void)::pthread_cond_signal(&audio_rot_cv_);
        (void)::pthread_mutex_unlock(&audio_rot_mu_);
    }

    void MaybeUpdateAudioRotationFromGravityLocked(float x, float y, float z, int64_t mono_now) noexcept
    {
        /* Strictly zero work and zero wakeups while screen is OFF */
        if (!IsScreenOnCachedLocked(mono_now)) {
            audio_grav_cand_since_ns_ = 0LL;
            return;
        }
        int32_t cur = audio_rot_has_last_ ? audio_rot_last_deg_ : 0;
        int32_t cand = ComputeHysteresisRotationFromGravity(x, y, z, cur);
        if (cand == cur && audio_rot_has_last_) {
            audio_grav_cand_deg_ = cand;
            audio_grav_cand_since_ns_ = 0LL;
            /* If previous push failed (e.g. audio.v1 not ready at boot), allow cooldown-bounded retry */
            (void)::pthread_mutex_lock(&audio_rot_mu_);
            bool needs_retry = (audio_rot_last_ack_deg_ != cand);
            (void)::pthread_mutex_unlock(&audio_rot_mu_);
            if (needs_retry) {
                MaybeNotifyAudioRotationLocked(cand, mono_now);
            }
            return;
        }
        if (audio_grav_cand_since_ns_ <= 0LL || audio_grav_cand_deg_ != cand) {
            audio_grav_cand_deg_ = cand;
            audio_grav_cand_since_ns_ = mono_now;
            return;
        }
        if (mono_now >= audio_grav_cand_since_ns_ &&
            (mono_now - audio_grav_cand_since_ns_) >= kAudioGravRotHoldNs) {
            audio_grav_cand_since_ns_ = 0LL;
            MaybeNotifyAudioRotationLocked(cand, mono_now);
        }
    }

public:
    void SetScreenOnForTest(bool screen_on, int64_t mono_now) noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        backtap_.cached_screen_on = screen_on;
        backtap_.screen_cache_mono_ns = mono_now;
    }

    void FeedOrientationForTest(float raw_val, int64_t mono_now) noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        float filtered = 0.0f;
        if (FilterDeviceOrientationLocked(raw_val, mono_now, &filtered)) {
            int32_t deg = MapDevOrientValToAudioDeg(filtered);
            if (deg >= 0) MaybeNotifyAudioRotationLocked(deg, mono_now);
        }
    }

    void FeedGravityForTest(float x, float y, float z, int64_t mono_now) noexcept
    {
        std::lock_guard<std::mutex> lk(mu_);
        RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, x, y, z, mono_now);
    }

    bool WaitAudioRotationDispatchesForTest(uint64_t expected_cnt, int timeout_ms) noexcept
    {
        struct timespec ts {};
        (void)::clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += static_cast<long>(timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)::pthread_mutex_lock(&audio_rot_mu_);
        while (audio_rot_dispatch_cnt_ < expected_cnt) {
            int rc = ::pthread_cond_timedwait(&audio_rot_cv_, &audio_rot_mu_, &ts);
            if (rc == ETIMEDOUT) break;
        }
        bool ok = (audio_rot_dispatch_cnt_ >= expected_cnt);
        (void)::pthread_mutex_unlock(&audio_rot_mu_);
        return ok;
    }

    uint64_t GetAudioRotationDispatchCountForTest() noexcept
    {
        (void)::pthread_mutex_lock(&audio_rot_mu_);
        uint64_t c = audio_rot_dispatch_cnt_;
        (void)::pthread_mutex_unlock(&audio_rot_mu_);
        return c;
    }

    int32_t GetAudioRotationLastAckDegForTest() noexcept
    {
        (void)::pthread_mutex_lock(&audio_rot_mu_);
        int32_t d = audio_rot_last_ack_deg_;
        (void)::pthread_mutex_unlock(&audio_rot_mu_);
        return d;
    }

private:
    std::atomic<bool> screen_on_hint_{true};
    bool runloop_screen_known_ = false;
    bool runloop_screen_on_ = true;
    bool audio_rot_has_last_ = false;
    int32_t audio_rot_last_deg_ = 0;
    int32_t audio_grav_cand_deg_ = 0;
    int64_t audio_grav_cand_since_ns_ = 0LL;
    pthread_mutex_t audio_rot_mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t audio_rot_cv_ = PTHREAD_COND_INITIALIZER;
    pthread_t audio_rot_tid_ {};
    bool audio_rot_running_ = false;
    bool audio_rot_stop_ = false;
    bool audio_rot_pending_ = false;
    bool audio_rot_in_flight_ = false;
    int32_t audio_rot_pending_deg_ = 0;
    int32_t audio_rot_in_flight_deg_ = -1;
    int64_t audio_rot_pending_mono_ns_ = 0LL;
    char audio_rot_pending_sock_[128] {};
    int32_t audio_rot_last_fail_deg_ = -1;
    int64_t audio_rot_last_fail_mono_ns_ = 0LL;
    uint64_t audio_rot_dispatch_cnt_ = 0ULL;
    uint64_t audio_rot_ack_cnt_ = 0ULL;
    int32_t audio_rot_last_ack_deg_ = -1;
    std::mutex flicker_io_mu_;
    std::mutex flicker_sync_mu_;
    uint32_t flicker_last_io_seq_ = 0U;
    bool flicker_has_last_io_seq_ = false;
    std::mutex ambient_cct_io_mu_;
    std::mutex ambient_cct_sync_mu_;
    uint32_t ambient_cct_last_io_seq_ = 0U;
    bool ambient_cct_has_last_io_seq_ = false;
    RuntimeSensor sensors_[kSensorCount] {};
    std::vector<ClientConn> clients_;
};

} // namespace

#ifndef DIJUN_SENSOR_BRIDGE_NO_MAIN
int main(int argc, char **argv)
{
    BridgeConfig cfg {};
    bool probe_subhal_only = false;
    unsigned cli_probe_timeout_sec = 0U;
    const char *env_sock = ::getenv("DIJUN_SENSOR_SOCK");
    if (env_sock != nullptr && env_sock[0] != '\0') {
        cfg.sock_path = env_sock;
    }

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (std::strcmp(argv[i], "--subhal-path") == 0 && i + 1 < argc) {
            cfg.subhal_path = argv[++i];
        } else if (std::strcmp(argv[i], "--probe-subhal-only") == 0) {
            probe_subhal_only = true;
        } else if (std::strcmp(argv[i], "--probe-timeout-sec") == 0 && i + 1 < argc) {
            long sv = std::strtol(argv[++i], nullptr, 10);
            if (sv >= 1L && sv <= 60L) {
                cli_probe_timeout_sec = static_cast<unsigned>(sv);
            }
        } else if (std::strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            cfg.ready_file = argv[++i];
        } else if (std::strcmp(argv[i], "--backend=sim") == 0) {
            cfg.requested_backend = 1;
        } else if (std::strcmp(argv[i], "--backend=subhal") == 0) {
            cfg.requested_backend = 2;
        } else if (std::strcmp(argv[i], "--backend=auto") == 0) {
            cfg.requested_backend = 0;
        } else if (std::strcmp(argv[i], "--posture=portrait") == 0) {
            cfg.posture = PostureMode::kPortrait;
        } else if (std::strcmp(argv[i], "--posture=landscape") == 0) {
            cfg.posture = PostureMode::kLandscape;
        } else if (std::strcmp(argv[i], "--posture=cycle") == 0) {
            cfg.posture = PostureMode::kCycle;
        } else if (std::strcmp(argv[i], "--switch-frames") == 0 && i + 1 < argc) {
            cfg.switch_frames = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--quiet") == 0) {
            cfg.quiet = true;
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::printf("Usage: dijun_sensor_bridge [--socket <path>] [--backend=auto|subhal|sim]\n"
                        "                           [--subhal-path <so>] [--probe-subhal-only]\n"
                        "                           [--posture=cycle|portrait|landscape]\n"
                        "                           [--switch-frames <N>] [--ready-file <path>] [--quiet]\n");
            return 0;
        }
    }

    if (probe_subhal_only) {
        unsigned probe_sec = (cli_probe_timeout_sec > 0U) ? cli_probe_timeout_sec : 25U;
        const char *env_sec = ::getenv("DIJUN_SENSOR_PROBE_TIMEOUT_SEC");
        if (env_sec != nullptr && env_sec[0] != '\0') {
            long sv = ::strtol(env_sec, nullptr, 10);
            if (sv >= 1L && sv <= 60L) {
                probe_sec = static_cast<unsigned>(sv);
            }
        }
        (void)::alarm(probe_sec);
        int prc = SensorBridgeServer::ProbeSubHalOnceStatic(cfg.subhal_path);
        ::_exit(prc);
    }

    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);
    std::signal(SIGPIPE, SIG_IGN);

    SensorBridgeServer server(cfg);
    if (!server.Init()) {
        return 1;
    }
    int rc = server.RunLoop();
    server.Shutdown();
    return rc;
}
#endif
