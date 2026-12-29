/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_xring_perf_daemon.c (v2.0 — R5)
 *
 * XRING O1 10-Core 4-Cluster (`policy0/2/4/8`) Frame-Aware Scheduler,
 * `cpuset/top-app` + `cpuset/vip` (`4-9`) Render Thread Binder, and
 * `/sys/class/devfreq/` Coordinated Mali-G925 GPU + DDR + L3 Scaling Daemon.
 *
 * Key Upgrades:
 *  1. Fixes R4 `perf_daemon.log` `ENOENT`: defaults to `/data/vendor/dijun/perf_daemon.log`
 *     (fallback `/data/local/tmp/dijun_xring_perf.log`), pre-writes boot identity banner,
 *     and accepts `--standby-ms` up to `120000 ms`.
 *  2. Exact XRING O1 non-contiguous 4-cluster topology:
 *     - policy0: CPU 0-1 (2x Cortex-A520, 1.80 GHz)
 *     - policy2: CPU 2-3 (2x Cortex-A725, 1.89 GHz)
 *     - policy4: CPU 4-7 (4x Cortex-A725, 3.40 GHz)
 *     - policy8: CPU 8-9 (2x Cortex-X925, 3.90 GHz)
 *  3. Coordinated `/sys/class/devfreq/` discovery & OPP scaling (`INTEL-20261125`):
 *     - Discovers Mali GPU (`gpufreq`/`mali`/`panthor`), DDR (`ddr_devfreq`), and L3 (`l3_devfreq`)
 *       nodes read-only, parses `available_frequencies`, raises `min_freq` (~45-55% OPP) on
 *       touch/heavy-render, and steps down immediately to `opp[0]` on idle/standby.
 *  4. Frame-aware `cpuset` + render thread affinity:
 *     - Binds `render_service`, `composer_host`, `com.ohos.sceneboard`, and active foreground
 *       focus app to `cpuset/top-app` (`0-9`) and pins render/VSync TIDs to `cpuset/vip` (`4-9`);
 *       converges background daemons to `cpuset/background` (`0-3`).
 *  5. Eliminates R4 power/flash-wear overhead:
 *     - Zero `/proc` scanning during screen-off `STANDBY`;
 *     - Deduplicated sysfs/cgroup writes (writes only when target value changes);
 *     - Status file written only on state transition or >= 10s heartbeat.
 *  6. Strict Safety Redlines:
 *     - Zero `/dev/dri/card0` opens; zero `abort()`/`fchmod()`/`emutls`;
 *     - OHOS dynamic musl PIE (`PAC+BTI`, `AARCH64_PAC_PLT == 0`).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/input.h>
#include "../../../display-vdi/src/composer_vdi/dijun_frame_telemetry.h"
#if defined(__has_include)
#  if __has_include("dijun_r4p10_contracts.h")
#    include "dijun_r4p10_contracts.h"
#  else
#    include "../../../include/dijun_r4p10_contracts.h"
#  endif
#else
#  include "dijun_r4p10_contracts.h"
#endif
#ifdef __OHOS__
#ifndef _UAPI_LINUX_SOCKET_H
#define _UAPI_LINUX_SOCKET_H
#endif
#ifndef __kernel_sa_family_t
typedef sa_family_t __kernel_sa_family_t;
#endif
#endif
#include <linux/netlink.h>
#include "socperf_hint_rx.h"
#ifndef DIJUN_SOCPERF_HINT_RX_SEPARATE_TU
#include "socperf_hint_rx.c"
#endif
#include "dijun_mali_prfcnt.h"
#include "dijun_fas_dvfs.h"
#ifndef DIJUN_P2_1B_FAS_SEPARATE_TU
#include "dijun_mali_prfcnt.c"
#include "dijun_fas_dvfs.c"
#endif

#define PERF_SOCPERF_RX_REV      "r8r10-3a-socperf-20261218"
#define PERF_IDLE_MAINT_REV      "r8r10-idle-maint-20261219"
#define PERF_FAS_DVFS_REV        DIJUN_FAS_DVFS_REV
#define DEFAULT_FAS_DVFS_CONF_PATH DIJUN_FAS_DVFS_DEFAULT_CONF_PATH
#define FAS_DVFS_PRFCNT_REOPEN_MS  5000ULL
#define THERMD_CEILING_STALE_MS    30000ULL
#define THERMD_WAKE_GRACE_MS       15000ULL
#define DEFAULT_PARAMSERVICE_SOCK "/dev/unix/socket/paramservice"
#define IDLE_MAINT_TRIGGER_PARAM "dijun.idle_maint.trigger"
#define IDLE_MAINT_DWELL_MS      300000ULL   /* 5 min monotonic screen-off dwell */
#define IDLE_MAINT_COOLDOWN_MS   21600000ULL /* 6 h cross-cycle cooldown */
#define IDLE_MAINT_RETRY_MS      60000ULL    /* 60 s retry backoff on IPC failure */
#define IDLE_MAINT_RECHECK_MS    5000ULL     /* post-wake / gate-drop gc_urgent=0 verification window */
#define IDLE_MAINT_ACTIVE_WINDOW_MS 180000ULL /* 3 min bounded running window before marking complete */
#define IDLE_MAINT_IPC_TIMEOUT_MS 100U       /* <=100ms non-blocking paramservice UDS budget */
#define IDLE_MAINT_TEMP_MIN_MC   (-10000)    /* > -10.0 C */
#define IDLE_MAINT_TEMP_MAX_MC   35000       /* < 35.0 C */
#define PARAM_WIRE_MSG_SET_PARAM 0U          /* OHOS ParamMsgType::MSG_SET_PARAM */
#define PARAM_WIRE_CONTENT_VALUE 1U          /* OHOS ContentType::PARAM_VALUE */
#define PARAM_WIRE_NAME_MAX      96U
#define PARAM_WIRE_MSG_BASE      112U        /* sizeof(ParamMessage): 4+4+4+(96+4) */
#define PARAM_WIRE_CONTENT_HDR   4U
#define PARAM_WIRE_RESP_MIN      116U        /* sizeof(ParamResponseMessage): 112 + int32_t result */

#define PERF_DAEMON_VERSION      "2.8.0-w49f-t1"
#define PERF_DAEMON_BUILD_TAG    "r3p5-a-perf-daemon-20261208"
#define DEFAULT_DEVINFO_PARAM_WS_PATH "/dev/__parameters__/u:object_r:devinfo_public_param:s0"
#define DEFAULT_BOOT_GUARD_MAX_MS 90000ULL
#define BOOT_GUARD_POLL_INTERVAL_MS 500ULL
#define PERF_PARAM_WS_MAX_BYTES  (2U * 1024U * 1024U)
#define DEFAULT_LOG_PATH         "/data/vendor/dijun/perf_daemon.log"
#define FALLBACK_LOG_PATH        "/data/local/tmp/dijun_xring_perf.log"
#define DEFAULT_STATUS_PATH      "/data/vendor/dijun/perf_daemon.status"
#define LEGACY_STATUS_PATH       "/data/local/tmp/dijun_xring_perf.status"
#define DEFAULT_PERF_MODE_PATH   "/data/vendor/dijun/perf_mode.conf"
#define DEFAULT_REFRESH_MODE_PATH "/data/vendor/dijun/refresh_mode.conf"
#define DEFAULT_THERM_CEILING_PATH "/data/vendor/dijun/thermal_ceiling.conf"
#define DEFAULT_SAFE500_LOCK_PATH  "/data/vendor/dijun/safe500.lock"
#define DEFAULT_AOD_CONF_PATH    "/data/vendor/dijun/aod.conf"
#define DEFAULT_SMART_AOD_CONF_PATH "/data/vendor/dijun/smart_aod.conf"
#define DEFAULT_SMART_AOD_STATE_PATH "/data/vendor/dijun/smart_aod.state"
#define DEFAULT_AOD_GESTURE_CONF_PATH "/data/vendor/dijun/aod_gesture.conf"
#define LEGACY_AOD_ENABLE_PATH   "/data/local/tmp/dijun_aod.enable"
#define DEFAULT_USB_ONLINE_PATH  "/sys/class/power_supply/usb/online"
#define DEFAULT_WAKELOCK_PATH    "/sys/power/wake_lock"
#define DEFAULT_ANCO_AUDIO_STATE_PATH "/data/virt_service/anco_audio_active.state"
#define DEFAULT_WIFI_PS_CONF_PATH "/data/vendor/dijun/wifi_ps_policy.conf"
#define DEFAULT_MT6639_CTL_PATH  "/vendor/bin/dijun_mt6639_ctl"
#define DEFAULT_WIFI_IFNAME      "wlan0"
#define DEFAULT_GPU_POLL_ACTIVE  "8"
#define DEFAULT_GPU_POLL_STANDBY "20"
#define DEFAULT_WALT_PP_TEMP     "88000 83000"
#define DEFAULT_WALT_PP_DELAY    "100"
#define DMA_HEAP_64K_BYTES       65536ULL
#define DMA_HEAP_64K_SLOTS       4U
#define DMA_HEAP_IOC_MAGIC       'H'

struct dijun_dma_heap_alloc_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};
#define DIJUN_DMA_HEAP_IOCTL_ALLOC _IOWR(DMA_HEAP_IOC_MAGIC, 0x0, struct dijun_dma_heap_alloc_data)
#define DEFAULT_WIFI_PS_DEBOUNCE_MS 400ULL
#define DEFAULT_WIFI_PS_RETRY_MS 10000ULL
#define WIFI_PS_BACKOFF_STEP2_MULT 6ULL     /* 10s -> 60s */
#define WIFI_PS_BACKOFF_STEP3_MULT 30ULL    /* 10s -> 300s */
#define WIFI_PS_BACKOFF_MAX_MS   300000ULL  /* 300s hard cap */
#define DEFAULT_WIFI_TP_WINDOW_MS 3000ULL
#define DEFAULT_WIFI_TP_MAX_BPS   65536ULL /* 64 KB/s screen-off active transfer guard */
#define WIFI_TP_RING_SLOTS        8U
#define WIFI_TP_SAMPLE_STEP_MS    750ULL
#define WIFI_PS_EXEC_TIMEOUT_MS  1500ULL
#define WIFI_PS_DEBOUNCE_POLL_MS 100
#define WIFI_TP_WAIT_POLL_MS     250
#define REFRESH_RETRY_INTERVAL_MS 5000ULL

#define MAX_CLUSTERS             4
#define MAX_OPPS                 32
#define MAX_DEVFREQ_DEVS         6
#define MAX_INPUT_FDS            12
#define MAX_THERMAL_ZONES        96
#define MAX_THERMAL_SCAN_IDX     128
#define MAX_TRACKED_PROCS        64
#define MAX_CGROUP_BIND_CACHE    128
#define MAX_PROC_EACCES_CACHE    1024
#define PROC_EACCES_TTL_MS       3600000ULL
#define PROC_EACCES_NOINO_TTL_MS 300000ULL
#define MAX_WALT_KNOBS           8
#define MAX_XRES_KNOBS           7

/* R4P10-W5 Verified XRING O1 Real-Silicon Same-Voltage Sweetspots & Hard Caps */
#define O1_P0_SWEET_550MV_KHZ     643200ULL
#define O1_P0_SWEET_650MV_KHZ    1228800ULL /* Screen-on anti-starvation floor */
#define O1_P0_SWEET_750MV_KHZ    1795200ULL
#define O1_P2_SWEET_550MV_KHZ     844800ULL
#define O1_P2_SWEET_650MV_KHZ    1363200ULL
#define O1_P2_SWEET_750MV_KHZ    1891200ULL
#define O1_P4_SWEET_550MV_KHZ     940800ULL
#define O1_P4_SWEET_650MV_KHZ    1555200ULL
#define O1_P4_SWEET_750MV_KHZ    2083200ULL
#define O1_P4_SWEET_850MV_KHZ    2544000ULL
#define O1_P4_SWEET_950MV_KHZ    2812800ULL
#define O1_P4_LIVE_MAX_KHZ       3398400ULL
#define O1_P8_SWEET_750MV_KHZ    2198400ULL
#define O1_P8_SWEET_850MV_KHZ    2793600ULL
#define O1_P8_SWEET_950MV_KHZ    3148800ULL
#define O1_P8_LIVE_MAX_KHZ       3897600ULL /* Hard live cap (4003200 excluded) */
#define O1_GPU_SWEET_550MV_HZ   334230000ULL
#define O1_GPU_SWEET_650MV_HZ   672000000ULL
#define O1_GPU_SWEET_750MV_HZ   960000000ULL
#define O1_GPU_SWEET_850MV_HZ  1392000000ULL /* Hard live cap (1497600000 excluded) */

#define DEFAULT_BOOST_HOLD_MS    1000ULL
#define DEFAULT_RENDER_HOLD_MS   1500ULL
#define DEFAULT_POLL_ACTIVE_MS   150
#define DEFAULT_POLL_IDLE_MS     400
#define DEFAULT_POLL_AOD_MS      5000
#define DEFAULT_POLL_STANDBY_MS  15000
#define PROC_RESCAN_INTERVAL_MS  45000ULL
#define PROC_VERIFY_INTERVAL_MS  5000ULL
#define PROC_WARMUP_RETRY_MS     15000ULL
#define ACTIVE_THERM_INTERVAL_MS 1000ULL
#define AOD_THERM_INTERVAL_MS    10000ULL
#define RENDER_SAMPLE_INTERVAL_MS 150ULL
#define S2IDLE_ACTIVE_INTERVAL_MS 10000ULL
#define CONF_BOOST_RECHECK_MS    250ULL
#define TOUCH_POLL_COALESCE_MAX_MS 80ULL
#define MAX_TOUCH_DRAIN_BATCHES  256U
#define MAX_INOTIFY_DRAIN_BATCHES 64U
#define PERF_UEVENT_MAX_BATCH    256U
#define PERF_UEVENT_MAX_ENOBUFS  8U
#define PERF_UEVENT_REOPEN_BACKOFF_MS 15000ULL
#define PERF_UEVENT_BL_COALESCE_MS 100ULL
#define PERF_UEVENT_PWR_COALESCE_MS 1000ULL
#define DEVFREQ_BAL_IDLE_DDR_MIN_PCT  22U
#define DEVFREQ_BAL_IDLE_L3_MIN_PCT   22U
#define DEVFREQ_BAL_INTER_DDR_MIN_PCT 45U
#define DEVFREQ_BAL_INTER_L3_MIN_PCT  55U
#define STATUS_HEARTBEAT_MS      2000ULL
#define STANDBY_HEARTBEAT_MS     20000ULL /* < DIJUN_R4P10_PERF_HB_TTL_STANDBY_MAX_MS (45000ms) */
#define STANDBY_THERM_INTERVAL_MS 60000ULL
#define AOD_MAX_BRIGHTNESS_HW    327LL
#define RENDER_BUSY_JIFFY_DELTA  4ULL

/* b000041 T3 (P0-4) Scene-Aware Skin Thermal Wall:
 *   - Daily / Video / Social (POWERSAVE / BALANCE): skin WARN 41.5 C / CRIT 43.5 C, hyst 1.5 C
 *     (eliminates 39.0 C / 36.0 C trap that locked THERMAL_GUARD immediately after wake)
 *   - Heavy 3D Gaming / Local Heavy Foreground GPU (PERFORMANCE or local_heavy_gpu_active):
 *     skin WARN 42.5 C / CRIT 44.5 C + auto-bypass signal
 *   - Geek Monster Override (MONSTER): skin WARN 45.5 C / CRIT 47.0 C, emerg ceiling 50.0 C */
#define TEMP_SKIN_DAILY_WARN_MC  41500
#define TEMP_SKIN_DAILY_CRIT_MC  43500
#define TEMP_SKIN_HYST_MC        1500
#define TEMP_SKIN_CRIT_HYST_MC   2000   /* Wave G1-FIX NEW-Q: widened CRIT exit deadband (2.0 C) */
#define TEMP_SKIN_CRIT_HYST_OPTIN_MC 2500 /* ThermalAware OPT_IN ultra-smooth CRIT deadband (2.5 C) */
#define TEMP_SKIN_GAME_WARN_MC   42500
#define TEMP_SKIN_GAME_CRIT_MC   44500
#define TEMP_SKIN_MONSTER_WARN_MC 45500
#define TEMP_SKIN_MONSTER_CRIT_MC 47000
#define TEMP_SKIN_WARN_MC        TEMP_SKIN_DAILY_WARN_MC
#define TEMP_SKIN_CRIT_MC        TEMP_SKIN_DAILY_CRIT_MC
#define TEMP_SKIN_EMERG_MC       50000
/* Wave G1-FIX NEW-Q: non-EMERG thermal wall debounce, stepped ceiling ramp & reversible OPT_IN */
#define THERM_TRANSITION_DEBOUNCE_MS    1000ULL
#define THERM_OPTIN_DEBOUNCE_MS         1400ULL
#define THERM_RAMP_STEP_DEFAULT         2U
#define THERM_RAMP_STEP_OPTIN           1U
#define THERM_RAMP_INTERVAL_MS          1000ULL
#define THERM_WARN_FAS_JUMP_COOLDOWN_MS 500ULL
#define DEFAULT_THERMAL_AWARE_OPTIN_PATH "/data/vendor/dijun/thermal_aware.optin"
#define DIJUN_THERMAL_AWARE_OPTIN_ENV    "DIJUN_THERMAL_AWARE_OPT_IN"
/* Local HUKS-independent foreground heavy GPU/render workload detector (b000041 T3) */
#define LOCAL_HEAVY_GPU_SAMPLE_MS          500ULL
#define LOCAL_HEAVY_GPU_UTIL_ENTER_PCT     55U
#define LOCAL_HEAVY_GPU_NORM_ENTER_PCT     30U
#define LOCAL_HEAVY_GPU_UTIL_EXIT_PCT      30U
#define LOCAL_HEAVY_GPU_NORM_EXIT_PCT      15U
#define LOCAL_HEAVY_GPU_FREQ_ENTER_HZ      556800000ULL
#define LOCAL_HEAVY_GPU_ENTER_STREAK       2U
#define LOCAL_HEAVY_GPU_EXIT_STREAK        3U
#define LOCAL_HEAVY_GPU_EXIT_HOLD_MS       3000ULL
#define DEFAULT_THERMAL_SCENE_PATH "/data/vendor/dijun/thermal_scene.state"
#define DEFAULT_GAME_BRIDGE_PATH   "/data/vendor/dijun/game_bridge.state"
#define DEFAULT_SCHED_RTG_DEV_PATH "/dev/sched_rtg_ctrl"
#define DEFAULT_FRAME_TELEM_PATH   DIJUN_FRAME_TELEMETRY_PATH
#define GAME_BRIDGE_STALE_MS       30000ULL
#define THERMAL_SCENE_BYPASS_HB_MS 5000ULL
#define FAS_POLL_ACTIVE_MS         50
#define FAS_STREAM_IDLE_MS         500ULL
#define FAS_MAP_RETRY_MS           5000ULL
#define FAS_DEADBAND_NS            400000ULL
#define FAS_DOWN_COOLDOWN_MS       200ULL
#define FAS_OPP_OFFSET_MIN         (-3)
#define FAS_OPP_OFFSET_MAX         6

/* R4P10-W5 P3: zTT 3-sensor 45s slope feedforward + pure-physics COOLER_CLIP + display guard */
#define ZTT_HIST_SLOTS             32U
#define ZTT_SLOPE_MIN_DT_MS        5000ULL
#define ZTT_SLOPE_TARGET_DT_MS     20000ULL
#define ZTT_SLOPE_MAX_DT_MS        40000ULL
#define ZTT_SLOPE_MAX_MC_PER_MIN   4000
#define ZTT_BUDGET_MIN_PCT         45
#define ZTT_BUDGET_MAX_PCT         100
#define ZTT_BUDGET_MAX_STEP_PCT    4
#define ZTT_BUDGET_DEADBAND_PCT    2
#define COOLER_ENTER_QUIET_MC      39000 /* <= 39.0 C */
#define COOLER_EXIT_QUIET_MC       40500 /* >= 40.5 C */
#define COOLER_ENTER_SLOPE_MC_MIN  200   /* <= +0.2 C/min */
#define COOLER_EXIT_SLOPE_MC_MIN   600   /* >= +0.6 C/min */
#define COOLER_ENTER_DIE_MC        86000 /* <  86.0 C */
#define COOLER_EXIT_DIE_MC         88000 /* >= 88.0 C */
#define DISP_DIM_ENTER_QUIET_MC    46500 /* >= 46.5 C -> -15% gentle dimming (85%) */
#define DISP_DIM_EXIT_QUIET_MC     45000 /* <= 45.0 C -> restore 100% */
#define DISP_HZ_ENTER_QUIET_MC     48000 /* >= 48.0 C -> optional 60Hz protection */
#define DISP_HZ_EXIT_QUIET_MC      46500 /* <= 46.5 C -> restore unconstrained Hz */
#define MPAM_PARTID_FG             4U
#define MPAM_PARTID_BG             8U
#define MPAM_CPBM_FG_FULL          "0xff"
#define MPAM_CPBM_BG_DAILY         "0xf0"
#define MPAM_CPBM_BG_GAME          "0xc0"

/* Local UAPI mirror for /dev/sched_rtg_ctrl formal 40B grp_data ioctls (R4P10 P1-14) */
#define PERF_RTG_MAX_TID_NUM 5U
enum perf_rtg_grp_cmd {
    PERF_CMD_CREATE_RTG_GRP    = 0,
    PERF_CMD_ADD_RTG_THREAD    = 1,
    PERF_CMD_REMOVE_RTG_THREAD = 2,
    PERF_CMD_CLEAR_RTG_GRP     = 3,
    PERF_CMD_DESTROY_RTG_GRP   = 4,
};
struct perf_rtg_grp_data {
    int rtg_cmd;
    int grp_id;
    int grp_type;
    int rt_cnt;
    int tid_num;
    int tids[PERF_RTG_MAX_TID_NUM];
};
#define PERF_RTG_CMD_SET_RTG_GRP _IOWR(0xabU, 2, struct perf_rtg_grp_data)

typedef int (*perf_walt_rtg_hook_t)(int tid, int grp_id, void *user);
typedef int (*perf_walt_rtg_ioctl_hook_t)(int *io_fd, struct perf_rtg_grp_data *gd, bool close_fd, void *user);
#define TEMP_INVALID_MC          INT_MIN
#define TZ_BIT_QUIET             0U
#define TZ_BIT_BATTERY           1U
#define TZ_BIT_DIE               2U
#define TZ_BIT_CONN              3U
#define TZ_BIT_PCB               4U
#define TZ_BIT_GPU_DIE           5U
#define TZ_BIT_NPU_DIE           6U
#define TZ_BIT_AUX_BOARD         7U
#define TEMP_BATT_WARN_MC        45000
#define TEMP_BATT_CRIT_MC        48000
#define TEMP_BATT_EMERG_MC       52000
#define TEMP_JUNC_WARN_MC        88000
#define TEMP_JUNC_CRIT_MC        93000
#define TEMP_JUNC_EMERG_MC       96000
/* b000042 P0-4a: OS4.0.5.0-calibrated PCB & aux-board NTC thresholds + explicit EMERG hysteresis.
 * OS4 dtbo sets all 9 board NTC passive trips to 100 C and thermal-chg-only.conf only folds
 * cpu_therm as low-weight input into VIRTUAL-SENSOR-FORMULA (no 62 C standalone clamp).
 * Real-silicon b000041 hit pcb_mc=61.9..62.0+ C during ordinary video (skin=38.5 C, die=86 C)
 * and torch_state.conf hit flash_therm=62.2 C at 500 mA LED (skin=28.8 C, torch shutoff=75 C).
 * Keep hardware safety deadlines (die 96 C, battery 52 C, skin 50 C, conn 65 C) strictly intact. */
#define TEMP_PCB_WARN_MC         58000
#define TEMP_PCB_CRIT_MC         66000
#define TEMP_PCB_EMERG_MC        74000
#define TEMP_CONN_WARN_MC        55000
#define TEMP_CONN_CRIT_MC        62000
#define TEMP_CONN_EMERG_MC       65000
#define TEMP_AUX_BOARD_WARN_MC   58000
#define TEMP_AUX_BOARD_CRIT_MC   66000
#define TEMP_AUX_BOARD_EMERG_MC  72000
#define TEMP_FLASH_WARN_MC       62000
#define TEMP_FLASH_CRIT_MC       70000
#define TEMP_FLASH_EMERG_MC      78000
#define TEMP_HYST_MC             3000
#define TEMP_EMERG_HYST_MC       3000

typedef enum {
    PERF_STATE_UNINIT = -1,
    PERF_STATE_STANDBY = 0,
    PERF_STATE_IDLE = 1,
    PERF_STATE_INTERACTION = 2,
    PERF_STATE_THERMAL_GUARD = 3,
    PERF_STATE_AOD_DOZE = 4,
} perf_state_t;

typedef enum {
    PERF_MODE_POWERSAVE = 0,
    PERF_MODE_BALANCE = 1,
    PERF_MODE_PERFORMANCE = 2,
    PERF_MODE_MONSTER = 3,
} perf_mode_t;

typedef enum {
    REFRESH_MODE_SMART = -1,
    REFRESH_MODE_LOCK60 = 1,
    REFRESH_MODE_HIGH = 2,
    REFRESH_MODE_LOCK120 = 3,
} refresh_mode_t;

typedef int (*perf_hgm_apply_hook_t)(int32_t mode_id, int32_t *out_readback, void *user);

typedef enum {
    WIFI_PS_UNKNOWN = -1,
    WIFI_PS_CAM_OFF = 0,
    WIFI_PS_ON = 1,
} wifi_ps_state_t;

typedef int (*perf_wifi_ps_hook_t)(bool enable_ps, const char *ifname, const char *ctl_path, void *user);

typedef int (*perf_idle_maint_hook_t)(bool trigger, const char *param_name,
                                      const char *param_val, void *user);

typedef enum {
    THERM_NORMAL = 0,
    THERM_WARN = 1,
    THERM_CRIT = 2,
    THERM_EMERG = 3,
} therm_level_t;

typedef enum {
    DEVFREQ_KIND_NONE = 0,
    DEVFREQ_KIND_GPU = 1,
    DEVFREQ_KIND_DDR = 2,
    DEVFREQ_KIND_L3 = 3,
} devfreq_kind_t;

typedef struct {
    int policy_id;                  /* Exact XRING O1: 0, 2, 4, 8 */
    const char *role_name;
    char dir_path[PATH_MAX];
    char related_cpus[64];
    uint64_t cpuinfo_min_khz;
    uint64_t cpuinfo_max_khz;
    uint64_t opp_khz[MAX_OPPS];
    size_t opp_count;
    uint64_t last_written_min_khz;
    uint64_t last_written_max_khz;
    bool present;
} cpu_cluster_t;

typedef struct {
    char path[PATH_MAX];
    char last_val[96];
    bool present;
} cached_sysfs_knob_t;

typedef struct {
    devfreq_kind_t kind;
    char name[64];
    char dir_path[PATH_MAX];
    uint64_t opp_hz[MAX_OPPS];
    size_t opp_count;
    uint64_t hw_min_hz;
    uint64_t hw_max_hz;
    uint64_t last_written_min_hz;
    uint64_t last_written_max_hz;
    bool present;
    bool has_powersave;
    cached_sysfs_knob_t gov_knob;
} devfreq_node_t;

typedef enum {
    THERM_DOM_JUNCTION = 0,
    THERM_DOM_SKIN = 1,
    THERM_DOM_BATTERY = 2,
    THERM_DOM_PCB = 3,
    THERM_DOM_GPU_DIE = 4,
    THERM_DOM_NPU_DIE = 5,
    THERM_DOM_CONNECTOR = 6,
    THERM_DOM_AUX_BOARD = 7,
} therm_domain_t;

typedef struct {
    int zone_id;
    therm_domain_t domain;
    int warn_mc;
    int crit_mc;
    int emerg_mc;
    char type[64];
    char temp_path[PATH_MAX];
    bool relevant;
    bool last_read_ok;
    therm_level_t last_level;
    int last_temp_mc;
    uint64_t last_sample_ms;
} thermal_sensor_t;

typedef struct {
    pid_t pid;
    uint64_t last_ticks;
    int assigned_group; /* 1=top-app, 2=foreground, 3=background */
} proc_track_t;

typedef struct {
    int id;
    uint8_t is_tid;
    uint8_t grp_id; /* 1=top-app, 2=vip, 3=background, 4=system-background */
    uint64_t last_gen;
} cgroup_bind_entry_t;

typedef struct {
    pid_t pid;
    uint64_t d_ino;         /* /proc/<pid> inode (lstat st_ino or readdir d_ino); 0 only if getattr denied */
    uint64_t last_seen_ms;  /* monotonic timestamp when EACCES was recorded */
    uint64_t last_scan_gen; /* proc_scan_count when seen in /proc scan */
    bool from_targeted;     /* true if recorded in targeted cgroup scan (pruned on cgroup exit) */
} proc_eacces_entry_t;

typedef struct {
    uint64_t ts_ms;
    int eff_mc;
    int quiet_mc;
} ztt_hist_sample_t;

typedef struct {
    char sys_root[PATH_MAX];        /* "" on device; temp dir in ASan/TSan tests */
    char log_path[PATH_MAX];
    char status_path[PATH_MAX];
    bool mirror_legacy_status;
    bool dry_run;
    bool verbose;

    uint64_t boost_hold_ms;
    uint64_t render_hold_ms;
    int poll_active_ms;
    int poll_aod_ms;
    int poll_standby_ms;

    cpu_cluster_t clusters[MAX_CLUSTERS];
    size_t present_clusters;

    devfreq_node_t devfreqs[MAX_DEVFREQ_DEVS];
    size_t devfreq_count;
    bool devfreq_gpu_present;
    bool devfreq_ddr_present;
    bool devfreq_l3_present;

    /* W43 Addon #4 + Opt4 Anti-Fight: WALT/EAS, cpufreq_xres, gpufreq dynamic/polling & walt_thermal */
    cached_sysfs_knob_t walt_knobs[MAX_WALT_KNOBS];
    bool walt_ready;
    cached_sysfs_knob_t walt_pp_temp_knob;
    cached_sysfs_knob_t walt_pp_delay_knob;
    cached_sysfs_knob_t xres_knobs[MAX_CLUSTERS][MAX_XRES_KNOBS];
    bool xres_ready;
    cached_sysfs_knob_t gpu_dyn_policy;
    cached_sysfs_knob_t gpu_dyn_policy_index;
    cached_sysfs_knob_t gpu_polling_knob;
    char gpu_util_path[PATH_MAX];
    char gpu_norm_util_path[PATH_MAX];
    char gpu_cur_freq_path[PATH_MAX];
    bool local_heavy_gpu_active;
    uint32_t local_heavy_gpu_enter_streak;
    uint32_t local_heavy_gpu_exit_streak;
    uint64_t local_heavy_gpu_last_sample_ms;
    uint64_t local_heavy_gpu_last_active_ms;
    uint64_t local_heavy_gpu_entries;
    uint32_t last_gpu_util_pct;
    uint32_t last_gpu_norm_util_pct;
    uint64_t last_gpu_cur_freq_hz;
    int last_skin_warn_mc;
    int last_skin_crit_mc;

    /* Opt4 DTPC-v1 thermd decoupling + 64KB heaps prewarm + boot 500mA cleanup */
    char thermd_ceiling_path[PATH_MAX];
    bool thermd_online;
    bool thermd_ceiling_loaded_once;
    pid_t thermd_pid;
    uint64_t thermd_ceiling_ts_ms;
    bool thermd_ceiling_has_ts;
    bool thermd_standby_yield;
    uint64_t last_screen_wake_ms;
    bool (*thermd_pid_alive_fn)(pid_t pid, void *user);
    void *thermd_pid_alive_user;
    uint64_t thermd_cpu_ceiling_khz[MAX_CLUSTERS];
    uint64_t thermd_gpu_ceiling_hz;
    uint64_t thermd_ddr_ceiling_hz;
    uint64_t thermd_npu_ceiling_hz;
    int thermd_overall_level;
    int thermd_skin_level;
    int thermd_cpu_level;
    int thermd_gpu_level;
    int thermd_ddr_level;
    int thermd_skin_temp_mc;
    time_t thermd_ceiling_mtime_sec;
    long thermd_ceiling_mtime_nsec;
    off_t thermd_ceiling_size;
    uint64_t thermd_ceiling_reloads;
    bool heaps_64k_prewarmed;
    uint64_t heaps_64k_param_writes;
    bool boot_500ma_cleared;
    uint64_t boot_500ma_clear_writes;

    thermal_sensor_t sensors[MAX_THERMAL_ZONES];
    size_t sensor_count;
    uint32_t ignored_thermal_zones;
    uint64_t tz_discovered_mask;
    uint64_t tz_valid_mask;
    uint32_t tz_recognized_count;
    uint32_t tz_valid_count;
    uint32_t tz_missing_count;
    uint32_t tz_duplicate_count;
    bool tz_critical_valid;
    bool gpu_opp_conservative_fallback;
    bool quiet_therm_bound;
    bool battery_bound;
    int quiet_temp_mc;
    int pcb_temp_mc;
    int batt_temp_mc;
    int die_temp_mc;
    int gpu_die_temp_mc;
    int npu_die_temp_mc;
    int conn_temp_mc;
    int flash_temp_mc;
    int aux_board_temp_mc;
    uint64_t illegal_gpu_opp_blocked;
    uint64_t perf_hb_mono_ms;
    uint32_t perf_hb_ttl_ms;

    char backlight_actual_path[PATH_MAX];
    char backlight_target_path[PATH_MAX];
    char bl_power_path[PATH_MAX];
    char drm_enabled_path[PATH_MAX];
    char drm_dpms_path[PATH_MAX];
    char mi_doze_bl_path[PATH_MAX];
    char mi_aod_state_path[PATH_MAX];
    char mi_power_state_path[PATH_MAX];
    char devinfo_param_ws_path[PATH_MAX];
    char proc_uptime_path[PATH_MAX];
    uint64_t boot_guard_max_ms;
    uint64_t boot_guard_start_ms;
    uint64_t last_boot_check_ms;
    bool boot_guard_initialized;
    bool boot_completed;
    bool boot_guard_active;
    bool boot_guard_timed_out;
    uint64_t boot_guard_blocks;
    char aod_conf_path[PATH_MAX];
    char smart_aod_conf_path[PATH_MAX];
    char smart_aod_state_path[PATH_MAX];
    char aod_gesture_conf_path[PATH_MAX];
    char aod_legacy_path[PATH_MAX];
    bool smart_aod_state_cached_valid;
    bool smart_aod_state_active;
    int smart_aod_state_doze_bl;
    int64_t smart_aod_state_bri_hw;
    time_t smart_aod_state_mtime_sec;
    long smart_aod_state_mtime_nsec;
    off_t smart_aod_state_size;
    char usb_online_path[PATH_MAX];
    char wakelock_path[PATH_MAX];
    char anco_audio_state_path[PATH_MAX];

    bool cpuset_ready;
    bool uclamp_ready;
    char cpuset_root[PATH_MAX];
    char cpuctl_root[PATH_MAX];
    char last_vip_cpus[32];
    char last_top_cpus[32];
    char last_fg_cpus[32];
    char last_bg_cpus[32];
    int last_top_uclamp_min;
    int last_top_uclamp_max;
    int last_fg_uclamp_min;
    int last_bg_uclamp_max;

    int input_fds[MAX_INPUT_FDS];
    size_t input_fd_count;

    perf_state_t state;
    perf_mode_t perf_mode;
    char perf_mode_path[PATH_MAX];
    int inotify_fd;
    int inotify_wd;
    uint64_t perf_mode_reloads;
    time_t perf_mode_mtime_sec;
    long perf_mode_mtime_nsec;
    off_t perf_mode_size;
    bool perf_mode_present;

    refresh_mode_t refresh_mode;
    char refresh_mode_path[PATH_MAX];
    bool refresh_mode_present;
    time_t refresh_mode_mtime_sec;
    long refresh_mode_mtime_nsec;
    off_t refresh_mode_size;
    bool refresh_pending_apply;
    bool refresh_bri0_logged;
    int32_t refresh_applied_id;
    uint64_t last_refresh_retry_ms;
    uint64_t refresh_reloads;
    uint64_t refresh_applies;
    uint64_t refresh_bri0_skips;
    perf_hgm_apply_hook_t hgm_apply_hook;
    void *hgm_apply_user;
    therm_level_t therm;
    int max_temp_mc;
    int max_skin_mc;
    bool screen_on;
    bool dsi_disabled;
    bool aod_doze_active;
    bool frame_busy;

    /* Post-Unplugged event-driven s2idle deep-sleep state */
    bool usb_online;
    bool ext_power_online;
    bool audio_active;
    bool wakelock_held;
    bool s2idle_ready;
    uint64_t s2idle_entries;
    uint64_t s2idle_poll_infinite_waits;
    uint64_t standby_therm_skips;

    /* W46-P1 + W49B-T5 + R3.1-G: 400ms screen-off debounce + 3s < 64KB/s throughput gate
     * + operstate=="up" guard + state dedup + 10s->60s->300s exponential failure backoff */
    bool wifi_ps_enabled;
    bool wifi_iface_up;
    wifi_ps_state_t wifi_ps_state;
    uint64_t wifi_ps_debounce_ms;
    uint64_t wifi_ps_retry_cooldown_ms;
    uint32_t wifi_ps_consec_fails;
    int wifi_ps_last_fail_target; /* -1=none, 0=CAM_OFF, 1=PS_ON */
    uint64_t wifi_ps_ifdown_skips;
    uint64_t wifi_ps_backoff_skips;
    uint64_t wifi_tp_window_ms;
    uint64_t wifi_tp_max_bps;
    struct {
        uint64_t ts_ms;
        uint64_t total_bytes;
        bool valid;
    } wifi_tp_ring[WIFI_TP_RING_SLOTS];
    uint32_t wifi_tp_head;
    uint64_t wifi_ps_last_bps;
    uint64_t wifi_ps_tp_blocks;
    uint64_t wifi_ps_tp_deferrals;
    uint64_t screen_off_since_ms;
    uint64_t last_wifi_ps_attempt_ms;
    char wifi_ps_conf_path[PATH_MAX];
    char wifi_ifname[32];
    char mt6639_ctl_path[PATH_MAX];
    bool wifi_ps_conf_present;
    time_t wifi_ps_conf_mtime_sec;
    long wifi_ps_conf_mtime_nsec;
    off_t wifi_ps_conf_size;
    uint64_t wifi_ps_conf_reloads;
    uint64_t wifi_ps_on_calls;
    uint64_t wifi_ps_off_calls;
    uint64_t wifi_ps_fail_count;
    uint64_t wifi_ps_debounce_aborts;
    perf_wifi_ps_hook_t wifi_ps_hook;
    void *wifi_ps_user;

    uint64_t last_touch_ms;
    uint64_t boost_until_ms;
    uint64_t last_render_busy_ms;
    uint64_t last_render_sample_ms;
    uint64_t last_proc_scan_ms;
    uint64_t last_proc_verify_ms;
    uint64_t last_therm_sample_ms;
    uint64_t last_s2idle_sample_ms;
    uint64_t last_conf_check_ms;
    uint64_t proc_scan_count;
    uint64_t proc_fast_verify_count;
    uint64_t therm_sample_count;
    uint64_t therm_zone_reads;
    uint64_t touch_fastpath_coalesced;
    uint64_t last_input_rescan_ms;
    uint64_t last_uevent_try_ms;
    uint64_t last_status_write_ms;
    bool profile_applied_once;
    therm_level_t last_applied_therm;
    bool seen_rs_ever;
    bool seen_composer_ever;
    bool seen_sceneboard_ever;
    uint8_t proc_warmup_rescans;

    uint64_t prev_render_jiffies;
    pid_t cached_rs_pid;
    pid_t cached_composer_pid;
    pid_t cached_sceneboard_pid;
    pid_t cached_focus_app_pid;
    char cached_rs_comm[64];
    char cached_composer_comm[64];
    char cached_sceneboard_comm[64];
    char cached_focus_app_comm[64];
    uint32_t bound_vip_tids;
    uint32_t bound_bg_pids;

    proc_track_t proc_tracks[MAX_TRACKED_PROCS];
    size_t proc_track_count;

    cgroup_bind_entry_t cg_cache[MAX_CGROUP_BIND_CACHE];
    size_t cg_cache_count;

    proc_eacces_entry_t proc_eacces_cache[MAX_PROC_EACCES_CACHE];
    size_t proc_eacces_count;
    uint64_t proc_eacces_hits;
    uint64_t proc_eacces_misses;
    uint64_t proc_eacces_evictions;
    uint64_t proc_eacces_full_skips;
    uint64_t proc_targeted_scan_count;
    uint64_t proc_full_scan_count;
    uint64_t proc_targeted_candidates_total;

    uint64_t transitions;
    uint64_t touch_bursts;
    uint64_t render_bursts;
    uint64_t sysfs_writes;
    uint64_t sysfs_dedup_hits;
    uint64_t cgroup_dedup_hits;
    uint64_t walt_writes;
    uint64_t walt_thermal_writes;
    uint64_t xres_writes;
    uint64_t gpu_policy_writes;
    uint64_t gpu_polling_writes;
    uint64_t standby_spurious_input_drops;
    uint32_t standby_consec_spurious_inputs;
    uint64_t ddr_gov_writes;
    uint64_t last_knob_reprobe_ms;
    uint32_t knob_reprobe_attempts;

    /* Bug-Hunt #13: netlink uevent + filtered inotify + hotloaded L3 devfreq late-probe */
    int uevent_fd;
    bool pending_inotify_dirty;
    bool devfreq_uevent_pending;
    uint64_t last_devfreq_reprobe_ms;
    uint32_t devfreq_reprobe_attempts;
    uint64_t uevent_wakeups;
    uint64_t inotify_ignored_events;
    uint64_t loop_iterations;
    char last_thermal_scene_body[1024];
    char last_thermal_scene_sig[768];
    uint64_t last_thermal_scene_write_ms;
    bool bypass_hint_active;

    /* R4P10-W5 P1: DSU-120 L3 MPAM partitioning + game_bridge.state + WALT RTG binding */
    bool mpam_ready;
    bool mpam_has_atomic_partid_cpbm;
    bool mpam_enabled_written;
    bool mpam_cgroups_mapped;
    char mpam_msc_dir[PATH_MAX];
    char mpam_ctrl_dir[PATH_MAX];
    char last_mpam_bg_cpbm[16];
    uint64_t mpam_writes;
    uint64_t mpam_readback_failures;

    char game_bridge_path[PATH_MAX];
    char current_boot_id[DIJUN_R4P10_BOOT_ID_BUF_SIZE];
    dijun_r4p10_game_bridge_v1_t game_bridge_v1;
    bool game_bridge_v1_parsed;
    bool game_bridge_active;
    bool game_bridge_bypass_enable;
    int game_bridge_bypass_soc_min;
    int game_bridge_min_fps;
    int game_bridge_max_fps;
    uint32_t game_bridge_perf_mode_val;
    pid_t game_bridge_pid;
    int game_bridge_render_tid;
    char game_bridge_bundle[96];
    char game_bridge_perf_mode[32];
    uint64_t game_bridge_ts_ms;
    uint64_t game_bridge_origin_mono_ms;
    uint32_t game_bridge_ttl_ms;
    time_t game_bridge_mtime_sec;
    long game_bridge_mtime_nsec;
    off_t game_bridge_size;
    bool game_bridge_cached_present;
    uint64_t game_bridge_reloads;

    bool walt_rtg_enabled;
    int walt_rtg_fd;
    int walt_rtg_grp_id;
    int walt_rtg_bound_tid;
    int walt_rtg_bound_grp;
    uint64_t walt_rtg_binds;
    uint64_t walt_rtg_unbinds;
    uint64_t walt_rtg_unbind_failures;
    perf_walt_rtg_hook_t walt_rtg_hook;
    void *walt_rtg_user;
    perf_walt_rtg_ioctl_hook_t walt_rtg_ioctl_hook;
    void *walt_rtg_ioctl_user;

    /* R4P10-W5 P2: Lockless 4 KiB frame_telemetry.mmap consumer + Pure-P FAS (no I/D) */
    char ft_mmap_path[PATH_MAX];
    const struct dijun_frame_telemetry_page *ft_page;
    uint64_t ft_last_map_try_ms;
    bool fas_stream_active;
    int fas_opp_offset;
    uint32_t fas_active_hz;
    uint32_t fas_jank_streak;
    uint64_t fas_last_actual_ns;
    uint64_t fas_last_target_ns;
    uint64_t fas_last_commits;
    uint64_t fas_last_present_ts_ns;
    uint64_t fas_last_seen_ms;
    uint64_t fas_last_down_ms;
    uint64_t fas_samples_ok;
    uint64_t fas_stale_rejects;
    uint64_t fas_jank_jumps;
    uint64_t fas_up_steps;
    uint64_t fas_down_steps;

    /* R4P10-W5 P3: zTT 3-sensor 45s slope feedforward, COOLER_CLIP & flexible display guard */
    ztt_hist_sample_t ztt_hist[ZTT_HIST_SLOTS];
    size_t ztt_hist_head;
    size_t ztt_hist_count;
    bool ztt_slope_valid;
    int eff_skin_mc;
    int pred_skin_mc;
    int dt_eff_per_min_mc;
    int dt_quiet_per_min_mc;
    int ztt_budget_pct;
    bool cooler_clip_active;
    uint64_t cooler_clip_entries;
    uint64_t ztt_cpu_ceil_khz[MAX_CLUSTERS];
    uint64_t ztt_gpu_ceil_hz;
    int disp_bl_cap_pct;
    int disp_hz_cap;
    bool ztt_ceil_dirty;

    char metrics_out_path[PATH_MAX];

    /* R8-r10 Stage 3A: Event-driven SocPerf <inf> semantic receiver & arbiter */
    dijun_socperf_rx_t socperf_rx;
    dijun_socperf_arb_target_t socperf_target;
    bool socperf_target_valid;
    bool socperf_apply_overlay;
    bool socperf_rx_disabled;
    bool socperf_was_screen_off;
    char socperf_sock_name[DIJUN_SOCPERF_SOCK_NAME_MAX];
    uint64_t socperf_epoll_wakeups;
    uint64_t last_socperf_reopen_ms;

    /* R8-r10 P1-2: 4-gate screen-off ZRAM zstd + F2FS idle maintenance trigger */
    bool idle_maint_enabled;
    bool idle_maint_active;
    bool idle_maint_triggered_this_sleep;
    bool idle_maint_prev_screen_on;
    bool idle_maint_ipc_inflight;
    uint64_t idle_maint_screen_off_since_ms;
    uint64_t idle_maint_active_since_ms;
    uint64_t idle_maint_last_trigger_ms;
    uint64_t idle_maint_last_fail_ms;
    uint64_t idle_maint_cancel_recheck_until_ms;
    uint64_t idle_maint_gen;
    uint32_t idle_maint_param_msg_id;
    uint64_t idle_maint_triggers;
    uint64_t idle_maint_aborts;
    uint64_t idle_maint_gc_resets;
    uint64_t idle_maint_gc_reset_fails;
    uint64_t idle_maint_fail_count;
    char idle_maint_param_sock[PATH_MAX];
    perf_idle_maint_hook_t idle_maint_hook;
    void *idle_maint_user;

    /* Wave6 P2-1B: Default-OFF fas-rs cross-subsystem DVFS + Mali KINSTR_PRFCNT */
    char fas_dvfs_conf_path[PATH_MAX];
    bool fas_dvfs_conf_present;
    bool fas_dvfs_env_default;
    bool fas_dvfs_api_override;
    time_t fas_dvfs_conf_mtime_sec;
    long fas_dvfs_conf_mtime_nsec;
    off_t fas_dvfs_conf_size;
    uint64_t fas_dvfs_conf_reloads;
    dijun_mali_prfcnt_t mali_prfcnt;
    dijun_mali_prfcnt_cfg_t mali_prfcnt_cfg;
    dijun_mali_prfcnt_ops_t mali_prfcnt_ops_storage;
    bool mali_prfcnt_has_custom_ops;
    dijun_mali_prfcnt_sample_t last_prfcnt_sample;
    uint64_t mali_prfcnt_last_open_try_ms;
    dijun_fas_dvfs_t fas_dvfs;
    dijun_fas_dvfs_decision_t fas_dvfs_decision;
    bool fas_dvfs_decision_valid;

    /* Wave G1-FIX NEW-Q: Reversible ThermalAware OPT_IN + thermal wall debounce/hysteresis/ramp */
    char thermal_aware_optin_path[PATH_MAX];
    bool thermal_aware_opt_in;
    bool thermal_aware_optin_present;
    bool thermal_aware_optin_env_default;
    bool thermal_aware_optin_api_override;
    time_t thermal_aware_optin_mtime_sec;
    long thermal_aware_optin_mtime_nsec;
    off_t thermal_aware_optin_size;
    uint64_t thermal_aware_optin_reloads;
    uint64_t last_therm_transition_ms;
    uint64_t therm_debounce_skips;
    uint64_t therm_ramp_steps;
    uint64_t last_therm_ramp_ms;
    bool therm_ramp_pending;
    bool therm_ramp_active_now;
    bool therm_ramp_step_allowed;
    bool therm_ramp_stepped_now;
    uint64_t fas_last_warn_jump_ms;
    uint64_t fas_therm_suppressed_jumps;
#ifdef DIJUN_PERF_DAEMON_TEST
    void (*test_sysfs_write_hook)(const char *path, const char *val, void *user);
    void *test_sysfs_write_user;
#endif

    pthread_mutex_t lock;
} perf_ctx_t;

#ifndef DIJUN_PERF_DAEMON_TEST
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}
#endif

static uint64_t monotonic_ms(void)
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *perf_state_name(perf_state_t s)
{
    switch (s) {
    case PERF_STATE_STANDBY:       return "STANDBY";
    case PERF_STATE_IDLE:          return "IDLE";
    case PERF_STATE_INTERACTION:   return "INTERACTION";
    case PERF_STATE_THERMAL_GUARD: return "THERMAL_GUARD";
    case PERF_STATE_AOD_DOZE:      return "AOD_DOZE";
    default:                       return "UNINIT";
    }
}

static const char *perf_mode_name(perf_mode_t m)
{
    switch (m) {
    case PERF_MODE_POWERSAVE:   return "powersave";
    case PERF_MODE_BALANCE:     return "balance";
    case PERF_MODE_PERFORMANCE: return "performance";
    case PERF_MODE_MONSTER:     return "monster";
    default:                    return "balance";
    }
}

static const char *refresh_mode_name(refresh_mode_t m)
{
    switch (m) {
    case REFRESH_MODE_SMART:   return "smart";
    case REFRESH_MODE_LOCK60:  return "lock60";
    case REFRESH_MODE_HIGH:    return "high";
    case REFRESH_MODE_LOCK120: return "lock120";
    default:                   return "smart";
    }
}

static const char *devfreq_kind_name(devfreq_kind_t k)
{
    switch (k) {
    case DEVFREQ_KIND_GPU: return "gpu";
    case DEVFREQ_KIND_DDR: return "ddr";
    case DEVFREQ_KIND_L3:  return "l3";
    default:               return "other";
    }
}

static const char *wifi_ps_state_name(wifi_ps_state_t s)
{
    switch (s) {
    case WIFI_PS_ON:      return "ps_on";
    case WIFI_PS_CAM_OFF: return "cam_off";
    default:              return "unknown";
    }
}

static void build_path(const perf_ctx_t *ctx, char *out, size_t cap, const char *rel)
{
    if (!ctx || ctx->sys_root[0] == '\0') {
        snprintf(out, cap, "%s", rel);
    } else {
        snprintf(out, cap, "%s%s", ctx->sys_root, rel);
    }
}

static void ensure_parent_dir(const char *file_path)
{
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", file_path);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) {
        return;
    }
    *slash = '\0';
    mode_t old_mask = umask(0002);
    (void)mkdir(dir, 0775);
    umask(old_mask);
}

static void log_msg(const perf_ctx_t *ctx, const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    uint64_t ms = monotonic_ms();
    char full[600];
    int len = snprintf(full, sizeof(full), "[%" PRIu64 " ms] %s\n", ms, line);
    if (len <= 0) {
        return;
    }
    if ((size_t)len >= sizeof(full)) {
        len = (int)(sizeof(full) - 1);
    }

    if (ctx && ctx->log_path[0] != '\0') {
        ensure_parent_dir(ctx->log_path);
        mode_t old_mask = umask(0002);
        int fd = open(ctx->log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0664);
        if (fd < 0 && strcmp(ctx->log_path, DEFAULT_LOG_PATH) == 0 && ctx->sys_root[0] == '\0') {
            fd = open(FALLBACK_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0664);
        }
        umask(old_mask);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && st.st_size > (256 * 1024)) {
                (void)ftruncate(fd, 0);
            }
            ssize_t wr = write(fd, full, (size_t)len);
            (void)wr;
            close(fd);
        }
    }
    if (ctx && ctx->verbose) {
        fputs(full, stderr);
    }
}

static int read_text_file(const char *path, char *buf, size_t cap)
{
    if (!path || path[0] == '\0' || !buf || cap < 2) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1);
    int saved_errno = (n < 0) ? errno : 0;
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        errno = saved_errno;
        return -1;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    return (int)n;
}

static bool read_u64_file(const char *path, uint64_t *out)
{
    char buf[64];
    if (read_text_file(path, buf, sizeof(buf)) < 0) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(buf, &end, 10);
    if (errno != 0 || end == buf) {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool read_i64_file(const char *path, int64_t *out)
{
    char buf[64];
    if (read_text_file(path, buf, sizeof(buf)) < 0) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long long v = strtoll(buf, &end, 10);
    if (errno != 0 || end == buf) {
        return false;
    }
    *out = (int64_t)v;
    return true;
}

static int write_sysfs_str(perf_ctx_t *ctx, const char *path, const char *val)
{
    if (!path || path[0] == '\0' || !val) {
        return -1;
    }
#ifdef DIJUN_PERF_DAEMON_TEST
    if (ctx && ctx->test_sysfs_write_hook) {
        ctx->test_sysfs_write_hook(path, val, ctx->test_sysfs_write_user);
    }
#endif
    if (ctx && ctx->dry_run) {
        ctx->sysfs_writes++;
        return 0;
    }
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) {
        fd = open(path, O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        return -1;
    }
    size_t len = strlen(val);
    ssize_t n;
    do {
        n = write(fd, val, len);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n == (ssize_t)len) {
        if (ctx) {
            ctx->sysfs_writes++;
        }
        return 0;
    }
    return -1;
}

static int write_sysfs_u64(perf_ctx_t *ctx, const char *path, uint64_t val)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%" PRIu64, val);
    return write_sysfs_str(ctx, path, buf);
}

static int cmp_u64_asc(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static size_t parse_u64_list(const char *path, uint64_t *arr, size_t max_cnt)
{
    char buf[1024];
    if (read_text_file(path, buf, sizeof(buf)) <= 0) {
        return 0;
    }
    size_t cnt = 0;
    const char *p = buf;
    while (*p && cnt < max_cnt) {
        while (*p && !isdigit((unsigned char)*p)) {
            p++;
        }
        if (!*p) {
            break;
        }
        char *end = NULL;
        unsigned long long v = strtoull(p, &end, 10);
        if (end == p) {
            break;
        }
        if (v > 0) {
            arr[cnt++] = (uint64_t)v;
        }
        p = end;
    }
    if (cnt > 1) {
        qsort(arr, cnt, sizeof(uint64_t), cmp_u64_asc);
        size_t uniq = 1;
        for (size_t i = 1; i < cnt; i++) {
            if (arr[i] != arr[uniq - 1]) {
                arr[uniq++] = arr[i];
            }
        }
        cnt = uniq;
    }
    return cnt;
}

static uint64_t snap_to_opp(const uint64_t *opps, size_t cnt, uint64_t target,
                            uint64_t fallback_min, uint64_t fallback_max)
{
    if (cnt == 0) {
        if (fallback_min > 0 && target < fallback_min) {
            return fallback_min;
        }
        if (fallback_max > 0 && target > fallback_max) {
            return fallback_max;
        }
        return target;
    }
    for (size_t i = 0; i < cnt; i++) {
        if (opps[i] >= target) {
            return opps[i];
        }
    }
    return opps[cnt - 1];
}

static uint64_t snap_to_opp_floor(const uint64_t *opps, size_t cnt, uint64_t target,
                                  uint64_t fallback_min, uint64_t fallback_max)
{
    if (cnt == 0) {
        if (fallback_min > 0 && target < fallback_min) {
            return fallback_min;
        }
        if (fallback_max > 0 && target > fallback_max) {
            return fallback_max;
        }
        return target;
    }
    uint64_t best = opps[0];
    for (size_t i = 0; i < cnt; i++) {
        if (opps[i] <= target) {
            best = opps[i];
        } else {
            break;
        }
    }
    return best;
}

static uint64_t pick_opp_percent(const uint64_t *opps, size_t cnt, unsigned pct,
                                 uint64_t hw_min, uint64_t hw_max)
{
    if (pct > 100U) {
        pct = 100U;
    }
    if (cnt > 0) {
        size_t idx = ((size_t)pct * (cnt - 1U) + 50U) / 100U;
        if (idx >= cnt) {
            idx = cnt - 1U;
        }
        return opps[idx];
    }
    if (hw_max <= hw_min) {
        return hw_min;
    }
    return hw_min + ((hw_max - hw_min) * (uint64_t)pct) / 100ULL;
}

static bool contains_icase(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

/* Exact verified XRING O1 real-silicon OPP tables (xring_o1_opp_sweetspots.json) */
static const uint64_t k_o1_gpu_legal_opps_hz[] = {
    52225000ULL, 104450000ULL, 156675000ULL, 208900000ULL, 278530000ULL,
    334230000ULL, 441600000ULL, 556800000ULL, 672000000ULL, 806400000ULL,
    960000000ULL, 1075200000ULL, 1200000000ULL, 1296000000ULL, 1392000000ULL,
};

static bool is_legal_xring_gpu_opp_hz(uint64_t hz)
{
    for (size_t i = 0; i < sizeof(k_o1_gpu_legal_opps_hz) / sizeof(k_o1_gpu_legal_opps_hz[0]); i++) {
        if (k_o1_gpu_legal_opps_hz[i] == hz) {
            return true;
        }
    }
    return false;
}

static uint64_t snap_legal_xring_gpu_opp_hz(uint64_t hz, bool floor_snap)
{
    const size_t n = sizeof(k_o1_gpu_legal_opps_hz) / sizeof(k_o1_gpu_legal_opps_hz[0]);
    if (hz <= k_o1_gpu_legal_opps_hz[0]) {
        return k_o1_gpu_legal_opps_hz[0];
    }
    if (hz >= k_o1_gpu_legal_opps_hz[n - 1U]) {
        return k_o1_gpu_legal_opps_hz[n - 1U];
    }
    if (floor_snap) {
        uint64_t best = k_o1_gpu_legal_opps_hz[0];
        for (size_t i = 0; i < n; i++) {
            if (k_o1_gpu_legal_opps_hz[i] <= hz) {
                best = k_o1_gpu_legal_opps_hz[i];
            }
        }
        return best;
    }
    for (size_t i = 0; i < n; i++) {
        if (k_o1_gpu_legal_opps_hz[i] >= hz) {
            return k_o1_gpu_legal_opps_hz[i];
        }
    }
    return k_o1_gpu_legal_opps_hz[n - 1U];
}

/* ---------- 1. Topology Discovery: CPU (`policy0/2/4/8`) + Devfreq ---------- */

static void discover_cpu_clusters(perf_ctx_t *ctx)
{
    static const struct {
        int policy_id;
        const char *role;
        const char *default_cpus;
        uint64_t fallback_min_khz;
        uint64_t fallback_max_khz;
    } k_specs[MAX_CLUSTERS] = {
        {0, "little_a520",   "0 1",     334230ULL,  O1_P0_SWEET_750MV_KHZ},
        {2, "mid_lo_a725",   "2 3",     417790ULL,  O1_P2_SWEET_750MV_KHZ},
        {4, "mid_hi_a725",   "4 5 6 7", 691200ULL,  O1_P4_LIVE_MAX_KHZ},
        {8, "prime_x925",    "8 9",     1891200ULL, O1_P8_LIVE_MAX_KHZ},
    };

    ctx->present_clusters = 0;
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        cpu_cluster_t *c = &ctx->clusters[i];
        memset(c, 0, sizeof(*c));
        c->policy_id = k_specs[i].policy_id;
        c->role_name = k_specs[i].role;

        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d", c->policy_id);
        build_path(ctx, c->dir_path, sizeof(c->dir_path), rel);

        struct stat st;
        if (stat(c->dir_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }

        char p[PATH_MAX];
        snprintf(p, sizeof(p), "%s/related_cpus", c->dir_path);
        if (read_text_file(p, c->related_cpus, sizeof(c->related_cpus)) < 0) {
            snprintf(c->related_cpus, sizeof(c->related_cpus), "%s", k_specs[i].default_cpus);
        }

        snprintf(p, sizeof(p), "%s/scaling_available_frequencies", c->dir_path);
        c->opp_count = parse_u64_list(p, c->opp_khz, MAX_OPPS);
        /* Enforce XRING O1 verified real-silicon hard ceilings (exclude 4003200 kHz on policy8) */
        if (c->opp_count > 0) {
            size_t keep = 0;
            for (size_t k = 0; k < c->opp_count; k++) {
                if (c->opp_khz[k] <= k_specs[i].fallback_max_khz) {
                    c->opp_khz[keep++] = c->opp_khz[k];
                }
            }
            c->opp_count = keep;
        }

        snprintf(p, sizeof(p), "%s/cpuinfo_min_freq", c->dir_path);
        if (!read_u64_file(p, &c->cpuinfo_min_khz)) {
            c->cpuinfo_min_khz = (c->opp_count > 0) ? c->opp_khz[0] : k_specs[i].fallback_min_khz;
        }
        snprintf(p, sizeof(p), "%s/cpuinfo_max_freq", c->dir_path);
        if (!read_u64_file(p, &c->cpuinfo_max_khz)) {
            c->cpuinfo_max_khz = (c->opp_count > 0) ? c->opp_khz[c->opp_count - 1] : k_specs[i].fallback_max_khz;
        }
        if (c->cpuinfo_max_khz > k_specs[i].fallback_max_khz) {
            c->cpuinfo_max_khz = k_specs[i].fallback_max_khz;
        }

        c->present = true;
        ctx->present_clusters++;
        log_msg(ctx, "cluster policy%d (%s) cpus=[%s] min=%" PRIu64 " max=%" PRIu64 " opps=%zu",
                c->policy_id, c->role_name, c->related_cpus,
                c->cpuinfo_min_khz, c->cpuinfo_max_khz, c->opp_count);
    }
}

static devfreq_kind_t classify_devfreq_entry(const char *entry_name, const char *dir_path)
{
    char compat[256] = {0};
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/device/of_node/compatible", dir_path);
    int n = open(p, O_RDONLY | O_CLOEXEC);
    if (n >= 0) {
        ssize_t r = read(n, compat, sizeof(compat) - 1);
        close(n);
        if (r > 0) {
            for (ssize_t i = 0; i < r; i++) {
                if (compat[i] == '\0') {
                    compat[i] = ' ';
                }
            }
            compat[r] = '\0';
        }
    }

    if (contains_icase(entry_name, "gpu") || contains_icase(entry_name, "mali") ||
        contains_icase(entry_name, "panthor") || contains_icase(compat, "gpufreq") ||
        contains_icase(compat, "mali") || contains_icase(compat, "xring,gpu")) {
        return DEVFREQ_KIND_GPU;
    }
    if (contains_icase(entry_name, "ddr") || contains_icase(compat, "ddr_devfreq") ||
        contains_icase(compat, "ddr")) {
        return DEVFREQ_KIND_DDR;
    }
    if (contains_icase(entry_name, "l3") || contains_icase(compat, "l3_devfreq") ||
        contains_icase(compat, "l3c")) {
        return DEVFREQ_KIND_L3;
    }
    return DEVFREQ_KIND_NONE;
}

static bool probe_missing_devfreq_nodes(perf_ctx_t *ctx)
{
    if (!ctx) {
        return false;
    }
    if (ctx->devfreq_gpu_present && ctx->devfreq_ddr_present && ctx->devfreq_l3_present) {
        return false;
    }

    char root_dir[PATH_MAX];
    build_path(ctx, root_dir, sizeof(root_dir), "/sys/class/devfreq");
    DIR *d = opendir(root_dir);
    if (!d) {
        return false;
    }

    bool added_any = false;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL && ctx->devfreq_count < MAX_DEVFREQ_DEVS) {
        if (de->d_name[0] == '.') {
            continue;
        }
        /* Never touch cooling-only virtual wrappers if real devfreq node exists */
        if (contains_icase(de->d_name, "cdev")) {
            continue;
        }
        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", root_dir, de->d_name);

        char min_p[PATH_MAX], max_p[PATH_MAX], avail_p[PATH_MAX];
        snprintf(min_p, sizeof(min_p), "%s/min_freq", full);
        snprintf(max_p, sizeof(max_p), "%s/max_freq", full);
        if (access(min_p, R_OK) != 0 && access(max_p, R_OK) != 0) {
            continue;
        }

        devfreq_kind_t kind = classify_devfreq_entry(de->d_name, full);
        if (kind == DEVFREQ_KIND_NONE) {
            continue;
        }
        if ((kind == DEVFREQ_KIND_GPU && ctx->devfreq_gpu_present) ||
            (kind == DEVFREQ_KIND_DDR && ctx->devfreq_ddr_present) ||
            (kind == DEVFREQ_KIND_L3  && ctx->devfreq_l3_present)) {
            continue;
        }

        devfreq_node_t *df = &ctx->devfreqs[ctx->devfreq_count];
        memset(df, 0, sizeof(*df));
        df->kind = kind;
        snprintf(df->name, sizeof(df->name), "%s", de->d_name);
        snprintf(df->dir_path, sizeof(df->dir_path), "%s", full);

        snprintf(avail_p, sizeof(avail_p), "%s/available_frequencies", full);
        df->opp_count = parse_u64_list(avail_p, df->opp_hz, MAX_OPPS);
        /* R4P10-W5 P0 + R4P10 P0-08: Filter GPU devfreq OPPs to verified real-silicon whitelist
         * (never allow illegal 300/921.6/1036.8 MHz or unbinned 1497.6 MHz).
         * If live available_frequencies has ZERO intersection with whitelist, fall back to
         * conservative legal OPP tier (<=556.8 MHz), NEVER full 1392 MHz! */
        if (kind == DEVFREQ_KIND_GPU) {
            static const uint64_t k_o1_gpu_conservative_opps_hz[] = {
                52225000ULL, 104450000ULL, 156675000ULL, 208900000ULL,
                278530000ULL, 334230000ULL, 441600000ULL, 556800000ULL,
            };
            size_t raw_cnt = df->opp_count;
            size_t keep = 0;
            for (size_t k = 0; k < raw_cnt; k++) {
                if (is_legal_xring_gpu_opp_hz(df->opp_hz[k])) {
                    df->opp_hz[keep++] = df->opp_hz[k];
                } else {
                    ctx->illegal_gpu_opp_blocked++;
                }
            }
            if (keep > 0) {
                df->opp_count = keep;
                ctx->gpu_opp_conservative_fallback = false;
            } else {
                memcpy(df->opp_hz, k_o1_gpu_conservative_opps_hz, sizeof(k_o1_gpu_conservative_opps_hz));
                df->opp_count = sizeof(k_o1_gpu_conservative_opps_hz) / sizeof(k_o1_gpu_conservative_opps_hz[0]);
                ctx->gpu_opp_conservative_fallback = true;
            }
        }

        if (df->opp_count > 0) {
            df->hw_min_hz = df->opp_hz[0];
            df->hw_max_hz = df->opp_hz[df->opp_count - 1];
        } else {
            (void)read_u64_file(min_p, &df->hw_min_hz);
            (void)read_u64_file(max_p, &df->hw_max_hz);
        }
        if (kind == DEVFREQ_KIND_GPU && df->hw_max_hz > O1_GPU_SWEET_850MV_HZ) {
            df->hw_max_hz = O1_GPU_SWEET_850MV_HZ;
        }
        if (df->hw_max_hz == 0) {
            continue;
        }

        df->present = true;
        ctx->devfreq_count++;
        if (kind == DEVFREQ_KIND_GPU) ctx->devfreq_gpu_present = true;
        if (kind == DEVFREQ_KIND_DDR) ctx->devfreq_ddr_present = true;
        if (kind == DEVFREQ_KIND_L3)  ctx->devfreq_l3_present = true;
        added_any = true;

        log_msg(ctx, "devfreq %s (%s) min=%" PRIu64 " max=%" PRIu64 " opps=%zu",
                df->name, devfreq_kind_name(df->kind),
                df->hw_min_hz, df->hw_max_hz, df->opp_count);
        if (kind == DEVFREQ_KIND_GPU) {
            char pol_p[PATH_MAX], pidx_p[PATH_MAX], poll_p[PATH_MAX];
            snprintf(pol_p, sizeof(pol_p), "%s/dynamic/policy", full);
            if (access(pol_p, F_OK) == 0) {
                snprintf(ctx->gpu_dyn_policy.path, sizeof(ctx->gpu_dyn_policy.path), "%s", pol_p);
                ctx->gpu_dyn_policy.present = true;
            }
            snprintf(pidx_p, sizeof(pidx_p), "%s/dynamic/policy_index", full);
            if (access(pidx_p, F_OK) == 0) {
                snprintf(ctx->gpu_dyn_policy_index.path, sizeof(ctx->gpu_dyn_policy_index.path), "%s", pidx_p);
                ctx->gpu_dyn_policy_index.present = true;
            }
            snprintf(poll_p, sizeof(poll_p), "%s/polling_interval", full);
            if (access(poll_p, F_OK) == 0) {
                snprintf(ctx->gpu_polling_knob.path, sizeof(ctx->gpu_polling_knob.path), "%s", poll_p);
                ctx->gpu_polling_knob.present = true;
            }
            {
                char util_p[PATH_MAX], nutil_p[PATH_MAX], cf_p[PATH_MAX];
                snprintf(util_p, sizeof(util_p), "%s/util", full);
                if (access(util_p, R_OK) == 0) {
                    snprintf(ctx->gpu_util_path, sizeof(ctx->gpu_util_path), "%s", util_p);
                }
                snprintf(nutil_p, sizeof(nutil_p), "%s/normalized_util", full);
                if (access(nutil_p, R_OK) == 0) {
                    snprintf(ctx->gpu_norm_util_path, sizeof(ctx->gpu_norm_util_path), "%s", nutil_p);
                }
                snprintf(cf_p, sizeof(cf_p), "%s/cur_freq", full);
                if (access(cf_p, R_OK) == 0) {
                    snprintf(ctx->gpu_cur_freq_path, sizeof(ctx->gpu_cur_freq_path), "%s", cf_p);
                }
            }
        }
        if (kind == DEVFREQ_KIND_DDR || kind == DEVFREQ_KIND_L3) {
            char ag_p[PATH_MAX], gov_p[PATH_MAX], abuf[256];
            snprintf(ag_p, sizeof(ag_p), "%s/available_governors", full);
            snprintf(gov_p, sizeof(gov_p), "%s/governor", full);
            int ag_fd = open(ag_p, O_RDONLY | O_CLOEXEC);
            if (ag_fd >= 0) {
                ssize_t n = read(ag_fd, abuf, sizeof(abuf) - 1);
                close(ag_fd);
                if (n > 0) {
                    abuf[n] = '\0';
                    /* #10S errata: ddr_devfreq_get_dev_status() and l3_devfreq_get_dev_status()
                     * are 3-instruction zero stubs (bti c; mov w0, wzr; ret); simple_ondemand
                     * locks frequency at max. Always keep powersave + PM-QoS min_freq floor votes. */
                    if (strstr(abuf, "powersave") != NULL && access(gov_p, F_OK) == 0) {
                        df->has_powersave = true;
                        snprintf(df->gov_knob.path, sizeof(df->gov_knob.path), "%s", gov_p);
                        df->gov_knob.present = true;
                    }
                }
            }
        }
    }
    closedir(d);
    return added_any;
}

static void discover_devfreq_nodes(perf_ctx_t *ctx)
{
    ctx->devfreq_count = 0;
    ctx->devfreq_gpu_present = false;
    ctx->devfreq_ddr_present = false;
    ctx->devfreq_l3_present = false;
    (void)probe_missing_devfreq_nodes(ctx);
}

static void discover_walt_and_xres_knobs(perf_ctx_t *ctx)
{
    static const char *const k_walt_rels[MAX_WALT_KNOBS] = {
        "/proc/sys/walt/sched_upmigrate",
        "/proc/sys/walt/sched_downmigrate",
        "/proc/sys/walt/sched_group_upmigrate",
        "/proc/sys/walt/sched_group_downmigrate",
        "/proc/sys/walt/sched_min_task_util_for_boost",
        "/proc/sys/walt/sched_min_task_util_for_colocation",
        "/proc/sys/walt/input_boost/sched_boost_on_input",
        "/proc/sys/walt/input_boost/input_boost_ms",
    };
    static const char *const k_xres_names[MAX_XRES_KNOBS] = {
        "hispeed_load",
        "min_sample_time",
        "rate_limit_us",
        "hispeed_freq",
        "rtg_boost_freq",
        "pl_max_freq",
        "target_loads",
    };

    ctx->walt_ready = false;
    for (size_t i = 0; i < MAX_WALT_KNOBS; i++) {
        build_path(ctx, ctx->walt_knobs[i].path, sizeof(ctx->walt_knobs[i].path), k_walt_rels[i]);
        ctx->walt_knobs[i].last_val[0] = '\0';
        ctx->walt_knobs[i].present = (access(ctx->walt_knobs[i].path, F_OK) == 0);
        if (ctx->walt_knobs[i].present) {
            ctx->walt_ready = true;
        }
    }

    build_path(ctx, ctx->walt_pp_temp_knob.path, sizeof(ctx->walt_pp_temp_knob.path),
               "/proc/sys/walt/task_pp_temp");
    ctx->walt_pp_temp_knob.last_val[0] = '\0';
    ctx->walt_pp_temp_knob.present = (access(ctx->walt_pp_temp_knob.path, F_OK) == 0);

    build_path(ctx, ctx->walt_pp_delay_knob.path, sizeof(ctx->walt_pp_delay_knob.path),
               "/proc/sys/walt/task_pp_delay");
    ctx->walt_pp_delay_knob.last_val[0] = '\0';
    ctx->walt_pp_delay_knob.present = (access(ctx->walt_pp_delay_knob.path, F_OK) == 0);

    ctx->xres_ready = false;
    for (size_t c = 0; c < MAX_CLUSTERS; c++) {
        if (!ctx->clusters[c].present) {
            continue;
        }
        for (size_t k = 0; k < MAX_XRES_KNOBS; k++) {
            snprintf(ctx->xres_knobs[c][k].path, sizeof(ctx->xres_knobs[c][k].path),
                     "%s/xres/%s", ctx->clusters[c].dir_path, k_xres_names[k]);
            ctx->xres_knobs[c][k].last_val[0] = '\0';
            ctx->xres_knobs[c][k].present = (access(ctx->xres_knobs[c][k].path, F_OK) == 0);
            if (ctx->xres_knobs[c][k].present) {
                ctx->xres_ready = true;
            }
        }
    }
}

static void write_cgroup_member(perf_ctx_t *ctx, const char *subgrp, bool is_tid, int id);

/* R4P10-W5 P1: DSU-120 L3 MPAM discovery & partitioning (/sys/devices/platform/eb210000.dsu_msc) */
static void discover_mpam_nodes(perf_ctx_t *ctx)
{
    ctx->mpam_ready = false;
    ctx->mpam_has_atomic_partid_cpbm = false;
    ctx->mpam_msc_dir[0] = '\0';
    ctx->mpam_ctrl_dir[0] = '\0';

    char msc_dir[PATH_MAX];
    build_path(ctx, msc_dir, sizeof(msc_dir), "/sys/devices/platform/eb210000.dsu_msc");
    struct stat st;
    if (stat(msc_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        char p_atom[PATH_MAX], p_sel[PATH_MAX], p_cpbm[PATH_MAX];
        snprintf(p_atom, sizeof(p_atom), "%s/mpam_partid_cpbm", msc_dir);
        snprintf(p_sel, sizeof(p_sel), "%s/mpam_partid_select", msc_dir);
        snprintf(p_cpbm, sizeof(p_cpbm), "%s/mpam_cpbm", msc_dir);
        bool has_atom = (access(p_atom, F_OK) == 0);
        bool has_pair = (access(p_sel, F_OK) == 0 && access(p_cpbm, F_OK) == 0);
        if (has_atom || has_pair) {
            snprintf(ctx->mpam_msc_dir, sizeof(ctx->mpam_msc_dir), "%s", msc_dir);
            ctx->mpam_has_atomic_partid_cpbm = has_atom;
            ctx->mpam_ready = true;
        }
    }

    static const char *const k_mpam_ctrl_dirs[] = {
        "/sys/devices/system/cpu/mpam",
        "/sys/kernel/mpam",
        NULL
    };
    for (size_t i = 0; k_mpam_ctrl_dirs[i]; i++) {
        char cdir[PATH_MAX];
        build_path(ctx, cdir, sizeof(cdir), k_mpam_ctrl_dirs[i]);
        if (stat(cdir, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(ctx->mpam_ctrl_dir, sizeof(ctx->mpam_ctrl_dir), "%s", cdir);
            break;
        }
    }
}

/* R4P10 P1-17: Serialize ALL MPAM sysfs writes (especially 2-step select+cpbm) across threads */
static pthread_mutex_t g_mpam_write_lock = PTHREAD_MUTEX_INITIALIZER;

static bool mpam_parse_hex_u64(const char *s, uint64_t *out)
{
    if (!s || !s[0] || !out) {
        return false;
    }
    while (*s == ' ' || *s == '\t') s++;
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &endp, 16);
    if (errno != 0 || endp == s) {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool write_mpam_partid_cpbm(perf_ctx_t *ctx, unsigned int partid, const char *cpbm_hex)
{
    if (!ctx || !ctx->mpam_ready || !cpbm_hex || !cpbm_hex[0]) {
        return false;
    }
    uint64_t want_mask = 0ULL;
    if (!mpam_parse_hex_u64(cpbm_hex, &want_mask)) {
        return false;
    }

    pthread_mutex_lock(&g_mpam_write_lock);
    bool ok = false;

    if (ctx->mpam_has_atomic_partid_cpbm) {
        char p[PATH_MAX], val[32], rb[64];
        const char *hex_digits = (strncmp(cpbm_hex, "0x", 2) == 0 || strncmp(cpbm_hex, "0X", 2) == 0)
                                     ? (cpbm_hex + 2)
                                     : cpbm_hex;
        snprintf(p, sizeof(p), "%s/mpam_partid_cpbm", ctx->mpam_msc_dir);
        snprintf(val, sizeof(val), "%u %s\n", partid, hex_digits);
        if (write_sysfs_str(ctx, p, val) == 0) {
            ctx->mpam_writes++;
            if (ctx->dry_run) {
                ok = true;
            } else if (read_text_file(p, rb, sizeof(rb)) > 0) {
                /* Verify readback matches "<partid> <hex>" or "<hex>" */
                char *sp = strchr(rb, ' ');
                uint64_t got_mask = 0ULL;
                if (sp != NULL) {
                    *sp = '\0';
                    char *ep = NULL;
                    unsigned long got_id = strtoul(rb, &ep, 10);
                    if (ep != rb && *ep == '\0' && got_id == (unsigned long)partid &&
                        mpam_parse_hex_u64(sp + 1, &got_mask) && got_mask == want_mask) {
                        ok = true;
                    }
                } else if (mpam_parse_hex_u64(rb, &got_mask) && got_mask == want_mask) {
                    ok = true;
                }
                if (!ok) {
                    ctx->mpam_readback_failures++;
                }
            } else {
                ctx->mpam_readback_failures++;
            }
        }
    }

    if (!ok) {
        char p_sel[PATH_MAX], p_cpbm[PATH_MAX], sel_s[16], cpbm_s[24], rb[64];
        snprintf(p_sel, sizeof(p_sel), "%s/mpam_partid_select", ctx->mpam_msc_dir);
        snprintf(p_cpbm, sizeof(p_cpbm), "%s/mpam_cpbm", ctx->mpam_msc_dir);
        snprintf(sel_s, sizeof(sel_s), "%u\n", partid);
        snprintf(cpbm_s, sizeof(cpbm_s), "%s\n", cpbm_hex);
        if (access(p_sel, F_OK) == 0 && access(p_cpbm, F_OK) == 0) {
            if (write_sysfs_str(ctx, p_sel, sel_s) == 0) {
                ctx->mpam_writes++;
                int64_t rb_sel = -1;
                bool sel_ok = ctx->dry_run ||
                              (read_i64_file(p_sel, &rb_sel) && rb_sel == (int64_t)partid);
                if (sel_ok && write_sysfs_str(ctx, p_cpbm, cpbm_s) == 0) {
                    ctx->mpam_writes++;
                    uint64_t got_mask = 0ULL;
                    if (ctx->dry_run ||
                        (read_text_file(p_cpbm, rb, sizeof(rb)) > 0 &&
                         mpam_parse_hex_u64(rb, &got_mask) && got_mask == want_mask)) {
                        ok = true;
                    } else {
                        ctx->mpam_readback_failures++;
                    }
                } else {
                    ctx->mpam_readback_failures++;
                }
            }
        }
    }

    pthread_mutex_unlock(&g_mpam_write_lock);
    return ok;
}

static void apply_mpam_policy(perf_ctx_t *ctx, perf_state_t target)
{
    if (!ctx || !ctx->mpam_ready) {
        return;
    }
    if (!ctx->mpam_enabled_written && ctx->mpam_ctrl_dir[0] != '\0') {
        char en_p[PATH_MAX];
        snprintf(en_p, sizeof(en_p), "%s/mpam_enable", ctx->mpam_ctrl_dir);
        if (access(en_p, F_OK) == 0) {
            pthread_mutex_lock(&g_mpam_write_lock);
            int wrc = write_sysfs_str(ctx, en_p, "1\n");
            int64_t rb = 0;
            bool en_ok = (wrc == 0) && (ctx->dry_run || (read_i64_file(en_p, &rb) && rb == 1));
            pthread_mutex_unlock(&g_mpam_write_lock);
            if (en_ok) {
                ctx->mpam_writes++;
                ctx->mpam_enabled_written = true;
            } else {
                ctx->mpam_readback_failures++;
            }
        } else {
            ctx->mpam_enabled_written = true;
        }
    }
    if (!ctx->mpam_cgroups_mapped) {
        bool all_ok = true;
        if (ctx->mpam_ctrl_dir[0] != '\0') {
            char cg_p[PATH_MAX];
            snprintf(cg_p, sizeof(cg_p), "%s/mpam_partid_map_cgroup", ctx->mpam_ctrl_dir);
            if (access(cg_p, F_OK) == 0) {
                static const char *const k_cg_maps[] = {
                    "top-app 4\n",
                    "foreground 4\n",
                    "vip 4\n",
                    "background 8\n",
                    "system-background 8\n",
                };
                pthread_mutex_lock(&g_mpam_write_lock);
                for (size_t i = 0; i < sizeof(k_cg_maps) / sizeof(k_cg_maps[0]); i++) {
                    if (write_sysfs_str(ctx, cg_p, k_cg_maps[i]) == 0) {
                        ctx->mpam_writes++;
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                pthread_mutex_unlock(&g_mpam_write_lock);
            }
        }
        if (all_ok && !write_mpam_partid_cpbm(ctx, MPAM_PARTID_FG, MPAM_CPBM_FG_FULL)) {
            all_ok = false;
        }
        /* R4P10 P1-17: Set mpam_cgroups_mapped ONLY when ALL required writes + readbacks succeed */
        if (all_ok) {
            ctx->mpam_cgroups_mapped = true;
        }
    }

    perf_mode_t eff_mode = ctx->perf_mode;
    if (ctx->game_bridge_active && ctx->perf_mode != PERF_MODE_POWERSAVE &&
        ctx->game_bridge_perf_mode_val <= DIJUN_R4P10_GAME_PERF_MODE_MAX) {
        eff_mode = (perf_mode_t)ctx->game_bridge_perf_mode_val;
    }
    const bool gaming_l3_protect = (target != PERF_STATE_STANDBY && target != PERF_STATE_AOD_DOZE) &&
                                   (ctx->game_bridge_active ||
                                    eff_mode == PERF_MODE_PERFORMANCE ||
                                    eff_mode == PERF_MODE_MONSTER);
    const char *want_bg = gaming_l3_protect ? MPAM_CPBM_BG_GAME : MPAM_CPBM_BG_DAILY;
    if (strcmp(ctx->last_mpam_bg_cpbm, want_bg) == 0) {
        ctx->sysfs_dedup_hits++;
        return;
    }
    if (write_mpam_partid_cpbm(ctx, MPAM_PARTID_BG, want_bg)) {
        snprintf(ctx->last_mpam_bg_cpbm, sizeof(ctx->last_mpam_bg_cpbm), "%s", want_bg);
    }
}

/* R4P10 P1-14: Persistent /dev/sched_rtg_ctrl fd & formal 40B grp_data ioctls
 * (CREATE_RTG_GRP -> ADD_RTG_THREAD -> hold fd open -> REMOVE_RTG_THREAD -> DESTROY_RTG_GRP -> close). */
static int walt_rtg_exec_ioctl(perf_ctx_t *ctx, struct perf_rtg_grp_data *gd, bool close_fd)
{
    if (!ctx) {
        return -EINVAL;
    }
    if (ctx->walt_rtg_ioctl_hook) {
        return ctx->walt_rtg_ioctl_hook(&ctx->walt_rtg_fd, gd, close_fd, ctx->walt_rtg_ioctl_user);
    }
    if (close_fd) {
        if (ctx->walt_rtg_fd >= 0) {
            close(ctx->walt_rtg_fd);
            ctx->walt_rtg_fd = -1;
        }
        return 0;
    }
    if (!gd) {
        return -EINVAL;
    }
    if (ctx->dry_run || ctx->sys_root[0] != '\0') {
        if (gd->rtg_cmd == PERF_CMD_CREATE_RTG_GRP) {
            gd->grp_id = 2;
            return 2;
        }
        return 0;
    }
    if (ctx->walt_rtg_fd < 0) {
        ctx->walt_rtg_fd = open(DEFAULT_SCHED_RTG_DEV_PATH, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (ctx->walt_rtg_fd < 0) {
            return -errno;
        }
    }
    int rc = ioctl(ctx->walt_rtg_fd, PERF_RTG_CMD_SET_RTG_GRP, gd);
    if (rc < 0) {
        return -errno;
    }
    return rc;
}

static int apply_walt_rtg_unbind_tid(perf_ctx_t *ctx, int tid, int grp_id)
{
    if (!ctx || tid <= 0) {
        return -EINVAL;
    }
    if (ctx->walt_rtg_hook) {
        return ctx->walt_rtg_hook(tid, 0, ctx->walt_rtg_user);
    }
    if (grp_id < 2) {
        return 0;
    }
    struct perf_rtg_grp_data gd;
    memset(&gd, 0, sizeof(gd));
    gd.rtg_cmd = PERF_CMD_REMOVE_RTG_THREAD;
    gd.grp_id = grp_id;
    gd.tid_num = 1;
    gd.tids[0] = tid;
    return walt_rtg_exec_ioctl(ctx, &gd, false);
}

static void release_walt_rtg_group_fd(perf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    if (ctx->walt_rtg_hook) {
        ctx->walt_rtg_grp_id = 0;
        return;
    }
    if (ctx->walt_rtg_grp_id >= 2) {
        struct perf_rtg_grp_data gd;
        memset(&gd, 0, sizeof(gd));
        gd.rtg_cmd = PERF_CMD_DESTROY_RTG_GRP;
        gd.grp_id = ctx->walt_rtg_grp_id;
        (void)walt_rtg_exec_ioctl(ctx, &gd, false);
        ctx->walt_rtg_grp_id = 0;
    }
    if (ctx->walt_rtg_fd >= 0 || ctx->walt_rtg_ioctl_hook) {
        (void)walt_rtg_exec_ioctl(ctx, NULL, true);
    }
}

static int apply_walt_rtg_bind_tid(perf_ctx_t *ctx, int tid, int *out_grp_id)
{
    if (!ctx || tid <= 0 || !out_grp_id) {
        return -EINVAL;
    }
    if (ctx->walt_rtg_hook) {
        int rc = ctx->walt_rtg_hook(tid, 2, ctx->walt_rtg_user);
        if (rc == 0) {
            *out_grp_id = 2;
        }
        return rc;
    }
    if (ctx->walt_rtg_grp_id < 2) {
        struct perf_rtg_grp_data cgd;
        memset(&cgd, 0, sizeof(cgd));
        cgd.rtg_cmd = PERF_CMD_CREATE_RTG_GRP;
        cgd.grp_type = 1;
        cgd.rt_cnt = 1;
        int crc = walt_rtg_exec_ioctl(ctx, &cgd, false);
        int new_gid = (crc >= 2) ? crc : cgd.grp_id;
        if (crc < 0 || new_gid < 2) {
            release_walt_rtg_group_fd(ctx);
            return (crc < 0) ? crc : -EINVAL;
        }
        ctx->walt_rtg_grp_id = new_gid;
    }
    struct perf_rtg_grp_data agd;
    memset(&agd, 0, sizeof(agd));
    agd.rtg_cmd = PERF_CMD_ADD_RTG_THREAD;
    agd.grp_id = ctx->walt_rtg_grp_id;
    agd.tid_num = 1;
    agd.tids[0] = tid;
    int arc = walt_rtg_exec_ioctl(ctx, &agd, false);
    if (arc < 0) {
        return arc;
    }
    *out_grp_id = ctx->walt_rtg_grp_id;
    return 0;
}

static void sync_game_render_walt_rtg(perf_ctx_t *ctx)
{
    /* Even when !ctx->walt_rtg_enabled, still cleanly unbind any residual association! */
    int want_tid = (ctx->walt_rtg_enabled && ctx->game_bridge_active &&
                    ctx->screen_on && !ctx->aod_doze_active &&
                    ctx->game_bridge_render_tid > 1)
                       ? ctx->game_bridge_render_tid
                       : 0;

    if (ctx->walt_rtg_bound_tid > 0 && ctx->walt_rtg_bound_tid != want_tid) {
        int urc = apply_walt_rtg_unbind_tid(ctx, ctx->walt_rtg_bound_tid, ctx->walt_rtg_bound_grp);
        if (urc == 0 || urc == -ESRCH || urc == -ENOENT) {
            ctx->walt_rtg_unbinds++;
            ctx->walt_rtg_bound_tid = 0;
            ctx->walt_rtg_bound_grp = 0;
        } else {
            /* Keep cached bound_tid so next step retries unbinding! */
            ctx->walt_rtg_unbind_failures++;
            return;
        }
    }
    if (want_tid == 0) {
        if (ctx->walt_rtg_bound_tid == 0 && (ctx->walt_rtg_grp_id >= 2 || ctx->walt_rtg_fd >= 0)) {
            release_walt_rtg_group_fd(ctx);
        }
        return;
    }
    if (ctx->walt_rtg_bound_tid != want_tid) {
        write_cgroup_member(ctx, "vip", true, want_tid);
        int assigned_grp = 0;
        if (apply_walt_rtg_bind_tid(ctx, want_tid, &assigned_grp) == 0 && assigned_grp >= 2) {
            ctx->walt_rtg_bound_tid = want_tid;
            ctx->walt_rtg_bound_grp = assigned_grp;
            ctx->walt_rtg_binds++;
        }
    }
}

static bool perf_parse_strict_u64(const char *s, uint64_t *out)
{
    if (!s || !s[0] || !out || s[0] == '-' || s[0] == '+') {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &endp, 0);
    if (errno != 0 || endp == s || *endp != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool perf_parse_strict_u32(const char *s, uint32_t *out)
{
    uint64_t v = 0ULL;
    if (!perf_parse_strict_u64(s, &v) || v > (uint64_t)UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool perf_parse_strict_i32(const char *s, int32_t *out)
{
    if (!s || !s[0] || !out) {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0' || v < INT32_MIN || v > INT32_MAX) {
        return false;
    }
    *out = (int32_t)v;
    return true;
}

static bool perf_load_boot_id(const perf_ctx_t *ctx, char out[DIJUN_R4P10_BOOT_ID_BUF_SIZE])
{
    out[0] = '\0';
    char p[PATH_MAX], buf[64];
    build_path(ctx, p, sizeof(p), DIJUN_R4P10_BOOT_ID_PROC_PATH);
    if (read_text_file(p, buf, sizeof(buf)) > 0 && dijun_r4p10_boot_id_is_valid(buf)) {
        memcpy(out, buf, DIJUN_R4P10_BOOT_ID_BUF_SIZE);
        return true;
    }
    if (ctx->sys_root[0] != '\0' &&
        read_text_file(DIJUN_R4P10_BOOT_ID_PROC_PATH, buf, sizeof(buf)) > 0 &&
        dijun_r4p10_boot_id_is_valid(buf)) {
        memcpy(out, buf, DIJUN_R4P10_BOOT_ID_BUF_SIZE);
        return true;
    }
    return false;
}

static bool perf_is_forbidden_gb_key(const char *k)
{
    if (!k) {
        return false;
    }
    if (dijun_r4p10_is_deprecated_game_bridge_key(k)) {
        return true;
    }
    return strcmp(k, "bypass_enable") == 0 ||
           strcmp(k, "BYPASS_CHARGE_ENABLE") == 0 ||
           strcmp(k, "BYPASS_CHARGING_THRESHOLD") == 0 ||
           strcmp(k, "game_state") == 0 ||
           strcmp(k, "renderThreadId") == 0 ||
           strcmp(k, "gameMinFps") == 0 ||
           strcmp(k, "gameMaxFps") == 0;
}

static bool perf_parse_gb_event(const char *v, dijun_r4p10_game_event_t *out)
{
    if (!v || !v[0] || !out) {
        return false;
    }
    if (dijun_r4p10_game_event_from_str(v, out)) {
        return true;
    }
    uint32_t n = 0U;
    if (perf_parse_strict_u32(v, &n) && n < (uint32_t)DIJUN_R4P10_GAME_EVENT_COUNT) {
        *out = (dijun_r4p10_game_event_t)n;
        return true;
    }
    return false;
}

static void clear_game_bridge_state(perf_ctx_t *ctx)
{
    ctx->game_bridge_active = false;
    ctx->game_bridge_bypass_enable = false;
    ctx->game_bridge_bypass_soc_min = 0;
    ctx->game_bridge_min_fps = 0;
    ctx->game_bridge_max_fps = 0;
    ctx->game_bridge_perf_mode_val = 1U;
    ctx->game_bridge_pid = 0;
    ctx->game_bridge_render_tid = 0;
    ctx->game_bridge_bundle[0] = '\0';
    ctx->game_bridge_perf_mode[0] = '\0';
    ctx->game_bridge_ts_ms = 0ULL;
    ctx->game_bridge_origin_mono_ms = 0ULL;
    ctx->game_bridge_ttl_ms = 0U;
}

static bool reload_game_bridge_if_needed(perf_ctx_t *ctx, uint64_t now_ms, bool force)
{
    if (!ctx || ctx->game_bridge_path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (lstat(ctx->game_bridge_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        bool was = ctx->game_bridge_active || ctx->game_bridge_render_tid > 0;
        ctx->game_bridge_cached_present = false;
        ctx->game_bridge_v1_parsed = false;
        clear_game_bridge_state(ctx);
        return was;
    }

    (void)perf_load_boot_id(ctx, ctx->current_boot_id);

    bool file_changed = force || !ctx->game_bridge_cached_present ||
                        st.st_mtim.tv_sec != ctx->game_bridge_mtime_sec ||
                        st.st_mtim.tv_nsec != ctx->game_bridge_mtime_nsec ||
                        st.st_size != ctx->game_bridge_size;
    if (!file_changed) {
        if (ctx->game_bridge_active) {
            bool still_valid = ctx->game_bridge_v1_parsed &&
                               (dijun_r4p10_game_bridge_validate(&ctx->game_bridge_v1,
                                                                 ctx->current_boot_id,
                                                                 now_ms) == DIJUN_R4P10_GB_VALID) &&
                               (ctx->game_bridge_v1.active == 1U);
            if (!still_valid) {
                clear_game_bridge_state(ctx);
                return true;
            }
        }
        return false;
    }

    ctx->game_bridge_cached_present = true;
    ctx->game_bridge_mtime_sec = st.st_mtim.tv_sec;
    ctx->game_bridge_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->game_bridge_size = st.st_size;

    char buf[1536];
    int fd = open(ctx->game_bridge_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        bool was = ctx->game_bridge_active;
        ctx->game_bridge_v1_parsed = false;
        clear_game_bridge_state(ctx);
        return was;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) {
        bool was = ctx->game_bridge_active;
        ctx->game_bridge_v1_parsed = false;
        clear_game_bridge_state(ctx);
        return was;
    }
    buf[n] = '\0';

    dijun_r4p10_game_bridge_v1_t gb;
    memset(&gb, 0, sizeof(gb));
    bool saw_schema = false, saw_boot_id = false, saw_mono = false, saw_ttl = false;
    bool saw_active = false, saw_event = false, saw_pid = false, saw_uid = false;
    bool saw_render_tid = false, saw_min_fps = false, saw_max_fps = false, saw_perf_mode = false;
    bool saw_gb_en = false, saw_gb_soc = false;
    bool rejected = false;
    char bundle[96] = {0};

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '\0' || *line == '#') continue;
        char *cr = strchr(line, '\r');
        if (cr) *cr = '\0';
        char *eq = strchr(line, '=');
        if (!eq) { rejected = true; break; }
        *eq = '\0';
        char *k = line;
        size_t klen = strlen(k);
        while (klen > 0U && (k[klen - 1U] == ' ' || k[klen - 1U] == '\t')) k[--klen] = '\0';
        char *v = eq + 1;
        while (*v == ' ' || *v == '\t') v++;
        size_t vlen = strlen(v);
        while (vlen > 0U && (v[vlen - 1U] == ' ' || v[vlen - 1U] == '\t')) v[--vlen] = '\0';

        if (perf_is_forbidden_gb_key(k)) {
            rejected = true;
            break;
        }
        if (strcmp(k, DIJUN_R4P10_GB_KEY_SCHEMA_VERSION) == 0) {
            if (!perf_parse_strict_u32(v, &gb.schema_version)) { rejected = true; break; }
            saw_schema = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_BOOT_ID) == 0) {
            if (strlen(v) != DIJUN_R4P10_BOOT_ID_LEN) { rejected = true; break; }
            memcpy(gb.boot_id, v, DIJUN_R4P10_BOOT_ID_BUF_SIZE);
            saw_boot_id = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MONO_MS) == 0) {
            if (!perf_parse_strict_u64(v, &gb.mono_ms)) { rejected = true; break; }
            saw_mono = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_TTL_MS) == 0) {
            if (!perf_parse_strict_u32(v, &gb.ttl_ms)) { rejected = true; break; }
            saw_ttl = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_ACTIVE) == 0) {
            if (!perf_parse_strict_u32(v, &gb.active)) { rejected = true; break; }
            saw_active = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_EVENT_TYPE) == 0) {
            if (!perf_parse_gb_event(v, &gb.event_type)) { rejected = true; break; }
            saw_event = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_PID) == 0) {
            if (!perf_parse_strict_i32(v, &gb.pid)) { rejected = true; break; }
            saw_pid = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_UID) == 0) {
            if (!perf_parse_strict_u32(v, &gb.uid)) { rejected = true; break; }
            saw_uid = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_RENDER_TID) == 0) {
            if (!perf_parse_strict_i32(v, &gb.render_tid)) { rejected = true; break; }
            saw_render_tid = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MIN_FPS) == 0) {
            if (!perf_parse_strict_u32(v, &gb.min_fps)) { rejected = true; break; }
            saw_min_fps = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MAX_FPS) == 0) {
            if (!perf_parse_strict_u32(v, &gb.max_fps)) { rejected = true; break; }
            saw_max_fps = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_PERF_MODE) == 0) {
            if (!perf_parse_strict_u32(v, &gb.perf_mode)) { rejected = true; break; }
            saw_perf_mode = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE) == 0) {
            if (!perf_parse_strict_u32(v, &gb.game_bypass_enable)) { rejected = true; break; }
            saw_gb_en = true;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN) == 0) {
            if (!perf_parse_strict_u32(v, &gb.game_bypass_soc_min)) { rejected = true; break; }
            saw_gb_soc = true;
        } else if (strcmp(k, "bundle") == 0 || strcmp(k, "bundleName") == 0) {
            snprintf(bundle, sizeof(bundle), "%s", v);
        }
    }

    bool valid = !rejected && saw_schema && saw_boot_id && saw_mono && saw_ttl &&
                 saw_active && saw_event && saw_pid && saw_uid && saw_render_tid &&
                 saw_min_fps && saw_max_fps && saw_perf_mode && saw_gb_en && saw_gb_soc &&
                 (dijun_r4p10_game_bridge_validate(&gb, ctx->current_boot_id, now_ms) == DIJUN_R4P10_GB_VALID);

    bool active = valid && (gb.active == 1U);
    if (active && gb.pid > 1) {
        bool is_live_root = (ctx->sys_root[0] == '\0' || strcmp(ctx->sys_root, "/") == 0);
        bool has_mock_proc = false;
        if (!is_live_root) {
            char p_flag[PATH_MAX], p_pid[PATH_MAX], p_one[PATH_MAX];
            build_path(ctx, p_flag, sizeof(p_flag), "/proc/.verify_proc");
            char rel_pid[64];
            snprintf(rel_pid, sizeof(rel_pid), "/proc/%d", (int)gb.pid);
            build_path(ctx, p_pid, sizeof(p_pid), rel_pid);
            build_path(ctx, p_one, sizeof(p_one), "/proc/1");
            has_mock_proc = (access(p_flag, F_OK) == 0 ||
                             access(p_pid, F_OK) == 0 ||
                             access(p_one, F_OK) == 0);
        }
        if (is_live_root || has_mock_proc) {
            char st_rel[96], st_full[PATH_MAX], st_buf[2048];
            snprintf(st_rel, sizeof(st_rel), "/proc/%d/status", (int)gb.pid);
            build_path(ctx, st_full, sizeof(st_full), st_rel);
            int sfd = open(st_full, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (sfd < 0) {
                active = false;
            } else {
                ssize_t sn = read(sfd, st_buf, sizeof(st_buf) - 1U);
                close(sfd);
                if (sn <= 0) {
                    active = false;
                } else {
                    st_buf[sn] = '\0';
                    bool uid_ok = false;
                    bool state_ok = true;
                    char *sp = NULL;
                    for (char *ln = strtok_r(st_buf, "\n", &sp); ln != NULL; ln = strtok_r(NULL, "\n", &sp)) {
                        if (strncmp(ln, "State:", 6) == 0) {
                            const char *sv = ln + 6;
                            while (*sv == ' ' || *sv == '\t') sv++;
                            if (*sv == 'Z' || *sv == 'X' || *sv == 'x') state_ok = false;
                        } else if (strncmp(ln, "Uid:", 4) == 0) {
                            unsigned long ruid = 0, euid = 0;
                            if (sscanf(ln + 4, "%lu %lu", &ruid, &euid) >= 2 &&
                                ruid == (unsigned long)gb.uid && euid == (unsigned long)gb.uid) {
                                uid_ok = true;
                            }
                        }
                    }
                    if (!uid_ok || !state_ok) {
                        active = false;
                    }
                }
            }
            if (active && gb.render_tid > 0) {
                char task_rel[128], task_full[PATH_MAX];
                snprintf(task_rel, sizeof(task_rel), "/proc/%d/task/%d",
                         (int)gb.pid, (int)gb.render_tid);
                build_path(ctx, task_full, sizeof(task_full), task_rel);
                if (access(task_full, F_OK) != 0) {
                    active = false;
                }
            }
        }
    }

    bool bypass_en = active && (gb.game_bypass_enable == 1U);
    int bypass_soc = active ? (int)gb.game_bypass_soc_min : 0;
    int min_fps = active ? (int)gb.min_fps : 0;
    int max_fps = active ? (int)gb.max_fps : 0;
    int render_tid = active ? (int)gb.render_tid : 0;
    uint32_t pm_val = active ? gb.perf_mode : 1U;

    bool changed = (active != ctx->game_bridge_active) ||
                   (render_tid != ctx->game_bridge_render_tid) ||
                   (bypass_en != ctx->game_bridge_bypass_enable) ||
                   (bypass_soc != ctx->game_bridge_bypass_soc_min) ||
                   (min_fps != ctx->game_bridge_min_fps) ||
                   (max_fps != ctx->game_bridge_max_fps) ||
                   (pm_val != ctx->game_bridge_perf_mode_val);

    ctx->game_bridge_v1 = gb;
    ctx->game_bridge_v1_parsed = valid;
    ctx->game_bridge_active = active;
    ctx->game_bridge_bypass_enable = bypass_en;
    ctx->game_bridge_bypass_soc_min = bypass_soc;
    ctx->game_bridge_min_fps = min_fps;
    ctx->game_bridge_max_fps = max_fps;
    ctx->game_bridge_perf_mode_val = pm_val;
    ctx->game_bridge_pid = active ? (pid_t)gb.pid : 0;
    ctx->game_bridge_render_tid = render_tid;
    ctx->game_bridge_ts_ms = active ? gb.mono_ms : 0ULL;
    ctx->game_bridge_origin_mono_ms = active ? gb.mono_ms : 0ULL;
    ctx->game_bridge_ttl_ms = active ? gb.ttl_ms : 0U;
    snprintf(ctx->game_bridge_bundle, sizeof(ctx->game_bridge_bundle), "%s", active ? bundle : "");
    snprintf(ctx->game_bridge_perf_mode, sizeof(ctx->game_bridge_perf_mode), "%s",
             active ? perf_mode_name((perf_mode_t)pm_val) : "");
    ctx->game_bridge_reloads++;
    return changed;
}

static bool write_cached_knob(perf_ctx_t *ctx, cached_sysfs_knob_t *k, const char *val)
{
    if (!k || !k->present || !val || !val[0]) {
        return false;
    }
    if (strcmp(k->last_val, val) == 0) {
        ctx->sysfs_dedup_hits++;
        return false;
    }
    if (write_sysfs_str(ctx, k->path, val) == 0) {
        snprintf(k->last_val, sizeof(k->last_val), "%s", val);
        return true;
    }
    return false;
}

static void discover_display_and_thermal(perf_ctx_t *ctx)
{
    /* Strictly read-only sysfs nodes — NEVER open /dev/dri/card0! */
    static const char *k_bl_actual[] = {
        "/sys/class/backlight/panel0-backlight/actual_brightness",
        "/sys/class/leds/lcd-backlight/brightness",
        NULL
    };
    static const char *k_bl_target[] = {
        "/sys/class/backlight/panel0-backlight/brightness",
        NULL
    };
    static const char *k_drm_en[] = {
        "/sys/class/drm/card0-DSI-1/enabled",
        "/sys/class/drm/card1-DSI-1/enabled",
        NULL
    };

    for (size_t i = 0; k_bl_actual[i]; i++) {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), k_bl_actual[i]);
        if (access(p, R_OK) == 0) {
            snprintf(ctx->backlight_actual_path, sizeof(ctx->backlight_actual_path), "%s", p);
            break;
        }
    }
    for (size_t i = 0; k_bl_target[i]; i++) {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), k_bl_target[i]);
        if (access(p, R_OK) == 0) {
            snprintf(ctx->backlight_target_path, sizeof(ctx->backlight_target_path), "%s", p);
            break;
        }
    }
    {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), "/sys/class/backlight/panel0-backlight/bl_power");
        if (access(p, R_OK) == 0) {
            snprintf(ctx->bl_power_path, sizeof(ctx->bl_power_path), "%s", p);
        }
    }
    for (size_t i = 0; k_drm_en[i]; i++) {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), k_drm_en[i]);
        if (access(p, R_OK) == 0) {
            snprintf(ctx->drm_enabled_path, sizeof(ctx->drm_enabled_path), "%s", p);
            break;
        }
    }
    {
        static const char *k_drm_dpms[] = {
            "/sys/class/drm/card0-DSI-1/dpms",
            "/sys/class/drm/card1-DSI-1/dpms",
            NULL
        };
        for (size_t i = 0; k_drm_dpms[i]; i++) {
            char dp[PATH_MAX];
            build_path(ctx, dp, sizeof(dp), k_drm_dpms[i]);
            if (access(dp, R_OK) == 0) {
                snprintf(ctx->drm_dpms_path, sizeof(ctx->drm_dpms_path), "%s", dp);
                break;
            }
        }
    }
    {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), "/sys/class/mi_display/disp-DSI-0/doze_brightness");
        if (access(p, R_OK) == 0) {
            snprintf(ctx->mi_doze_bl_path, sizeof(ctx->mi_doze_bl_path), "%s", p);
        }
        build_path(ctx, p, sizeof(p), "/sys/class/mi_display/disp-DSI-0/aod_state");
        if (access(p, R_OK) == 0) {
            snprintf(ctx->mi_aod_state_path, sizeof(ctx->mi_aod_state_path), "%s", p);
        }
        build_path(ctx, p, sizeof(p), "/sys/class/mi_display/disp-DSI-0/power_state");
        if (access(p, R_OK) == 0) {
            snprintf(ctx->mi_power_state_path, sizeof(ctx->mi_power_state_path), "%s", p);
        }
        build_path(ctx, ctx->devinfo_param_ws_path, sizeof(ctx->devinfo_param_ws_path),
                   DEFAULT_DEVINFO_PARAM_WS_PATH);
        build_path(ctx, ctx->proc_uptime_path, sizeof(ctx->proc_uptime_path), "/proc/uptime");
        build_path(ctx, ctx->aod_conf_path, sizeof(ctx->aod_conf_path), DEFAULT_AOD_CONF_PATH);
        build_path(ctx, ctx->smart_aod_conf_path, sizeof(ctx->smart_aod_conf_path), DEFAULT_SMART_AOD_CONF_PATH);
        build_path(ctx, ctx->smart_aod_state_path, sizeof(ctx->smart_aod_state_path), DEFAULT_SMART_AOD_STATE_PATH);
        build_path(ctx, ctx->aod_gesture_conf_path, sizeof(ctx->aod_gesture_conf_path), DEFAULT_AOD_GESTURE_CONF_PATH);
        build_path(ctx, ctx->aod_legacy_path, sizeof(ctx->aod_legacy_path), LEGACY_AOD_ENABLE_PATH);
        build_path(ctx, ctx->usb_online_path, sizeof(ctx->usb_online_path), DEFAULT_USB_ONLINE_PATH);
        build_path(ctx, ctx->wakelock_path, sizeof(ctx->wakelock_path), DEFAULT_WAKELOCK_PATH);
        build_path(ctx, ctx->anco_audio_state_path, sizeof(ctx->anco_audio_state_path), DEFAULT_ANCO_AUDIO_STATE_PATH);
    }

    ctx->sensor_count = 0;
    ctx->ignored_thermal_zones = 0;
    ctx->tz_discovered_mask = 0ULL;
    ctx->tz_valid_mask = 0ULL;
    ctx->tz_recognized_count = 0U;
    ctx->tz_valid_count = 0U;
    ctx->tz_missing_count = 0U;
    ctx->tz_duplicate_count = 0U;
    ctx->tz_critical_valid = false;
    ctx->quiet_therm_bound = false;
    ctx->battery_bound = false;
    for (int z = 0; z < MAX_THERMAL_SCAN_IDX && ctx->sensor_count < MAX_THERMAL_ZONES; z++) {
        char rel_t[128], rel_v[128], p_t[PATH_MAX], p_v[PATH_MAX], tbuf[64];
        snprintf(rel_t, sizeof(rel_t), "/sys/class/thermal/thermal_zone%d/type", z);
        snprintf(rel_v, sizeof(rel_v), "/sys/class/thermal/thermal_zone%d/temp", z);
        build_path(ctx, p_t, sizeof(p_t), rel_t);
        build_path(ctx, p_v, sizeof(p_v), rel_v);
        if (read_text_file(p_t, tbuf, sizeof(tbuf)) <= 0 || access(p_v, R_OK) != 0) {
            continue;
        }
        /* R4P10-W5 P0: Permanently exclude fake 35C shell-thermal (tz25), soc-lowtemp (tz26)
         * MIN aggregator, and any synthetic virtual/vsens stub! */
        if (strcmp(tbuf, "shell-thermal") == 0 ||
            strcmp(tbuf, "soc-lowtemp") == 0 ||
            contains_icase(tbuf, "virtual") ||
            strncmp(tbuf, "vsens", 5) == 0) {
            ctx->ignored_thermal_zones++;
            continue;
        }
        therm_domain_t dom = THERM_DOM_JUNCTION;
        int w_mc = 0, c_mc = 0, e_mc = 0;
        bool match = false;

        /* 1. Explicit XRING O1 real-silicon whitelist by exact thermal_zone/type */
        if (strcmp(tbuf, "quiet_therm") == 0) {
            dom = THERM_DOM_SKIN;
            w_mc = TEMP_SKIN_WARN_MC;
            c_mc = TEMP_SKIN_CRIT_MC;
            e_mc = TEMP_SKIN_EMERG_MC;
            ctx->quiet_therm_bound = true;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_QUIET);
            match = true;
        } else if (strcmp(tbuf, "cpu_therm") == 0) {
            /* Match cpu_therm PCB NTC BEFORE generic "cpu" so it is never misclassified as die.
             * Calibrated to OS4.0.5.0 board NTC margin (74 C emerg + 3 C exit hysteresis). */
            dom = THERM_DOM_PCB;
            w_mc = TEMP_PCB_WARN_MC;
            c_mc = TEMP_PCB_CRIT_MC;
            e_mc = TEMP_PCB_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_PCB);
            match = true;
        } else if (strcmp(tbuf, "battery") == 0 || strcmp(tbuf, "bms") == 0) {
            dom = THERM_DOM_BATTERY;
            w_mc = TEMP_BATT_WARN_MC;
            c_mc = TEMP_BATT_CRIT_MC;
            e_mc = TEMP_BATT_EMERG_MC;
            ctx->battery_bound = true;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_BATTERY);
            match = true;
        } else if (strcmp(tbuf, "conn_therm") == 0) {
            dom = THERM_DOM_CONNECTOR;
            w_mc = TEMP_CONN_WARN_MC;
            c_mc = TEMP_CONN_CRIT_MC;
            e_mc = TEMP_CONN_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_CONN);
            match = true;
        } else if (strcmp(tbuf, "flash_therm") == 0) {
            /* Dual-LED flash/torch NTC hits 62.2 C at 500 mA normal torch (torch daemon
             * owns 68 C derate & 75 C LED hard shutoff); keep 78 C runaway backstop here. */
            dom = THERM_DOM_AUX_BOARD;
            w_mc = TEMP_FLASH_WARN_MC;
            c_mc = TEMP_FLASH_CRIT_MC;
            e_mc = TEMP_FLASH_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_AUX_BOARD);
            match = true;
        } else if (strcmp(tbuf, "charger_therm") == 0 ||
                   strcmp(tbuf, "wifi_therm") == 0 ||
                   strcmp(tbuf, "wireless_therm") == 0 ||
                   strcmp(tbuf, "pa_therm0") == 0 ||
                   strcmp(tbuf, "pa_therm1") == 0 ||
                   strcmp(tbuf, "subboard_therm") == 0) {
            dom = THERM_DOM_AUX_BOARD;
            w_mc = TEMP_AUX_BOARD_WARN_MC;
            c_mc = TEMP_AUX_BOARD_CRIT_MC;
            e_mc = TEMP_AUX_BOARD_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_AUX_BOARD);
            match = true;
        } else if (strcmp(tbuf, "gpu-ss-max") == 0 ||
                   strcmp(tbuf, "gpu-crg") == 0 ||
                   strncmp(tbuf, "gpu-ss-", 7) == 0) {
            dom = THERM_DOM_GPU_DIE;
            w_mc = TEMP_JUNC_WARN_MC;
            c_mc = TEMP_JUNC_CRIT_MC;
            e_mc = TEMP_JUNC_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_DIE) | (1ULL << TZ_BIT_GPU_DIE);
            match = true;
        } else if (strcmp(tbuf, "npu-ss-max") == 0 ||
                   strcmp(tbuf, "npu-crg") == 0 ||
                   strncmp(tbuf, "npu-ss-", 7) == 0) {
            dom = THERM_DOM_NPU_DIE;
            w_mc = TEMP_JUNC_WARN_MC;
            c_mc = TEMP_JUNC_CRIT_MC;
            e_mc = TEMP_JUNC_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_DIE) | (1ULL << TZ_BIT_NPU_DIE);
            match = true;
        } else if (strcmp(tbuf, "soc-thermal") == 0 ||
                   strcmp(tbuf, "cpu-crg") == 0 ||
                   strcmp(tbuf, "cpu-top") == 0 ||
                   strcmp(tbuf, "cpub-pause") == 0 ||
                   strcmp(tbuf, "soc-hp") == 0 ||
                   strncmp(tbuf, "cpu-ccw-", 8) == 0 ||
                   strcmp(tbuf, "cpu-8") == 0 || strcmp(tbuf, "cpu-9") == 0 ||
                   strcmp(tbuf, "cpu-5") == 0 || strcmp(tbuf, "cpu-6") == 0 ||
                   strcmp(tbuf, "cpu-3") == 0 || strcmp(tbuf, "cpu-0") == 0 ||
                   strcmp(tbuf, "ddr-0") == 0 || strcmp(tbuf, "ddr-1") == 0) {
            dom = THERM_DOM_JUNCTION;
            w_mc = TEMP_JUNC_WARN_MC;
            c_mc = TEMP_JUNC_CRIT_MC;
            e_mc = TEMP_JUNC_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_DIE);
            match = true;
        } else if (contains_icase(tbuf, "board") || contains_icase(tbuf, "xo_therm") ||
                   contains_icase(tbuf, "skin")) {
            /* Legacy mock fixture compatibility (e.g. board_therm / skin) */
            dom = THERM_DOM_SKIN;
            w_mc = TEMP_SKIN_WARN_MC;
            c_mc = TEMP_SKIN_CRIT_MC;
            e_mc = TEMP_SKIN_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_QUIET);
            match = true;
        } else if (contains_icase(tbuf, "x925") || contains_icase(tbuf, "a725") ||
                   contains_icase(tbuf, "cpu_")) {
            /* Legacy mock fixture compatibility (e.g. cpu_x925_tz) */
            dom = THERM_DOM_JUNCTION;
            w_mc = TEMP_JUNC_WARN_MC;
            c_mc = TEMP_JUNC_CRIT_MC;
            e_mc = TEMP_JUNC_EMERG_MC;
            ctx->tz_discovered_mask |= (1ULL << TZ_BIT_DIE);
            match = true;
        }

        if (match) {
            for (size_t prev_i = 0; prev_i < ctx->sensor_count; prev_i++) {
                if (strcmp(ctx->sensors[prev_i].type, tbuf) == 0) {
                    ctx->tz_duplicate_count++;
                    break;
                }
            }
            thermal_sensor_t *s = &ctx->sensors[ctx->sensor_count++];
            s->zone_id = z;
            s->domain = dom;
            s->warn_mc = w_mc;
            s->crit_mc = c_mc;
            s->emerg_mc = e_mc;
            snprintf(s->type, sizeof(s->type), "%s", tbuf);
            snprintf(s->temp_path, sizeof(s->temp_path), "%s", p_v);
            s->relevant = true;
            s->last_read_ok = false;
            s->last_level = THERM_NORMAL;
            s->last_temp_mc = TEMP_INVALID_MC;
            s->last_sample_ms = 0ULL;
        }
    }
    ctx->tz_recognized_count = (uint32_t)ctx->sensor_count;
}

static void init_cgroups(perf_ctx_t *ctx)
{
    static const char *k_cpuset_roots[] = {
        "/dev/cpuset",
        "/sys/fs/cgroup/cpuset",
        NULL
    };
    static const char *k_cpuctl_roots[] = {
        "/dev/cpuctl",
        "/sys/fs/cgroup/cpu",
        NULL
    };

    ctx->cpuset_ready = false;
    for (size_t i = 0; k_cpuset_roots[i]; i++) {
        char root[PATH_MAX];
        build_path(ctx, root, sizeof(root), k_cpuset_roots[i]);
        struct stat st;
        if (stat(root, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(ctx->cpuset_root, sizeof(ctx->cpuset_root), "%s", root);
            ctx->cpuset_ready = true;
            break;
        }
    }

    if (ctx->cpuset_ready) {
        static const struct {
            const char *sub;
            const char *init_cpus;
        } k_groups[] = {
            {"vip",               "4-9"},
            {"top-app",           "0-9"},
            {"foreground",        "0-7"},
            {"system-background", "0-3"},
            {"background",        "0-3"},
        };
        for (size_t i = 0; i < sizeof(k_groups) / sizeof(k_groups[0]); i++) {
            char gdir[PATH_MAX], p_mems[PATH_MAX], p_cpus[PATH_MAX];
            snprintf(gdir, sizeof(gdir), "%s/%s", ctx->cpuset_root, k_groups[i].sub);
            if (!ctx->dry_run) {
                mode_t m = umask(0022);
                (void)mkdir(gdir, 0755);
                umask(m);
            }
            snprintf(p_mems, sizeof(p_mems), "%s/cpus", gdir);
            if (access(p_mems, F_OK) != 0) {
                snprintf(p_mems, sizeof(p_mems), "%s/cpuset.mems", gdir);
                snprintf(p_cpus, sizeof(p_cpus), "%s/cpuset.cpus", gdir);
            } else {
                snprintf(p_mems, sizeof(p_mems), "%s/mems", gdir);
                snprintf(p_cpus, sizeof(p_cpus), "%s/cpus", gdir);
            }
            (void)write_sysfs_str(ctx, p_mems, "0");
            (void)write_sysfs_str(ctx, p_cpus, k_groups[i].init_cpus);
        }
    }

    ctx->uclamp_ready = false;
    for (size_t i = 0; k_cpuctl_roots[i]; i++) {
        char root[PATH_MAX], probe[PATH_MAX];
        build_path(ctx, root, sizeof(root), k_cpuctl_roots[i]);
        snprintf(probe, sizeof(probe), "%s/top-app/cpu.uclamp.min", root);
        if (access(probe, F_OK) == 0) {
            snprintf(ctx->cpuctl_root, sizeof(ctx->cpuctl_root), "%s", root);
            ctx->uclamp_ready = true;
            break;
        }
    }
    ctx->last_top_uclamp_min = -1;
    ctx->last_top_uclamp_max = -1;
    ctx->last_fg_uclamp_min = -1;
    ctx->last_bg_uclamp_max = -1;
}

/* ---------- 2. Input Touch & Screen / Thermal / Render Telemetry ---------- */

static void close_input_fds(perf_ctx_t *ctx)
{
    for (size_t i = 0; i < ctx->input_fd_count; i++) {
        if (ctx->input_fds[i] >= 0) {
            close(ctx->input_fds[i]);
            ctx->input_fds[i] = -1;
        }
    }
    ctx->input_fd_count = 0;
}

static bool is_strict_event_node_name(const char *name)
{
    if (!name || strncmp(name, "event", 5) != 0) {
        return false;
    }
    const char *d = name + 5;
    size_t nd = 0;
    while (d[nd] >= '0' && d[nd] <= '9') {
        nd++;
        if (nd > 6) {
            return false;
        }
    }
    return nd > 0 && d[nd] == '\0';
}

static bool is_virtual_input_name(const char *name)
{
    if (!name || name[0] == '\0') {
        return false;
    }
    static const char *const k_virt_tokens[] = {
        "dijun_touch_wake_bridge",
        "dijun_anco_touch",
        "dijun_fod_touch",
        "dijun_fod_bridge",
        "dijun_virtual",
        "uinput",
        "virtual",
        "virtio",
        NULL
    };
    for (size_t i = 0; k_virt_tokens[i] != NULL; i++) {
        if (contains_icase(name, k_virt_tokens[i])) {
            return true;
        }
    }
    return false;
}

static bool is_virtual_input_sysfs(const perf_ctx_t *ctx, const char *ev_name)
{
    char rel[128], path[PATH_MAX], buf[256];

    /* 1. Linux uinput devices live under /sys/devices/virtual/input/input* */
    snprintf(rel, sizeof(rel), "/sys/class/input/%.16s", ev_name);
    build_path(ctx, path, sizeof(path), rel);
    char lbuf[PATH_MAX];
    ssize_t lsz = readlink(path, lbuf, sizeof(lbuf) - 1);
    if (lsz > 0) {
        lbuf[lsz] = '\0';
        if (strstr(lbuf, "/devices/virtual/") != NULL) {
            return true;
        }
    }

    /* 2. Reject BUS_VIRTUAL (0x0006) via sysfs id/bustype */
    snprintf(rel, sizeof(rel), "/sys/class/input/%.16s/device/id/bustype", ev_name);
    build_path(ctx, path, sizeof(path), rel);
    if (read_text_file(path, buf, sizeof(buf)) > 0) {
        char *endp = NULL;
        unsigned long bt = strtoul(buf, &endp, 16);
        if (endp != buf && bt == (unsigned long)BUS_VIRTUAL) {
            return true;
        }
    }

    /* 3. Reject known virtual/uinput bridge device names via sysfs */
    snprintf(rel, sizeof(rel), "/sys/class/input/%.16s/device/name", ev_name);
    build_path(ctx, path, sizeof(path), rel);
    if (read_text_file(path, buf, sizeof(buf)) > 0 && is_virtual_input_name(buf)) {
        return true;
    }

    return false;
}

static void refresh_input_fds(perf_ctx_t *ctx)
{
    close_input_fds(ctx);
    char in_dir[PATH_MAX];
    build_path(ctx, in_dir, sizeof(in_dir), "/dev/input");
    DIR *d = opendir(in_dir);
    if (!d) {
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL && ctx->input_fd_count < MAX_INPUT_FDS) {
        if (!is_strict_event_node_name(de->d_name)) {
            continue;
        }
        if (is_virtual_input_sysfs(ctx, de->d_name)) {
            continue;
        }
        char rel[64], devp[PATH_MAX];
        snprintf(rel, sizeof(rel), "/dev/input/%.16s", de->d_name);
        build_path(ctx, devp, sizeof(devp), rel);
        /* O_NOFOLLOW prevents following injected symlinks inside /dev/input */
        int fd = open(devp, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            /* Bug-Hunt #13: NEVER place regular files into poll(POLLIN) (always immediately ready)! */
            if (fstat(fd, &st) == 0 && (S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode))) {
                bool reject_virt = false;
                if (S_ISCHR(st.st_mode)) {
                    struct input_id iid;
                    memset(&iid, 0, sizeof(iid));
#if defined(__GLIBC__)
                    if (ioctl(fd, (unsigned long)EVIOCGID, &iid) == 0 && iid.bustype == BUS_VIRTUAL) {
                        reject_virt = true;
                    }
                    char evname[128] = {0};
                    if (!reject_virt &&
                        ioctl(fd, (unsigned long)EVIOCGNAME(sizeof(evname) - 1), evname) >= 0) {
                        evname[sizeof(evname) - 1] = '\0';
                        if (is_virtual_input_name(evname)) {
                            reject_virt = true;
                        }
                    }
#else
                    if (ioctl(fd, (int)(uint32_t)EVIOCGID, &iid) == 0 && iid.bustype == BUS_VIRTUAL) {
                        reject_virt = true;
                    }
                    char evname[128] = {0};
                    if (!reject_virt &&
                        ioctl(fd, (int)(uint32_t)EVIOCGNAME(sizeof(evname) - 1), evname) >= 0) {
                        evname[sizeof(evname) - 1] = '\0';
                        if (is_virtual_input_name(evname)) {
                            reject_virt = true;
                        }
                    }
#endif
                }
                if (reject_virt) {
                    close(fd);
                } else {
                    ctx->input_fds[ctx->input_fd_count++] = fd;
                }
            } else {
                close(fd);
            }
        }
    }
    closedir(d);
}

static size_t count_active_input_fds(const perf_ctx_t *ctx)
{
    size_t n = 0;
    if (!ctx) {
        return 0;
    }
    for (size_t i = 0; i < ctx->input_fd_count; i++) {
        if (ctx->input_fds[i] >= 0) {
            n++;
        }
    }
    return n;
}

static bool drain_touch_events(perf_ctx_t *ctx)
{
    bool touched = false;
    struct input_event ev[16];
    for (size_t i = 0; i < ctx->input_fd_count; i++) {
        int fd = ctx->input_fds[i];
        if (fd < 0) {
            continue;
        }
        for (unsigned batch = 0; batch < MAX_TOUCH_DRAIN_BATCHES; batch++) {
            ssize_t n = read(fd, ev, sizeof(ev));
            if (n < (ssize_t)sizeof(struct input_event)) {
                /* Evict EOF (n == 0) or non-transient error fds immediately so poll() never spins! */
                if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    close(fd);
                    ctx->input_fds[i] = -1;
                }
                break;
            }
            size_t cnt = (size_t)n / sizeof(struct input_event);
            for (size_t k = 0; k < cnt; k++) {
                if (ev[k].type == EV_ABS || ev[k].type == EV_KEY || ev[k].type == EV_REL ||
                    (ev[k].type == EV_SYN && ev[k].code == SYN_DROPPED)) {
                    touched = true;
                }
            }
        }
    }
    return touched;
}

static bool aod_line_delim_end(const char *p, const char *line_end)
{
    return (p >= line_end || *p == ' ' || *p == '\t' || *p == '#');
}

/* Line-anchored, comment-ignoring AOD config parser (fixes Bug B comment strstr & Bug C 256B truncation). */
static void parse_aod_conf_line_flags(const char *buf, bool *out_forced_off, bool *out_enabled)
{
    bool forced_off = false;
    bool enabled = false;
    const char *p = buf;

    while (p && *p) {
        const char *line_end = p;
        while (*line_end && *line_end != '\n' && *line_end != '\r') {
            line_end++;
        }
        while (p < line_end && (*p == ' ' || *p == '\t')) {
            p++;
        }
        if (p < line_end && *p != '#') {
            size_t len = (size_t)(line_end - p);
            if ((len >= 15u && strncmp(p, "force_aod_off=1", 15) == 0 && aod_line_delim_end(p + 15, line_end)) ||
                (len >= 11u && strncmp(p, "force_off=1", 11) == 0 && aod_line_delim_end(p + 11, line_end)) ||
                (len >= 13u && strncmp(p, "aod_enabled=0", 13) == 0 && aod_line_delim_end(p + 13, line_end)) ||
                (len >= 8u && strncmp(p, "enable=0", 8) == 0 && aod_line_delim_end(p + 8, line_end)) ||
                (len >= 7u && strncmp(p, "AOD=OFF", 7) == 0 && aod_line_delim_end(p + 7, line_end))) {
                forced_off = true;
            } else if ((len >= 8u && strncmp(p, "enable=1", 8) == 0 && aod_line_delim_end(p + 8, line_end)) ||
                       (len >= 13u && strncmp(p, "aod_enabled=1", 13) == 0 && aod_line_delim_end(p + 13, line_end))) {
                enabled = true;
            }
        }
        p = line_end;
        while (*p == '\n' || *p == '\r') {
            p++;
        }
    }
    if (out_forced_off) *out_forced_off = forced_off;
    if (out_enabled) *out_enabled = enabled;
}

static bool is_aod_opt_in_enabled(const perf_ctx_t *ctx)
{
    char buf[2048] = {0};
    bool forced_off = false;
    bool enabled = false;
    /* Smart AOD hard-off lock takes highest precedence over any opt-in file */
    if (ctx->smart_aod_conf_path[0] && read_text_file(ctx->smart_aod_conf_path, buf, sizeof(buf)) > 0) {
        parse_aod_conf_line_flags(buf, &forced_off, NULL);
        if (forced_off) {
            return false;
        }
    }
    if (ctx->aod_gesture_conf_path[0] && read_text_file(ctx->aod_gesture_conf_path, buf, sizeof(buf)) > 0) {
        parse_aod_conf_line_flags(buf, &forced_off, NULL);
        if (forced_off) {
            return false;
        }
    }
    if (ctx->aod_conf_path[0] && read_text_file(ctx->aod_conf_path, buf, sizeof(buf)) > 0) {
        parse_aod_conf_line_flags(buf, &forced_off, &enabled);
        return (!forced_off && enabled);
    }
    if (ctx->aod_legacy_path[0] && read_text_file(ctx->aod_legacy_path, buf, sizeof(buf)) > 0) {
        return buf[0] == '1';
    }
    return false;
}

static bool sample_usb_online(const perf_ctx_t *ctx)
{
    int64_t val = 0;
    if (ctx->usb_online_path[0] && read_i64_file(ctx->usb_online_path, &val)) {
        return val > 0;
    }
    char alt[PATH_MAX];
    build_path(ctx, alt, sizeof(alt), "/sys/class/power_supply/ac/online");
    if (read_i64_file(alt, &val)) {
        return val > 0;
    }
    return false;
}

static bool sample_audio_active(const perf_ctx_t *ctx)
{
    char buf[256] = {0};
    if (ctx->anco_audio_state_path[0] &&
        read_text_file(ctx->anco_audio_state_path, buf, sizeof(buf)) > 0) {
        const char *p = buf;
        while (*p) {
            const char *le = p;
            while (*le && *le != '\n' && *le != '\r') le++;
            while (p < le && (*p == ' ' || *p == '\t')) p++;
            if (p < le && *p != '#') {
                size_t len = (size_t)(le - p);
                if ((len >= 1u && *p == '1' && aod_line_delim_end(p + 1, le)) ||
                    (len >= 8u && strncmp(p, "active=1", 8) == 0 && aod_line_delim_end(p + 8, le)) ||
                    (len >= 7u && strncmp(p, "RUNNING", 7) == 0 && aod_line_delim_end(p + 7, le)) ||
                    (len >= 13u && strncmp(p, "state=RUNNING", 13) == 0 && aod_line_delim_end(p + 13, le))) {
                    return true;
                }
            }
            p = le;
            while (*p == '\n' || *p == '\r') p++;
        }
    }
    static const char *const k_pcm_paths[] = {
        "/proc/asound/card0/pcm0p/sub0/status",
        "/proc/asound/card0/pcm1p/sub0/status",
        "/proc/asound/card0/pcm2p/sub0/status",
        NULL
    };
    for (size_t i = 0; k_pcm_paths[i]; i++) {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), k_pcm_paths[i]);
        if (read_text_file(p, buf, sizeof(buf)) > 0 && strstr(buf, "RUNNING") != NULL) {
            return true;
        }
    }
    return false;
}

static bool sample_blocking_wakelock(const perf_ctx_t *ctx)
{
    char buf[512] = {0};
    if (!ctx->wakelock_path[0] || read_text_file(ctx->wakelock_path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    for (const char *p = buf; *p; p++) {
        if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            return true;
        }
    }
    return false;
}

static bool is_wifi_iface_oper_up(const perf_ctx_t *ctx);
static bool sample_any_ext_power_online(const perf_ctx_t *ctx);

static void sample_s2idle_eligibility(perf_ctx_t *ctx)
{
    ctx->usb_online = sample_usb_online(ctx);
    ctx->ext_power_online = ctx->usb_online || sample_any_ext_power_online(ctx);
    ctx->audio_active = sample_audio_active(ctx);
    ctx->wakelock_held = sample_blocking_wakelock(ctx);
    if (ctx->wifi_ps_enabled) {
        ctx->wifi_iface_up = is_wifi_iface_oper_up(ctx);
    }

    bool wifi_settled = (!ctx->wifi_ps_enabled) || (!ctx->wifi_iface_up) || (ctx->wifi_ps_state == WIFI_PS_ON);
    bool eligible = (!ctx->boot_guard_active &&
                     !ctx->screen_on && ctx->dsi_disabled && !ctx->aod_doze_active &&
                     !ctx->ext_power_online && !ctx->audio_active && !ctx->wakelock_held &&
                     wifi_settled);
    if (eligible && !ctx->s2idle_ready) {
        ctx->s2idle_entries++;
    }
    ctx->s2idle_ready = eligible;
}

/* Parse /data/vendor/dijun/smart_aod.state strictly by anchored lines (ignoring comments).
 * Returns active=true ONLY when Smart AOD explicitly reports an active DOZE/1Hz state
 * without force_aod_off=1 or aod_mode=OFF. */
static void parse_smart_aod_state_text(const char *buf, bool *out_active,
                                       int *out_doze_bl, int64_t *out_bri_hw)
{
    bool state_is_active = false;
    bool saw_mode = false;
    bool mode_is_on = false;
    bool forced_off = false;
    int doze_bl = 0;
    int64_t bri_hw = -1;
    const char *p = buf;

    while (p && *p) {
        const char *line_end = p;
        while (*line_end && *line_end != '\n' && *line_end != '\r') {
            line_end++;
        }
        while (p < line_end && (*p == ' ' || *p == '\t')) {
            p++;
        }
        if (p < line_end && *p != '#') {
            size_t len = (size_t)(line_end - p);
            if (len >= 6u && strncmp(p, "state=", 6) == 0) {
                const char *v = p + 6;
                size_t vlen = len - 6u;
                state_is_active =
                    ((vlen >= 10u && strncmp(v, "ACTIVE_1HZ", 10) == 0 && aod_line_delim_end(v + 10, line_end)) ||
                     (vlen >= 12u && strncmp(v, "DOZE_SUSPEND", 12) == 0 && aod_line_delim_end(v + 12, line_end)) ||
                     (vlen >= 4u  && strncmp(v, "DOZE", 4) == 0 && aod_line_delim_end(v + 4, line_end)));
            } else if (len >= 9u && strncmp(p, "aod_mode=", 9) == 0) {
                const char *v = p + 9;
                size_t vlen = len - 9u;
                saw_mode = true;
                mode_is_on = (vlen >= 2u && strncmp(v, "ON", 2) == 0 && aod_line_delim_end(v + 2, line_end));
            } else if (len >= 15u && strncmp(p, "force_aod_off=1", 15) == 0 &&
                       aod_line_delim_end(p + 15, line_end)) {
                forced_off = true;
            } else if (len >= 8u && strncmp(p, "doze_bl=", 8) == 0) {
                char *ep = NULL;
                long v = strtol(p + 8, &ep, 10);
                if (ep && ep > p + 8 && aod_line_delim_end(ep, line_end) && v >= 0 && v <= 16) {
                    doze_bl = (int)v;
                }
            } else if (len >= 7u && strncmp(p, "bri_hw=", 7) == 0) {
                char *ep = NULL;
                long long v = strtoll(p + 7, &ep, 10);
                if (ep && ep > p + 7 && aod_line_delim_end(ep, line_end) && v >= 0 && v <= 65535) {
                    bri_hw = (int64_t)v;
                }
            }
        }
        p = line_end;
        while (*p == '\n' || *p == '\r') {
            p++;
        }
    }
    if (out_active) {
        *out_active = (!forced_off && state_is_active && (!saw_mode || mode_is_on));
    }
    if (out_doze_bl) *out_doze_bl = doze_bl;
    if (out_bri_hw) *out_bri_hw = bri_hw;
}

static bool read_smart_aod_state_cached(perf_ctx_t *ctx, bool *out_active,
                                        int *out_doze_bl, int64_t *out_bri_hw)
{
    if (!ctx || ctx->smart_aod_state_path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (stat(ctx->smart_aod_state_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        ctx->smart_aod_state_cached_valid = false;
        ctx->smart_aod_state_active = false;
        return false;
    }
    if (!ctx->smart_aod_state_cached_valid ||
        st.st_mtim.tv_sec != ctx->smart_aod_state_mtime_sec ||
        st.st_mtim.tv_nsec != ctx->smart_aod_state_mtime_nsec ||
        st.st_size != ctx->smart_aod_state_size) {
        char sbuf[1536] = {0};
        if (read_text_file(ctx->smart_aod_state_path, sbuf, sizeof(sbuf)) <= 0) {
            ctx->smart_aod_state_cached_valid = false;
            ctx->smart_aod_state_active = false;
            return false;
        }
        bool act = false;
        int dbl = 0;
        int64_t bhw = -1;
        parse_smart_aod_state_text(sbuf, &act, &dbl, &bhw);
        ctx->smart_aod_state_mtime_sec = st.st_mtim.tv_sec;
        ctx->smart_aod_state_mtime_nsec = st.st_mtim.tv_nsec;
        ctx->smart_aod_state_size = st.st_size;
        ctx->smart_aod_state_active = act;
        ctx->smart_aod_state_doze_bl = dbl;
        ctx->smart_aod_state_bri_hw = bhw;
        ctx->smart_aod_state_cached_valid = true;
    }
    if (out_active) *out_active = ctx->smart_aod_state_active;
    if (out_doze_bl) *out_doze_bl = ctx->smart_aod_state_doze_bl;
    if (out_bri_hw) *out_bri_hw = ctx->smart_aod_state_bri_hw;
    return true;
}

static bool perf_str_eq_icase(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

/* Pure-C OHOS /dev/__parameters__/u:object_r:devinfo_public_param:s0 lookup (SELinux ALLOW in
 * R3.4 policy.31; zero bootevent_param access, zero dlopen). Matches OHOS binary ParamNode
 * ("\0key=val\0") and also line-delimited text ("key=val\n") for deterministic host tests. */
static bool perf_param_ws_lookup(const unsigned char *buf, size_t len,
                                 const char *key, char *out, size_t out_cap)
{
    if (out && out_cap > 0U) {
        out[0] = '\0';
    }
    if (!buf || !key || key[0] == '\0') {
        return false;
    }
    size_t klen = strlen(key);
    if (len < klen + 2U) {
        return false;
    }
    unsigned char first = (unsigned char)key[0];
    size_t limit = len - klen - 1U;
    bool found = false;
    /* Scan full buffer and keep the LAST match so a later updated entry always beats
     * any stale earlier placeholder (e.g. bootevent.boot.completed=false -> true). */
    for (size_t i = 0; i <= limit; i++) {
        if (buf[i] != first) {
            continue;
        }
        if (i > 0U && buf[i - 1U] != 0U && buf[i - 1U] != '\n' && buf[i - 1U] != '\r') {
            continue;
        }
        if (memcmp(buf + i, key, klen) != 0 || buf[i + klen] != '=') {
            continue;
        }
        size_t vstart = i + klen + 1U;
        size_t j = 0U;
        while (vstart + j < len &&
               buf[vstart + j] != 0U &&
               buf[vstart + j] != '\n' &&
               buf[vstart + j] != '\r') {
            if (out && j + 1U < out_cap) {
                out[j] = (char)buf[vstart + j];
            }
            j++;
        }
        if (out && out_cap > 0U) {
            out[(j < out_cap) ? j : (out_cap - 1U)] = '\0';
        }
        found = true;
    }
    return found;
}

typedef enum {
    PERF_PARAM_WS_MISSING = -1,
    PERF_PARAM_WS_PRESENT_NO_KEY = 0,
    PERF_PARAM_WS_FOUND = 1,
} perf_param_ws_rc_t;

static perf_param_ws_rc_t read_devinfo_public_param(const perf_ctx_t *ctx,
                                                    const char *key,
                                                    char *out,
                                                    size_t out_cap)
{
    if (out && out_cap > 0U) {
        out[0] = '\0';
    }
    if (!ctx || ctx->devinfo_param_ws_path[0] == '\0' || !key || !key[0]) {
        return PERF_PARAM_WS_MISSING;
    }
    int fd = open(ctx->devinfo_param_ws_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return PERF_PARAM_WS_MISSING;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return PERF_PARAM_WS_PRESENT_NO_KEY;
    }
    size_t want = (size_t)st.st_size;
    if (want > PERF_PARAM_WS_MAX_BYTES) {
        want = PERF_PARAM_WS_MAX_BYTES;
    }
    unsigned char *buf = (unsigned char *)malloc(want);
    if (!buf) {
        close(fd);
        return PERF_PARAM_WS_PRESENT_NO_KEY;
    }
    size_t got = 0U;
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (r == 0) {
            break;
        }
        got += (size_t)r;
    }
    close(fd);
    bool found = (got > 0U) && perf_param_ws_lookup(buf, got, key, out, out_cap);
    free(buf);
    return found ? PERF_PARAM_WS_FOUND : PERF_PARAM_WS_PRESENT_NO_KEY;
}

static bool read_proc_uptime_ms(const perf_ctx_t *ctx, uint64_t *out_ms)
{
    if (!ctx || !out_ms || ctx->proc_uptime_path[0] == '\0') {
        return false;
    }
    char buf[128];
    if (read_text_file(ctx->proc_uptime_path, buf, sizeof(buf)) <= 0 ||
        !isdigit((unsigned char)buf[0])) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long sec = strtoull(buf, &end, 10);
    if (errno == ERANGE || sec > (UINT64_MAX / 1000ULL - 1ULL)) {
        return false;
    }
    unsigned long long frac_ms = 0ULL;
    if (end && *end == '.') {
        const char *f = end + 1;
        unsigned long long mult = 100ULL;
        while (*f && isdigit((unsigned char)*f) && mult > 0ULL) {
            frac_ms += (unsigned long long)(*f - '0') * mult;
            mult /= 10ULL;
            f++;
        }
    }
    *out_ms = (uint64_t)sec * 1000ULL + (uint64_t)frac_ms;
    return true;
}

/* R3.5 Track A (#6 root fix): Cold-boot / bootanimation full-speed guardrail.
 * While bootevent.boot.completed != true (with a hard 90s upper ceiling from both daemon
 * monotonic start and /proc/uptime), NEVER enter STANDBY or AOD_DOZE throttling! */
static void sample_boot_guard_state(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return;
    }
    if (ctx->boot_completed || ctx->boot_guard_timed_out || ctx->boot_guard_max_ms == 0ULL) {
        ctx->boot_guard_active = false;
        return;
    }
    if (!ctx->boot_guard_initialized) {
        ctx->boot_guard_start_ms = now_ms;
        ctx->boot_guard_initialized = true;
    }
    uint64_t elapsed_ms = (now_ms >= ctx->boot_guard_start_ms)
                              ? (now_ms - ctx->boot_guard_start_ms)
                              : 0ULL;
    if (elapsed_ms >= ctx->boot_guard_max_ms) {
        if (ctx->boot_guard_active) {
            log_msg(ctx, "boot-guard released: timeout elapsed_ms=%" PRIu64 " max_ms=%" PRIu64 " blocks=%" PRIu64,
                    elapsed_ms, ctx->boot_guard_max_ms, ctx->boot_guard_blocks);
        }
        ctx->boot_guard_timed_out = true;
        ctx->boot_guard_active = false;
        return;
    }
    if (ctx->last_boot_check_ms != 0ULL &&
        now_ms >= ctx->last_boot_check_ms &&
        (now_ms - ctx->last_boot_check_ms) < BOOT_GUARD_POLL_INTERVAL_MS) {
        return;
    }
    ctx->last_boot_check_ms = now_ms;

    uint64_t up_ms = 0ULL;
    if (read_proc_uptime_ms(ctx, &up_ms) && up_ms >= ctx->boot_guard_max_ms) {
        if (ctx->boot_guard_active) {
            log_msg(ctx, "boot-guard released: uptime_ms=%" PRIu64 " >= max_ms=%" PRIu64 " blocks=%" PRIu64,
                    up_ms, ctx->boot_guard_max_ms, ctx->boot_guard_blocks);
        }
        ctx->boot_guard_timed_out = true;
        ctx->boot_guard_active = false;
        return;
    }

    char val[64];
    perf_param_ws_rc_t prc = read_devinfo_public_param(ctx, "bootevent.boot.completed",
                                                       val, sizeof(val));
    if (prc == PERF_PARAM_WS_FOUND && strcmp(val, "true") == 0) {
        if (ctx->boot_guard_active) {
            log_msg(ctx, "boot-guard released: bootevent.boot.completed=true elapsed_ms=%" PRIu64 " blocks=%" PRIu64,
                    elapsed_ms, ctx->boot_guard_blocks);
        }
        ctx->boot_completed = true;
        ctx->boot_guard_active = false;
        return;
    }
    if (prc == PERF_PARAM_WS_MISSING && ctx->sys_root[0] != '\0') {
        /* Host synthetic sys_root test without a devinfo_public_param workspace fixture:
         * preserve legacy post-boot test semantics without gating STANDBY. */
        ctx->boot_completed = true;
        ctx->boot_guard_active = false;
        return;
    }
    if (!ctx->boot_guard_active) {
        ctx->boot_guard_active = true;
        log_msg(ctx, "boot-guard armed: bootevent.boot.completed!=true max_ms=%" PRIu64,
                ctx->boot_guard_max_ms);
    }
}

static void sample_display_power_state(perf_ctx_t *ctx)
{
    int64_t bri = -1;
    bool have_bri = false;
    bool drm_enabled = false;
    bool drm_known = false;
    bool drm_dpms_known = false;
    bool drm_dpms_on = false;
    bool drm_dpms_doze = false;
    bool drm_dpms_off = false;
    bool bl_powerdown = false;
    bool mi_aod_pos = false;
    bool mi_power_doze = false;
    bool mi_power_off = false;

    if (ctx->backlight_actual_path[0] && read_i64_file(ctx->backlight_actual_path, &bri)) {
        have_bri = true;
    } else if (ctx->backlight_target_path[0] && read_i64_file(ctx->backlight_target_path, &bri)) {
        have_bri = true;
    }
    if (ctx->bl_power_path[0]) {
        int64_t blp = 0;
        if (read_i64_file(ctx->bl_power_path, &blp) && blp >= 4) {
            bl_powerdown = true;
        }
    }
    if (ctx->drm_enabled_path[0]) {
        char s[32];
        if (read_text_file(ctx->drm_enabled_path, s, sizeof(s)) > 0) {
            drm_known = true;
            drm_enabled = perf_str_eq_icase(s, "enabled");
        }
    }
    if (ctx->drm_dpms_path[0]) {
        char dpms_buf[32];
        if (read_text_file(ctx->drm_dpms_path, dpms_buf, sizeof(dpms_buf)) > 0) {
            drm_dpms_known = true;
            if (perf_str_eq_icase(dpms_buf, "On")) {
                drm_dpms_on = true;
            } else if (perf_str_eq_icase(dpms_buf, "Standby") ||
                       perf_str_eq_icase(dpms_buf, "Suspend")) {
                drm_dpms_doze = true;
            } else if (perf_str_eq_icase(dpms_buf, "Off")) {
                drm_dpms_off = true;
            }
        }
    }
    if (ctx->mi_aod_state_path[0]) {
        int64_t aod_v = 0;
        if (read_i64_file(ctx->mi_aod_state_path, &aod_v) && aod_v > 0) {
            mi_aod_pos = true;
        }
    }
    if (ctx->mi_power_state_path[0]) {
        char ps_buf[32];
        if (read_text_file(ctx->mi_power_state_path, ps_buf, sizeof(ps_buf)) > 0) {
            if (strcmp(ps_buf, "1") == 0 || strcmp(ps_buf, "2") == 0 ||
                perf_str_eq_icase(ps_buf, "doze") || perf_str_eq_icase(ps_buf, "lp1") ||
                perf_str_eq_icase(ps_buf, "lp2") || perf_str_eq_icase(ps_buf, "doze_suspend")) {
                mi_power_doze = true;
            } else if (strcmp(ps_buf, "3") == 0 || strcmp(ps_buf, "4") == 0 || strcmp(ps_buf, "5") == 0 ||
                       perf_str_eq_icase(ps_buf, "off") || perf_str_eq_icase(ps_buf, "power_off") ||
                       perf_str_eq_icase(ps_buf, "powerdown") || perf_str_eq_icase(ps_buf, "standby") ||
                       perf_str_eq_icase(ps_buf, "suspend")) {
                mi_power_off = true;
            }
        }
    }

    /* R3.5 Track A (S0 + R2-K9 display-state parity):
     * Explicit hardware OFF (bl_power>=4, mi_power_off, DRM disabled, or DRM dpms=Off)
     * unconditionally yields screen_on=false even if actual_brightness retains stale 94/104. */
    bool drm_explicit_off = bl_powerdown || mi_power_off ||
                            (drm_known && !drm_enabled) ||
                            (drm_dpms_known && drm_dpms_off);

    bool screen_on = false;
    if (drm_explicit_off) {
        screen_on = false;
    } else if (drm_dpms_doze) {
        /* DRM Standby/Suspend with zero backlight is blank STANDBY; with positive backlight is AOD_DOZE */
        screen_on = (!have_bri || bri > 0);
    } else if (have_bri && bri > 0) {
        screen_on = true;
    } else if (have_bri && bri == 0) {
        screen_on = false;
    } else if (drm_known) {
        screen_on = drm_enabled;
    } else if (drm_dpms_known) {
        screen_on = drm_dpms_on;
    } else {
        screen_on = true;
    }

    /* R4P10 P0-NIGHT-AOD-DOZE + R3.5 Track A root fix:
     * 1. When /sys/class/mi_display/disp-DSI-0/doze_brightness is readable,
     *    (mi_doze == 1 || mi_doze == 2) is the authoritative hardware gate;
     *    mi_doze == 0 MUST NEVER fall through into is_aod_opt_in_enabled(ctx)!
     * 2. Even when doze_brightness is unreadable, NEVER classify static
     *    aod.conf enable=1 + low brightness alone as PERF_STATE_AOD_DOZE.
     * 3. Because XRING O1 o2s may keep doze_brightness latched at 1|2 after waking
     *    to a normal lit screen (dpms=On && enabled=enabled && bri>0), entering
     *    AOD_DOZE still requires genuine runtime DOZE confirmation:
     *      - Authoritative DRM DPMS Standby / Suspend; OR
     *      - Non-latched mi_display aod_state>0 or power_state=1|2 (with bri<=327); OR
     *      - Live matching smart_aod.state (exact bri_hw == bri <= 327) AND
     *        readable doze_brightness in {1,2} (or unreadable with st_doze_bl in {1,2}). */
    bool aod_active = false;
    if (screen_on && !drm_explicit_off) {
        int64_t mi_doze = 0;
        bool mi_doze_known = (ctx->mi_doze_bl_path[0] &&
                              read_i64_file(ctx->mi_doze_bl_path, &mi_doze));
        bool mi_doze_hw_active = (mi_doze_known && (mi_doze == 1 || mi_doze == 2));

        if (drm_dpms_doze) {
            aod_active = true;
        } else if ((mi_aod_pos || mi_power_doze) && (!have_bri || bri <= AOD_MAX_BRIGHTNESS_HW)) {
            aod_active = (!mi_doze_known || mi_doze_hw_active);
        } else if (have_bri && bri > 0 && bri <= AOD_MAX_BRIGHTNESS_HW && (!drm_known || drm_enabled)) {
            if (mi_doze_known && !mi_doze_hw_active) {
                /* Authoritative mi_doze == 0 (or non-1/2): reject immediately,
                 * NEVER fall through to is_aod_opt_in_enabled(ctx). */
                aod_active = false;
            } else {
                bool st_active = false;
                int st_doze_bl = 0;
                int64_t st_bri_hw = -1;
                if (read_smart_aod_state_cached(ctx, &st_active, &st_doze_bl, &st_bri_hw) &&
                    st_active && is_aod_opt_in_enabled(ctx)) {
                    bool bri_matches = (st_bri_hw > 0 && st_bri_hw == bri);
                    bool runtime_doze_ok = mi_doze_hw_active ||
                                           (!mi_doze_known && (st_doze_bl == 1 || st_doze_bl == 2));
                    if (bri_matches && runtime_doze_ok) {
                        aod_active = true;
                    }
                }
            }
        }
    }
    ctx->screen_on = screen_on;
    ctx->dsi_disabled = drm_explicit_off || (!drm_known && !drm_dpms_known && have_bri && bri == 0);
    ctx->aod_doze_active = aod_active;
}

static perf_mode_t effective_perf_mode(const perf_ctx_t *ctx)
{
    if (!ctx) {
        return PERF_MODE_BALANCE;
    }
    /* R4P10 P2-05: Consume game_bridge.state perf_mode (0..3) when active unless global powersave */
    if (ctx->game_bridge_active && ctx->perf_mode != PERF_MODE_POWERSAVE &&
        ctx->game_bridge_perf_mode_val <= DIJUN_R4P10_GAME_PERF_MODE_MAX) {
        return (perf_mode_t)ctx->game_bridge_perf_mode_val;
    }
    return ctx->perf_mode;
}

static bool write_atomic_file_mode(const char *target_path, const char *body, size_t len,
                                   mode_t mode, mode_t mask_val)
{
    if (!target_path || target_path[0] == '\0' || !body || len == 0U) {
        return false;
    }
    ensure_parent_dir(target_path);
    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", target_path, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return false;
    }
    mode_t old_mask = umask(mask_val);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    umask(old_mask);
    if (fd < 0) {
        return false;
    }
    size_t off = 0U;
    bool ok = true;
    while (off < len) {
        ssize_t w = write(fd, body + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (w == 0) {
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        (void)unlink(tmp_path);
        return false;
    }
    if (rename(tmp_path, target_path) != 0) {
        (void)unlink(tmp_path);
        return false;
    }
    return true;
}

static void export_thermal_scene_v2(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx || ctx->dry_run) {
        return;
    }
    char spath[PATH_MAX], sig[768], sbody[1024];
    build_path(ctx, spath, sizeof(spath), DIJUN_R4P10_THERMAL_SCENE_PATH);

    const perf_mode_t eff_mode = effective_perf_mode(ctx);
    const bool is_game = ctx->game_bridge_active ||
                         (eff_mode == PERF_MODE_PERFORMANCE || eff_mode == PERF_MODE_MONSTER);
    const bool active_heavy_wall = is_game ||
                                   (eff_mode == PERF_MODE_BALANCE && ctx->local_heavy_gpu_active);
    const int wall_mc = (eff_mode == PERF_MODE_MONSTER)
                            ? TEMP_SKIN_MONSTER_CRIT_MC
                            : (active_heavy_wall ? TEMP_SKIN_GAME_CRIT_MC : TEMP_SKIN_DAILY_CRIT_MC);
    const bool quiet_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_QUIET);
    const bool batt_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_BATTERY);
    const bool die_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_DIE);
    const bool pcb_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_PCB);
    const bool heavy_load = is_game ||
                            (die_valid && quiet_valid &&
                             ctx->die_temp_mc >= 72000 && ctx->quiet_temp_mc >= 37500);

    if (!heavy_load) {
        ctx->bypass_hint_active = false;
    } else if (ctx->game_bridge_bypass_enable ||
               (quiet_valid && ctx->quiet_temp_mc >= 37500) ||
               (batt_valid && ctx->batt_temp_mc >= 38500)) {
        ctx->bypass_hint_active = true;
    } else if (ctx->bypass_hint_active &&
               quiet_valid && batt_valid &&
               ctx->quiet_temp_mc <= 35500 &&
               ctx->batt_temp_mc <= 36500) {
        ctx->bypass_hint_active = false;
    }

    const int bypass_soc_min = (ctx->game_bridge_bypass_soc_min >= (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN &&
                                ctx->game_bridge_bypass_soc_min <= (int)DIJUN_R4P10_GAME_BYPASS_SOC_MAX)
                                   ? ctx->game_bridge_bypass_soc_min
                                   : 25;
    const int req_bypass = ctx->bypass_hint_active ? 1 : 0;
    const char *scene_str = ctx->cooler_clip_active ? "cooler_clip" : (is_game ? "3d_game" : "daily_media");
    const int out_quiet_mc = quiet_valid ? ctx->quiet_temp_mc : -1;
    const int out_batt_mc = batt_valid ? ctx->batt_temp_mc : -1;
    const int out_pcb_mc = pcb_valid ? ctx->pcb_temp_mc : -1;
    const int eff_mc = (ctx->eff_skin_mc != TEMP_INVALID_MC && ctx->eff_skin_mc > 0) ? ctx->eff_skin_mc : out_quiet_mc;
    const int pred_mc = (ctx->pred_skin_mc != TEMP_INVALID_MC && ctx->pred_skin_mc > 0) ? ctx->pred_skin_mc : eff_mc;
    const int bl_cap = (ctx->disp_bl_cap_pct > 0) ? ctx->disp_bl_cap_pct : 100;
    const uint64_t hb_mono = (now_ms > 0ULL) ? now_ms : ctx->perf_hb_mono_ms;
    const uint32_t hb_ttl = (ctx->perf_hb_ttl_ms > 0U)
                                ? ctx->perf_hb_ttl_ms
                                : ((!ctx->screen_on || ctx->aod_doze_active)
                                       ? DIJUN_R4P10_PERF_HB_TTL_STANDBY_MAX_MS
                                       : DIJUN_R4P10_PERF_HB_TTL_SCREEN_ON_MS);
    /* Contract C anti-stale-game-refresh invariant:
     * Emit IMMUTABLE game_state_origin_mono_ms from game_bridge.state (NEVER now_ms!). */
    const uint64_t game_origin_mono = ctx->game_bridge_active ? ctx->game_bridge_origin_mono_ms : 0ULL;
    const uint32_t game_ttl = ctx->game_bridge_active ? ctx->game_bridge_ttl_ms : 0U;

    int sig_len = snprintf(
        sig, sizeof(sig),
        "schema_version=%u\n"
        "scene=%s\ngame_active=%d\ncooler_clip=%d\nskin_wall_mc=%d\n"
        "tz_valid_mask=0x%" PRIx64 "\ntz_recognized=%u\ntz_valid=%u\ntz_missing=%u\ntz_dup=%u\n"
        "quiet_mc=%d\nbatt_mc=%d\npcb_mc=%d\neff_skin_mc=%d\npred_skin_mc=%d\n"
        "slope_mc_min=%d\nztt_budget_pct=%d\ndisp_bl_cap_pct=%d\ndisp_hz_cap=%d\n"
        "max_skin_mc=%d\nrequest_bypass=%d\nbypass_hint=%d\n"
        "game_bypass_soc_min=%d\ngame_state_origin_mono_ms=%" PRIu64 "\ngame_ttl_ms=%u\n",
        DIJUN_R4P10_THERMAL_SCENE_SCHEMA_V2,
        scene_str, is_game ? 1 : 0, ctx->cooler_clip_active ? 1 : 0, wall_mc,
        ctx->tz_valid_mask, ctx->tz_recognized_count, ctx->tz_valid_count,
        ctx->tz_missing_count, ctx->tz_duplicate_count,
        out_quiet_mc, out_batt_mc, out_pcb_mc,
        eff_mc, pred_mc,
        ctx->dt_eff_per_min_mc, ctx->ztt_budget_pct, bl_cap, ctx->disp_hz_cap,
        (ctx->max_skin_mc != TEMP_INVALID_MC) ? ctx->max_skin_mc : -1,
        req_bypass, req_bypass, bypass_soc_min,
        game_origin_mono, game_ttl);
    if (sig_len <= 0 || (size_t)sig_len >= sizeof(sig)) {
        return;
    }
    bool need_hb = (req_bypass != 0 || is_game) &&
                   (ctx->last_thermal_scene_write_ms == 0ULL ||
                    now_ms < ctx->last_thermal_scene_write_ms ||
                    (now_ms - ctx->last_thermal_scene_write_ms) >= THERMAL_SCENE_BYPASS_HB_MS);
    if (strcmp(ctx->last_thermal_scene_sig, sig) == 0 && !need_hb) {
        return;
    }

    int slen = snprintf(sbody, sizeof(sbody),
                        "perf_hb_mono_ms=%" PRIu64 "\nperf_hb_ttl_ms=%u\n%s",
                        hb_mono, hb_ttl, sig);
    if (slen <= 0 || (size_t)slen >= sizeof(sbody)) {
        return;
    }
    if (write_atomic_file_mode(spath, sbody, (size_t)slen, 0644, 0022)) {
        snprintf(ctx->last_thermal_scene_sig, sizeof(ctx->last_thermal_scene_sig), "%s", sig);
        snprintf(ctx->last_thermal_scene_body, sizeof(ctx->last_thermal_scene_body), "%s", sbody);
        ctx->last_thermal_scene_write_ms = now_ms;
    }
}

static void update_ztt_feedforward_and_cooler(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return;
    }
    const bool quiet_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_QUIET);
    const bool batt_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_BATTERY);
    const bool die_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_DIE);
    const bool pcb_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_PCB);
    const bool conn_valid = dijun_r4p10_tz_mask_is_valid(ctx->tz_valid_mask, TZ_BIT_CONN);
    const bool conn_discovered = dijun_r4p10_tz_mask_is_valid(ctx->tz_discovered_mask, TZ_BIT_CONN);

    ctx->ztt_slope_valid = false;
    int eff_mc = TEMP_INVALID_MC;
    if (quiet_valid && batt_valid) {
        if (pcb_valid) {
            int pcb_adj = (ctx->pcb_temp_mc > 8000) ? (ctx->pcb_temp_mc - 8000) : 0;
            eff_mc = (70 * ctx->quiet_temp_mc + 20 * ctx->batt_temp_mc + 10 * pcb_adj) / 100;
        } else {
            eff_mc = (78 * ctx->quiet_temp_mc + 22 * ctx->batt_temp_mc) / 100;
        }
    } else if (quiet_valid) {
        eff_mc = ctx->quiet_temp_mc;
    } else if (batt_valid) {
        eff_mc = ctx->batt_temp_mc;
    }
    ctx->eff_skin_mc = eff_mc;

    /* Record sliding thermal history ONLY when valid quiet + battery samples exist */
    if (quiet_valid && batt_valid && eff_mc != TEMP_INVALID_MC) {
        if (ctx->ztt_hist_count > 0) {
            size_t last_idx = (ctx->ztt_hist_head + ZTT_HIST_SLOTS - 1U) % ZTT_HIST_SLOTS;
            if (now_ms < ctx->ztt_hist[last_idx].ts_ms) {
                ctx->ztt_hist_count = 0;
                ctx->ztt_hist_head = 0;
            }
        }
        ctx->ztt_hist[ctx->ztt_hist_head].ts_ms = now_ms;
        ctx->ztt_hist[ctx->ztt_hist_head].eff_mc = eff_mc;
        ctx->ztt_hist[ctx->ztt_hist_head].quiet_mc = ctx->quiet_temp_mc;
        ctx->ztt_hist_head = (ctx->ztt_hist_head + 1U) % ZTT_HIST_SLOTS;
        if (ctx->ztt_hist_count < ZTT_HIST_SLOTS) {
            ctx->ztt_hist_count++;
        }
    } else {
        /* Clear slope history across sensor outage so recovery requires a fresh contiguous window */
        ctx->ztt_hist_count = 0;
        ctx->ztt_hist_head = 0;
    }

    int dt_eff_min = 0;
    int dt_quiet_min = 0;
    if (quiet_valid && batt_valid && ctx->ztt_hist_count >= 2U) {
        int best_idx = -1;
        uint64_t best_diff = UINT64_MAX;
        for (size_t k = 0; k < ctx->ztt_hist_count; k++) {
            size_t idx = (ctx->ztt_hist_head + ZTT_HIST_SLOTS - 1U - k) % ZTT_HIST_SLOTS;
            uint64_t ts = ctx->ztt_hist[idx].ts_ms;
            if (now_ms <= ts) continue;
            uint64_t dt = now_ms - ts;
            if (dt < ZTT_SLOPE_MIN_DT_MS || dt > ZTT_SLOPE_MAX_DT_MS) continue;
            uint64_t diff = (dt >= ZTT_SLOPE_TARGET_DT_MS)
                                ? (dt - ZTT_SLOPE_TARGET_DT_MS)
                                : (ZTT_SLOPE_TARGET_DT_MS - dt);
            if (diff < best_diff) {
                best_diff = diff;
                best_idx = (int)idx;
            }
        }
        if (best_idx >= 0) {
            uint64_t dt = now_ms - ctx->ztt_hist[best_idx].ts_ms;
            if (dt >= ZTT_SLOPE_MIN_DT_MS) {
                int64_t deff = (int64_t)eff_mc - (int64_t)ctx->ztt_hist[best_idx].eff_mc;
                int64_t dquiet = (int64_t)ctx->quiet_temp_mc - (int64_t)ctx->ztt_hist[best_idx].quiet_mc;
                dt_eff_min = (int)((deff * 60000LL) / (int64_t)dt);
                dt_quiet_min = (int)((dquiet * 60000LL) / (int64_t)dt);
                ctx->ztt_slope_valid = true;
            }
        }
    }
    ctx->dt_eff_per_min_mc = dt_eff_min;
    ctx->dt_quiet_per_min_mc = dt_quiet_min;

    if (eff_mc != TEMP_INVALID_MC) {
        int clamped_slope = dt_eff_min;
        if (clamped_slope < 0) clamped_slope = 0;
        if (clamped_slope > ZTT_SLOPE_MAX_MC_PER_MIN) clamped_slope = ZTT_SLOPE_MAX_MC_PER_MIN;
        ctx->pred_skin_mc = eff_mc + (75 * clamped_slope) / 100; /* 45s (0.75 min) horizon */
    } else {
        ctx->pred_skin_mc = TEMP_INVALID_MC;
    }

    /* Flexible display protection (only act on valid quiet_therm readings) */
    if (ctx->disp_bl_cap_pct <= 0) {
        ctx->disp_bl_cap_pct = 100;
    }
    if (quiet_valid) {
        if (ctx->quiet_temp_mc >= DISP_DIM_ENTER_QUIET_MC) {
            ctx->disp_bl_cap_pct = 85;
        } else if (ctx->quiet_temp_mc <= DISP_DIM_EXIT_QUIET_MC) {
            ctx->disp_bl_cap_pct = 100;
        }
        if (ctx->quiet_temp_mc >= DISP_HZ_ENTER_QUIET_MC) {
            ctx->disp_hz_cap = 60;
        } else if (ctx->quiet_temp_mc <= DISP_HZ_EXIT_QUIET_MC) {
            ctx->disp_hz_cap = 0;
        }
    }

    /* R4P10 P0-08: COOLER_CLIP 100% power MUST NEVER engage when critical thermal zones
     * are missing/unreadable OR when zTT valid slope history window is not yet full! */
    const perf_mode_t eff_mode = effective_perf_mode(ctx);
    const bool is_game = ctx->game_bridge_active ||
                         eff_mode == PERF_MODE_PERFORMANCE ||
                         eff_mode == PERF_MODE_MONSTER;
    const bool active_heavy = ctx->screen_on && !ctx->aod_doze_active &&
                              (is_game || ctx->fas_stream_active || (die_valid && ctx->die_temp_mc >= 55000));
    const bool conn_safe = (!conn_discovered) || (conn_valid && ctx->conn_temp_mc < 60000);
    const bool safe_aux = ctx->tz_critical_valid &&
                          quiet_valid && batt_valid && die_valid &&
                          (ctx->batt_temp_mc < 46000) && conn_safe &&
                          (ctx->therm < THERM_EMERG);

    if (!active_heavy || !safe_aux || !ctx->ztt_slope_valid ||
        ctx->quiet_temp_mc >= COOLER_EXIT_QUIET_MC ||
        ctx->die_temp_mc >= COOLER_EXIT_DIE_MC ||
        (ctx->quiet_temp_mc >= 38000 && ctx->dt_quiet_per_min_mc >= COOLER_EXIT_SLOPE_MC_MIN)) {
        ctx->cooler_clip_active = false;
    } else if (!ctx->cooler_clip_active) {
        if (ctx->quiet_temp_mc <= COOLER_ENTER_QUIET_MC &&
            ctx->dt_quiet_per_min_mc <= COOLER_ENTER_SLOPE_MC_MIN &&
            ctx->die_temp_mc < COOLER_ENTER_DIE_MC) {
            ctx->cooler_clip_active = true;
            ctx->cooler_clip_entries++;
        }
    }

    /* Compute smooth zTT OPP budget [45..100]; conservative <=65% when critical sensors missing! */
    if (ctx->ztt_budget_pct < ZTT_BUDGET_MIN_PCT || ctx->ztt_budget_pct > ZTT_BUDGET_MAX_PCT) {
        ctx->ztt_budget_pct = ZTT_BUDGET_MAX_PCT;
    }
    int raw_budget = ZTT_BUDGET_MAX_PCT;
    if (!ctx->tz_critical_valid && ctx->screen_on && !ctx->aod_doze_active) {
        /* Fail-Closed conservative budget when critical thermal zone sampling fails */
        if (ctx->ztt_budget_pct > 65) {
            ctx->ztt_budget_pct = 65;
        }
    } else if (ctx->cooler_clip_active) {
        raw_budget = ZTT_BUDGET_MAX_PCT;
        ctx->ztt_budget_pct = ZTT_BUDGET_MAX_PCT;
    } else if (ctx->screen_on && !ctx->aod_doze_active && !ctx->boot_guard_active) {
        const bool active_heavy_wall = is_game ||
                                       (eff_mode == PERF_MODE_BALANCE && ctx->local_heavy_gpu_active);
        int wall_mc = (eff_mode == PERF_MODE_MONSTER)
                          ? TEMP_SKIN_MONSTER_CRIT_MC
                          : (active_heavy_wall ? TEMP_SKIN_GAME_CRIT_MC : TEMP_SKIN_DAILY_CRIT_MC);
        int knee_mc = (eff_mode == PERF_MODE_MONSTER)
                          ? 43500
                          : (active_heavy_wall ? 40500 : 39500);
        int span_mc = (wall_mc + 2500) - knee_mc;
        int skin_budget = ZTT_BUDGET_MAX_PCT;
        if (ctx->pred_skin_mc != TEMP_INVALID_MC && ctx->pred_skin_mc > knee_mc && span_mc > 0) {
            if (ctx->pred_skin_mc >= wall_mc + 2500) {
                skin_budget = ZTT_BUDGET_MIN_PCT;
            } else {
                skin_budget = ZTT_BUDGET_MAX_PCT -
                              ((ZTT_BUDGET_MAX_PCT - ZTT_BUDGET_MIN_PCT) *
                               (ctx->pred_skin_mc - knee_mc)) / span_mc;
            }
        }
        int die_budget = ZTT_BUDGET_MAX_PCT;
        if (die_valid && ctx->die_temp_mc > 85000) {
            if (ctx->die_temp_mc >= 93000) {
                die_budget = ZTT_BUDGET_MIN_PCT;
            } else {
                die_budget = ZTT_BUDGET_MAX_PCT -
                             ((ZTT_BUDGET_MAX_PCT - ZTT_BUDGET_MIN_PCT) *
                              (ctx->die_temp_mc - 85000)) / 8000;
            }
        }
        raw_budget = (skin_budget < die_budget) ? skin_budget : die_budget;
        int diff = raw_budget - ctx->ztt_budget_pct;
        if (diff >= ZTT_BUDGET_DEADBAND_PCT || diff <= -ZTT_BUDGET_DEADBAND_PCT) {
            if (diff > ZTT_BUDGET_MAX_STEP_PCT) diff = ZTT_BUDGET_MAX_STEP_PCT;
            if (diff < -ZTT_BUDGET_MAX_STEP_PCT) diff = -ZTT_BUDGET_MAX_STEP_PCT;
            ctx->ztt_budget_pct += diff;
        }
    } else {
        ctx->ztt_budget_pct = ZTT_BUDGET_MAX_PCT;
    }

    if (ctx->ztt_budget_pct < ZTT_BUDGET_MIN_PCT) ctx->ztt_budget_pct = ZTT_BUDGET_MIN_PCT;
    if (ctx->ztt_budget_pct > ZTT_BUDGET_MAX_PCT) ctx->ztt_budget_pct = ZTT_BUDGET_MAX_PCT;

    uint64_t new_cpu_ceil[MAX_CLUSTERS] = { 0ULL, 0ULL, 0ULL, 0ULL };
    uint64_t new_gpu_ceil = 0ULL;
    if (!ctx->cooler_clip_active && ctx->ztt_budget_pct < 95) {
        int b = ctx->ztt_budget_pct;
        new_cpu_ceil[0] = (b < 55) ? 1411200ULL : 0ULL;
        new_cpu_ceil[1] = (b < 55) ? 1536000ULL : 0ULL;
        if (b >= 86)      new_cpu_ceil[2] = 3148800ULL;
        else if (b >= 77) new_cpu_ceil[2] = O1_P4_SWEET_950MV_KHZ;
        else if (b >= 66) new_cpu_ceil[2] = O1_P4_SWEET_850MV_KHZ;
        else if (b >= 55) new_cpu_ceil[2] = O1_P4_SWEET_750MV_KHZ;
        else              new_cpu_ceil[2] = O1_P4_SWEET_650MV_KHZ;

        if (b >= 86)      new_cpu_ceil[3] = 3552000ULL;
        else if (b >= 77) new_cpu_ceil[3] = O1_P8_SWEET_950MV_KHZ;
        else if (b >= 66) new_cpu_ceil[3] = O1_P8_SWEET_850MV_KHZ;
        else if (b >= 55) new_cpu_ceil[3] = 2553600ULL;
        else              new_cpu_ceil[3] = O1_P8_SWEET_750MV_KHZ;

        if (b >= 82)      new_gpu_ceil = 1200000000ULL;
        else if (b >= 68) new_gpu_ceil = O1_GPU_SWEET_750MV_HZ;
        else if (b >= 54) new_gpu_ceil = O1_GPU_SWEET_650MV_HZ;
        else              new_gpu_ceil = O1_GPU_SWEET_550MV_HZ;
    }

    bool ceil_changed = (new_gpu_ceil != ctx->ztt_gpu_ceil_hz);
    for (size_t ci = 0; ci < MAX_CLUSTERS; ci++) {
        if (new_cpu_ceil[ci] != ctx->ztt_cpu_ceil_khz[ci]) {
            ceil_changed = true;
        }
        ctx->ztt_cpu_ceil_khz[ci] = new_cpu_ceil[ci];
    }
    ctx->ztt_gpu_ceil_hz = new_gpu_ceil;
    if (ceil_changed) {
        ctx->ztt_ceil_dirty = true;
    }
}

static void sample_thermal(perf_ctx_t *ctx, uint64_t now_ms)
{
    ctx->therm_sample_count++;
    /* R4P10 P0-08 & P2-06: Per-zone validity bits; NEVER backfill 25000 mC or 0 on read failure! */
    int max_mc = TEMP_INVALID_MC;
    int max_skin = TEMP_INVALID_MC;
    int quiet_mc = TEMP_INVALID_MC;
    int fallback_skin_mc = TEMP_INVALID_MC;
    int pcb_mc = TEMP_INVALID_MC;
    int batt_mc = TEMP_INVALID_MC;
    int die_mc = TEMP_INVALID_MC;
    int gpu_die_mc = TEMP_INVALID_MC;
    int npu_die_mc = TEMP_INVALID_MC;
    int conn_mc = TEMP_INVALID_MC;
    int flash_mc = TEMP_INVALID_MC;
    int aux_board_mc = TEMP_INVALID_MC;
    uint64_t valid_mask = 0ULL;
    uint32_t valid_cnt = 0U;
    uint32_t read_fail_cnt = 0U;
    therm_level_t next_lvl = THERM_NORMAL;
    therm_level_t cand_lvl[MAX_THERMAL_ZONES];
    bool any_skin_wall_raised = false;
    const perf_mode_t eff_mode = effective_perf_mode(ctx);
    for (size_t i = 0; i < ctx->sensor_count && i < MAX_THERMAL_ZONES; i++) {
        cand_lvl[i] = ctx->sensors[i].last_level;
    }

    for (size_t i = 0; i < ctx->sensor_count; i++) {
        thermal_sensor_t *s = &ctx->sensors[i];
        int64_t raw = 0;
        if (!s->relevant) {
            continue;
        }
        ctx->therm_zone_reads++;
        if (!read_i64_file(s->temp_path, &raw)) {
            s->last_read_ok = false;
            s->last_temp_mc = TEMP_INVALID_MC;
            read_fail_cnt++;
            continue;
        }
        int mc = (raw > 0 && raw < 200) ? (int)(raw * 1000) : (int)raw;
        if (mc <= 5000 || mc >= 130000) {
            s->last_read_ok = false;
            s->last_temp_mc = TEMP_INVALID_MC;
            read_fail_cnt++;
            continue;
        }
        s->last_read_ok = true;
        s->last_temp_mc = mc;
        s->last_sample_ms = now_ms;
        valid_cnt++;
        if (max_mc == TEMP_INVALID_MC || mc > max_mc) {
            max_mc = mc;
        }
        switch (s->domain) {
        case THERM_DOM_SKIN:
            valid_mask |= (1ULL << TZ_BIT_QUIET);
            if (strcmp(s->type, "quiet_therm") == 0) {
                if (quiet_mc == TEMP_INVALID_MC || mc > quiet_mc) quiet_mc = mc;
            } else if (fallback_skin_mc == TEMP_INVALID_MC || mc > fallback_skin_mc) {
                fallback_skin_mc = mc;
            }
            if (max_skin == TEMP_INVALID_MC || mc > max_skin) max_skin = mc;
            break;
        case THERM_DOM_PCB:
            valid_mask |= (1ULL << TZ_BIT_PCB);
            if (pcb_mc == TEMP_INVALID_MC || mc > pcb_mc) pcb_mc = mc;
            break;
        case THERM_DOM_BATTERY:
            valid_mask |= (1ULL << TZ_BIT_BATTERY);
            if (batt_mc == TEMP_INVALID_MC || mc > batt_mc) batt_mc = mc;
            if (max_skin == TEMP_INVALID_MC || mc > max_skin) max_skin = mc;
            break;
        case THERM_DOM_JUNCTION:
            valid_mask |= (1ULL << TZ_BIT_DIE);
            if (die_mc == TEMP_INVALID_MC || mc > die_mc) die_mc = mc;
            break;
        case THERM_DOM_GPU_DIE:
            valid_mask |= (1ULL << TZ_BIT_DIE) | (1ULL << TZ_BIT_GPU_DIE);
            if (gpu_die_mc == TEMP_INVALID_MC || mc > gpu_die_mc) gpu_die_mc = mc;
            if (die_mc == TEMP_INVALID_MC || mc > die_mc) die_mc = mc;
            break;
        case THERM_DOM_NPU_DIE:
            valid_mask |= (1ULL << TZ_BIT_DIE) | (1ULL << TZ_BIT_NPU_DIE);
            if (npu_die_mc == TEMP_INVALID_MC || mc > npu_die_mc) npu_die_mc = mc;
            if (die_mc == TEMP_INVALID_MC || mc > die_mc) die_mc = mc;
            break;
        case THERM_DOM_CONNECTOR:
            valid_mask |= (1ULL << TZ_BIT_CONN);
            if (conn_mc == TEMP_INVALID_MC || mc > conn_mc) conn_mc = mc;
            break;
        case THERM_DOM_AUX_BOARD:
            valid_mask |= (1ULL << TZ_BIT_AUX_BOARD);
            if (strcmp(s->type, "flash_therm") == 0 && (flash_mc == TEMP_INVALID_MC || mc > flash_mc)) {
                flash_mc = mc;
            }
            if (aux_board_mc == TEMP_INVALID_MC || mc > aux_board_mc) aux_board_mc = mc;
            break;
        }

        int eff_warn = s->warn_mc;
        int eff_crit = s->crit_mc;
        int eff_warn_hyst = TEMP_HYST_MC;
        int eff_crit_hyst = TEMP_HYST_MC;
        bool allow_warn_hyst = true;
        bool allow_crit_hyst = true;
        if (s->domain == THERM_DOM_SKIN) {
            eff_warn_hyst = TEMP_SKIN_HYST_MC;
            eff_crit_hyst = ctx->thermal_aware_opt_in
                                ? TEMP_SKIN_CRIT_HYST_OPTIN_MC
                                : TEMP_SKIN_CRIT_HYST_MC;
            if (eff_mode == PERF_MODE_MONSTER) {
                eff_warn = TEMP_SKIN_MONSTER_WARN_MC;
                eff_crit = TEMP_SKIN_MONSTER_CRIT_MC;
            } else if (eff_mode == PERF_MODE_PERFORMANCE ||
                       (eff_mode == PERF_MODE_BALANCE && ctx->local_heavy_gpu_active)) {
                eff_warn = TEMP_SKIN_GAME_WARN_MC;
                eff_crit = TEMP_SKIN_GAME_CRIT_MC;
            } else {
                eff_warn = TEMP_SKIN_DAILY_WARN_MC;
                eff_crit = TEMP_SKIN_DAILY_CRIT_MC;
            }
            /* When skin wall rises (e.g. entering local_heavy_gpu_active or performance mode),
             * do not trap the user in stale downward hysteresis from the older lower wall. */
            if (ctx->last_skin_warn_mc > 0 && eff_warn > ctx->last_skin_warn_mc) {
                allow_warn_hyst = false;
                any_skin_wall_raised = true;
            }
            if (ctx->last_skin_crit_mc > 0 && eff_crit > ctx->last_skin_crit_mc) {
                allow_crit_hyst = false;
                any_skin_wall_raised = true;
            }
        }
        therm_level_t sprev = s->last_level;
        therm_level_t slvl = THERM_NORMAL;
        /* b000042 P0-4a + Wave G1-FIX NEW-Q: Zero-delay instant EMERG entry + >=3000 mC
         * exit hysteresis across ALL domains, widened CRIT exit deadband (2.0 C default /
         * 2.5 C ThermalAware OPT_IN), and tentative per-sensor levels committed only when
         * non-EMERG debounce accepts the transition. */
        if (mc >= s->emerg_mc ||
            (sprev >= THERM_EMERG && mc >= s->emerg_mc - TEMP_EMERG_HYST_MC)) {
            slvl = THERM_EMERG;
        } else if (s->domain != THERM_DOM_PCB &&
                   s->domain != THERM_DOM_AUX_BOARD &&
                   s->domain != THERM_DOM_CONNECTOR) {
            if (mc >= eff_crit ||
                (allow_crit_hyst && sprev >= THERM_CRIT && mc >= eff_crit - eff_crit_hyst)) {
                slvl = THERM_CRIT;
            } else if (mc >= eff_warn ||
                       (allow_warn_hyst && sprev >= THERM_WARN && mc >= eff_warn - eff_warn_hyst)) {
                slvl = THERM_WARN;
            }
        }
        cand_lvl[i] = slvl;
        if (slvl > next_lvl) {
            next_lvl = slvl;
        }
    }

    bool has_quiet = dijun_r4p10_tz_mask_is_valid(valid_mask, TZ_BIT_QUIET);
    bool has_batt = dijun_r4p10_tz_mask_is_valid(valid_mask, TZ_BIT_BATTERY);
    bool has_die = dijun_r4p10_tz_mask_is_valid(valid_mask, TZ_BIT_DIE);
    bool conn_req = dijun_r4p10_tz_mask_is_valid(ctx->tz_discovered_mask, TZ_BIT_CONN);
    bool has_conn = dijun_r4p10_tz_mask_is_valid(valid_mask, TZ_BIT_CONN);
    uint32_t missing_crit = (!has_quiet ? 1U : 0U) + (!has_batt ? 1U : 0U) + (!has_die ? 1U : 0U) +
                            ((conn_req && !has_conn) ? 1U : 0U);

    ctx->tz_valid_mask = valid_mask;
    ctx->tz_valid_count = valid_cnt;
    ctx->tz_missing_count = read_fail_cnt + missing_crit;
    ctx->tz_critical_valid = (missing_crit == 0U);

    ctx->max_temp_mc = max_mc;
    ctx->max_skin_mc = max_skin;
    ctx->quiet_temp_mc = (quiet_mc != TEMP_INVALID_MC) ? quiet_mc : fallback_skin_mc;
    ctx->pcb_temp_mc = pcb_mc;
    ctx->batt_temp_mc = batt_mc;
    ctx->die_temp_mc = die_mc;
    ctx->gpu_die_temp_mc = gpu_die_mc;
    ctx->npu_die_temp_mc = npu_die_mc;
    ctx->conn_temp_mc = conn_mc;
    ctx->flash_temp_mc = flash_mc;
    ctx->aux_board_temp_mc = aux_board_mc;
    if (ctx->sensor_count > 0U && !ctx->tz_critical_valid && next_lvl < THERM_WARN) {
        /* Fail-Closed: missing critical thermal sensor read never pretends THERM_NORMAL */
        next_lvl = THERM_WARN;
    }

    /* Non-EMERG transition debounce window: suppress sub-second WARN/CRIT chatter while
     * ALWAYS allowing instant 0-delay THERM_EMERG preemption, instant Fail-Closed WARN
     * when critical sensors are missing (!tz_critical_valid), clean EMERG exit after
     * >=3000 mC hysteresis, and immediate wall-raise relief. */
    bool missing_crit_failclosed = (ctx->sensor_count > 0U && !ctx->tz_critical_valid);
    bool debounced = false;
    if (next_lvl != THERM_EMERG && ctx->therm != THERM_EMERG &&
        next_lvl != ctx->therm && !any_skin_wall_raised &&
        !missing_crit_failclosed &&
        ctx->last_therm_transition_ms != 0ULL &&
        now_ms >= ctx->last_therm_transition_ms) {
        uint64_t deb_ms = ctx->thermal_aware_opt_in
                              ? THERM_OPTIN_DEBOUNCE_MS
                              : THERM_TRANSITION_DEBOUNCE_MS;
        if ((now_ms - ctx->last_therm_transition_ms) < deb_ms) {
            debounced = true;
            ctx->therm_debounce_skips++;
        }
    }
    if (!debounced) {
        for (size_t i = 0; i < ctx->sensor_count; i++) {
            if (ctx->sensors[i].last_read_ok) {
                ctx->sensors[i].last_level = cand_lvl[i];
            }
        }
        if (next_lvl != ctx->therm) {
            ctx->last_therm_transition_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
        }
        ctx->therm = next_lvl;
    }
    if (eff_mode == PERF_MODE_MONSTER) {
        ctx->last_skin_warn_mc = TEMP_SKIN_MONSTER_WARN_MC;
        ctx->last_skin_crit_mc = TEMP_SKIN_MONSTER_CRIT_MC;
    } else if (eff_mode == PERF_MODE_PERFORMANCE ||
               (eff_mode == PERF_MODE_BALANCE && ctx->local_heavy_gpu_active)) {
        ctx->last_skin_warn_mc = TEMP_SKIN_GAME_WARN_MC;
        ctx->last_skin_crit_mc = TEMP_SKIN_GAME_CRIT_MC;
    } else {
        ctx->last_skin_warn_mc = TEMP_SKIN_DAILY_WARN_MC;
        ctx->last_skin_crit_mc = TEMP_SKIN_DAILY_CRIT_MC;
    }

    update_ztt_feedforward_and_cooler(ctx, now_ms);
    export_thermal_scene_v2(ctx, now_ms);
}

static bool sample_local_heavy_gpu(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return false;
    }
    /* Zero reads and strict fail-closed reset during STANDBY, AOD_DOZE, POWERSAVE, or game_bridge */
    if (!ctx->screen_on || ctx->aod_doze_active ||
        ctx->perf_mode != PERF_MODE_BALANCE || ctx->game_bridge_active) {
        bool was_active = ctx->local_heavy_gpu_active;
        ctx->local_heavy_gpu_active = false;
        ctx->local_heavy_gpu_enter_streak = 0U;
        ctx->local_heavy_gpu_exit_streak = 0U;
        ctx->last_gpu_util_pct = 0U;
        ctx->last_gpu_norm_util_pct = 0U;
        ctx->last_gpu_cur_freq_hz = 0ULL;
        return was_active;
    }
    if (ctx->gpu_util_path[0] == '\0' && ctx->gpu_norm_util_path[0] == '\0' &&
        ctx->gpu_cur_freq_path[0] == '\0') {
        return false;
    }
    if (ctx->local_heavy_gpu_last_sample_ms != 0ULL &&
        now_ms >= ctx->local_heavy_gpu_last_sample_ms &&
        (now_ms - ctx->local_heavy_gpu_last_sample_ms) < LOCAL_HEAVY_GPU_SAMPLE_MS) {
        return false;
    }
    ctx->local_heavy_gpu_last_sample_ms = now_ms;

    uint64_t util_raw = 0ULL, norm_raw = 0ULL, freq_raw = 0ULL;
    bool got_any = false;
    if (ctx->gpu_util_path[0] != '\0' && read_u64_file(ctx->gpu_util_path, &util_raw)) {
        if (util_raw > 100ULL) util_raw = 100ULL;
        got_any = true;
    }
    if (ctx->gpu_norm_util_path[0] != '\0' && read_u64_file(ctx->gpu_norm_util_path, &norm_raw)) {
        if (norm_raw > 100ULL) norm_raw = 100ULL;
        got_any = true;
    }
    if (ctx->gpu_cur_freq_path[0] != '\0' && read_u64_file(ctx->gpu_cur_freq_path, &freq_raw)) {
        got_any = true;
    }
    ctx->last_gpu_util_pct = (uint32_t)util_raw;
    ctx->last_gpu_norm_util_pct = (uint32_t)norm_raw;
    ctx->last_gpu_cur_freq_hz = freq_raw;
    if (!got_any) {
        return false;
    }

    const bool render_hint = ctx->frame_busy || ctx->fas_stream_active;
    const bool heavy_now =
        (ctx->last_gpu_util_pct >= LOCAL_HEAVY_GPU_UTIL_ENTER_PCT) ||
        (ctx->last_gpu_norm_util_pct >= LOCAL_HEAVY_GPU_NORM_ENTER_PCT) ||
        (ctx->last_gpu_cur_freq_hz >= LOCAL_HEAVY_GPU_FREQ_ENTER_HZ &&
         (ctx->last_gpu_util_pct >= 35U || render_hint));
    const bool quiet_now =
        (ctx->last_gpu_util_pct < LOCAL_HEAVY_GPU_UTIL_EXIT_PCT) &&
        (ctx->last_gpu_norm_util_pct < LOCAL_HEAVY_GPU_NORM_EXIT_PCT) &&
        (ctx->last_gpu_cur_freq_hz < LOCAL_HEAVY_GPU_FREQ_ENTER_HZ);

    if (heavy_now) {
        ctx->local_heavy_gpu_last_active_ms = now_ms;
        ctx->local_heavy_gpu_exit_streak = 0U;
        if (ctx->local_heavy_gpu_enter_streak < 10U) {
            ctx->local_heavy_gpu_enter_streak++;
        }
        if (!ctx->local_heavy_gpu_active &&
            ctx->local_heavy_gpu_enter_streak >= LOCAL_HEAVY_GPU_ENTER_STREAK) {
            ctx->local_heavy_gpu_active = true;
            ctx->local_heavy_gpu_entries++;
            return true;
        }
    } else if (quiet_now) {
        ctx->local_heavy_gpu_enter_streak = 0U;
        if (ctx->local_heavy_gpu_active) {
            if (ctx->local_heavy_gpu_exit_streak < 10U) {
                ctx->local_heavy_gpu_exit_streak++;
            }
            bool hold_expired = (ctx->local_heavy_gpu_last_active_ms == 0ULL ||
                                 now_ms < ctx->local_heavy_gpu_last_active_ms ||
                                 (now_ms - ctx->local_heavy_gpu_last_active_ms) >= LOCAL_HEAVY_GPU_EXIT_HOLD_MS);
            if (ctx->local_heavy_gpu_exit_streak >= LOCAL_HEAVY_GPU_EXIT_STREAK && hold_expired) {
                ctx->local_heavy_gpu_active = false;
                ctx->local_heavy_gpu_exit_streak = 0U;
                return true;
            }
        }
    } else {
        ctx->local_heavy_gpu_exit_streak = 0U;
    }
    return false;
}

static bool read_proc_jiffies(const perf_ctx_t *ctx, pid_t pid, uint64_t *out_jiffies)
{
    if (pid <= 1) {
        return false;
    }
    char rel[64], path[PATH_MAX], buf[512];
    snprintf(rel, sizeof(rel), "/proc/%d/stat", (int)pid);
    build_path(ctx, path, sizeof(path), rel);
    if (read_text_file(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    const char *rparen = strrchr(buf, ')');
    if (!rparen || !rparen[1]) {
        return false;
    }
    /* Fields after ')': 3=state ... 14=utime(idx 11), 15=stime(idx 12) */
    const char *p = rparen + 2;
    unsigned long long utime = 0, stime = 0;
    for (int idx = 0; idx <= 12 && *p; idx++) {
        while (*p == ' ') p++;
        if (idx == 11) {
            utime = strtoull(p, NULL, 10);
        } else if (idx == 12) {
            stime = strtoull(p, NULL, 10);
        }
        while (*p && *p != ' ') p++;
    }
    *out_jiffies = (uint64_t)(utime + stime);
    return true;
}

static bool read_proc_uid(const perf_ctx_t *ctx, pid_t pid, uint32_t *out_uid)
{
    char rel[64], path[PATH_MAX], buf[1024];
    snprintf(rel, sizeof(rel), "/proc/%d/status", (int)pid);
    build_path(ctx, path, sizeof(path), rel);
    if (read_text_file(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    const char *u = strstr(buf, "Uid:");
    if (!u) {
        return false;
    }
    u += 4;
    while (*u == ' ' || *u == '\t') u++;
    *out_uid = (uint32_t)strtoul(u, NULL, 10);
    return true;
}

/* ---------- 3. Process & Render Thread Affinity Binding ---------- */

static uint8_t subgrp_to_id(const char *subgrp)
{
    if (strcmp(subgrp, "top-app") == 0) return 1;
    if (strcmp(subgrp, "vip") == 0) return 2;
    if (strcmp(subgrp, "background") == 0) return 3;
    if (strcmp(subgrp, "system-background") == 0) return 4;
    return 5;
}

static void prune_stale_cgroup_cache(perf_ctx_t *ctx, uint64_t current_gen)
{
    size_t keep = 0;
    for (size_t i = 0; i < ctx->cg_cache_count; i++) {
        if (ctx->cg_cache[i].last_gen == current_gen) {
            if (keep != i) {
                ctx->cg_cache[keep] = ctx->cg_cache[i];
            }
            keep++;
        }
    }
    ctx->cg_cache_count = keep;
}

static void write_cgroup_member(perf_ctx_t *ctx, const char *subgrp, bool is_tid, int id)
{
    if (!ctx->cpuset_ready || id <= 1) {
        return;
    }
    uint8_t gid = subgrp_to_id(subgrp);
    uint8_t tid_flag = is_tid ? 1U : 0U;
    for (size_t i = 0; i < ctx->cg_cache_count; i++) {
        if (ctx->cg_cache[i].id == id && ctx->cg_cache[i].is_tid == tid_flag) {
            ctx->cg_cache[i].last_gen = ctx->proc_scan_count;
            if (ctx->cg_cache[i].grp_id == gid) {
                ctx->cgroup_dedup_hits++;
                ctx->sysfs_dedup_hits++;
                return;
            }
            /* Group changed: update and fall through to write */
            ctx->cg_cache[i].grp_id = gid;
            goto do_write;
        }
    }
    if (ctx->cg_cache_count < MAX_CGROUP_BIND_CACHE) {
        ctx->cg_cache[ctx->cg_cache_count].id = id;
        ctx->cg_cache[ctx->cg_cache_count].is_tid = tid_flag;
        ctx->cg_cache[ctx->cg_cache_count].grp_id = gid;
        ctx->cg_cache[ctx->cg_cache_count].last_gen = ctx->proc_scan_count;
        ctx->cg_cache_count++;
    }
do_write:;
    char p1[PATH_MAX], p2[PATH_MAX], val[24];
    snprintf(val, sizeof(val), "%d", id);
    snprintf(p1, sizeof(p1), "%s/%s/%s",
             ctx->cpuset_root, subgrp, is_tid ? "tasks" : "cgroup.procs");
    if (write_sysfs_str(ctx, p1, val) != 0) {
        snprintf(p2, sizeof(p2), "%s/%s/tasks", ctx->cpuset_root, subgrp);
        (void)write_sysfs_str(ctx, p2, val);
    }
}

static uint32_t bind_render_threads_to_vip(perf_ctx_t *ctx, pid_t pid)
{
    if (!ctx->cpuset_ready || pid <= 1) {
        return 0;
    }
    char rel[96], task_dir[PATH_MAX];
    snprintf(rel, sizeof(rel), "/proc/%d/task", (int)pid);
    build_path(ctx, task_dir, sizeof(task_dir), rel);
    DIR *td = opendir(task_dir);
    if (!td) {
        return 0;
    }
    uint32_t pinned = 0;
    struct dirent *de = NULL;
    while ((de = readdir(td)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        int tid = atoi(de->d_name);
        if (tid <= 1) {
            continue;
        }
        char comm_p[PATH_MAX], comm[64];
        snprintf(comm_p, sizeof(comm_p), "%s/%s/comm", task_dir, de->d_name);
        if (read_text_file(comm_p, comm, sizeof(comm)) <= 0) {
            continue;
        }
        if (tid == (int)pid ||
            strncmp(comm, "RenderService", 13) == 0 ||
            strncmp(comm, "RSUniRender", 11) == 0 ||
            strncmp(comm, "RSHardware", 10) == 0 ||
            strncmp(comm, "RSMainThread", 12) == 0 ||
            strncmp(comm, "RSRenderThread", 14) == 0 ||
            strncmp(comm, "OS_VSync", 8) == 0 ||
            strncmp(comm, "composer_host", 13) == 0 ||
            strncmp(comm, "UIThread", 8) == 0) {
            write_cgroup_member(ctx, "vip", true, tid);
            pinned++;
        }
    }
    closedir(td);
    return pinned;
}

static bool is_background_daemon_name(const char *comm, const char *cmdline)
{
    static const char *k_bg_prefixes[] = {
        "dijun_smart_chg",
        "dijun_pogo",
        "dijun_uwb",
        "dijun_nfc",
        "dijun_ese",
        "dijun_gnss",
        "dijun_nlp",
        "dijun_typec",
        "hiview",
        "faultloggerd",
        "hilogd",
        "bgtaskmgr",
        "cloudfiledaemon",
        "clouddiskservice",
        "clouddiskservic",
        "PAFHSP",
        "WiseCard",
        "OUCS",
        "aidataservice",
        "distributeddata",
        "installs",
        NULL
    };
    for (size_t i = 0; k_bg_prefixes[i]; i++) {
        if (contains_icase(comm, k_bg_prefixes[i]) ||
            contains_icase(cmdline, k_bg_prefixes[i])) {
            return true;
        }
    }
    return false;
}

static uint64_t lookup_and_update_proc_ticks(perf_ctx_t *ctx, pid_t pid, uint64_t cur_ticks)
{
    for (size_t i = 0; i < ctx->proc_track_count; i++) {
        if (ctx->proc_tracks[i].pid == pid) {
            uint64_t delta = (cur_ticks >= ctx->proc_tracks[i].last_ticks)
                                 ? (cur_ticks - ctx->proc_tracks[i].last_ticks)
                                 : 0ULL;
            ctx->proc_tracks[i].last_ticks = cur_ticks;
            return delta;
        }
    }
    if (ctx->proc_track_count < MAX_TRACKED_PROCS) {
        ctx->proc_tracks[ctx->proc_track_count].pid = pid;
        ctx->proc_tracks[ctx->proc_track_count].last_ticks = cur_ticks;
        ctx->proc_tracks[ctx->proc_track_count].assigned_group = 0;
        ctx->proc_track_count++;
    }
    return 0ULL;
}

/* Match exact argv0 (after optional '/' path prefix), rejecting colon-suffixed extension
 * subprocesses such as "com.ohos.sceneboard:EngineServiceAbility:1". */
static bool is_exact_argv0_token(const char *cmdline, const char *target)
{
    if (!cmdline || !cmdline[0] || !target || !target[0]) {
        return false;
    }
    const char *start = cmdline;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    const char *end = start;
    while (*end && *end != ' ' && *end != '\t' && *end != '\n' && *end != '\r') {
        end++;
    }
    if (end <= start) {
        return false;
    }
    const char *base = start;
    for (const char *q = start; q < end; q++) {
        if (*q == '/') {
            base = q + 1;
        }
    }
    size_t blen = (size_t)(end - base);
    size_t tlen = strlen(target);
    return (blen == tlen && memcmp(base, target, tlen) == 0);
}

static bool is_sceneboard_subproc_cmdline(const char *cmdline)
{
    if (!cmdline || !cmdline[0]) {
        return false;
    }
    const char *start = cmdline;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    return strncmp(start, "com.ohos.sceneboard:", 20) == 0;
}

static bool is_sceneboard_main_comm(const char *comm)
{
    if (!comm || !comm[0]) {
        return false;
    }
    return strcmp(comm, "ohos.sceneboard") == 0 ||
           strcmp(comm, "com.ohos.sceneb") == 0 ||
           strcmp(comm, "sceneboard") == 0;
}

static void read_proc_cmdline_str(const char *proc_dir, const char *pid_name,
                                  char *cmdline, size_t cap)
{
    if (!cmdline || cap == 0) {
        return;
    }
    cmdline[0] = '\0';
    char cmd_p[PATH_MAX];
    int cn = snprintf(cmd_p, sizeof(cmd_p), "%s/%s/cmdline", proc_dir, pid_name);
    if (cn <= 0 || (size_t)cn >= sizeof(cmd_p)) {
        return;
    }
    int cfd = open(cmd_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd >= 0) {
        ssize_t r = read(cfd, cmdline, cap - 1);
        close(cfd);
        if (r > 0) {
            for (ssize_t i = 0; i < r; i++) {
                if (cmdline[i] == '\0') cmdline[i] = ' ';
            }
            cmdline[r] = '\0';
        }
    }
}

/* Verify cached PID liveness & identity strictly via /proc/<pid>/comm (O_NOFOLLOW).
 * Intentionally omits kill(pid, 0) because kill(0) provides zero additional liveness info
 * over /proc/<pid>/comm (both fail once reaped, both succeed on zombies) while triggering
 * unauthorized cross-domain SELinux process { signull } AVCs on every verify tick. */
static bool verify_cached_pid_alive(const perf_ctx_t *ctx, pid_t pid, const char *expected_comm)
{
    if (!ctx || pid <= 1) {
        return false;
    }
    char rel[64], comm_p[PATH_MAX], comm[64] = {0};
    snprintf(rel, sizeof(rel), "/proc/%d/comm", (int)pid);
    build_path(ctx, comm_p, sizeof(comm_p), rel);
    int fd = open(comm_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = read(fd, comm, sizeof(comm) - 1);
    close(fd);
    if (n <= 0) {
        return false;
    }
    comm[n] = '\0';
    while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r' ||
                     comm[n - 1] == ' ' || comm[n - 1] == '\t')) {
        comm[--n] = '\0';
    }
    if (expected_comm && expected_comm[0] != '\0') {
        return strcmp(comm, expected_comm) == 0;
    }
    return n > 0;
}

static bool is_obvious_kthread_comm(const char *comm)
{
    return strncmp(comm, "kworker/", 8) == 0 ||
           strncmp(comm, "irq/", 4) == 0 ||
           strncmp(comm, "rcu", 3) == 0 ||
           strncmp(comm, "migration/", 10) == 0 ||
           strncmp(comm, "cpuhp/", 6) == 0 ||
           strncmp(comm, "idle_inject/", 12) == 0 ||
           strncmp(comm, "ksoftirqd/", 10) == 0;
}

static bool proc_eacces_has_nonzero_ino(const perf_ctx_t *ctx, pid_t pid)
{
    if (!ctx || pid <= 2) {
        return false;
    }
    for (size_t i = 0; i < ctx->proc_eacces_count; i++) {
        if (ctx->proc_eacces_cache[i].pid == pid) {
            return ctx->proc_eacces_cache[i].d_ino != 0ULL;
        }
    }
    return false;
}

static bool proc_eacces_cache_hit(perf_ctx_t *ctx, pid_t pid, uint64_t d_ino,
                                  uint64_t now_ms, uint64_t scan_gen)
{
    if (!ctx || pid <= 2) {
        return false;
    }
    for (size_t i = 0; i < ctx->proc_eacces_count; i++) {
        proc_eacces_entry_t *e = &ctx->proc_eacces_cache[i];
        if (e->pid != pid) {
            continue;
        }
        /* Strict st_ino/d_ino match: NEVER allow d_ino == 0 to wildcard-match a non-zero
         * cached inode (prevents 1h stale EACCES entry from skipping a reused PID). */
        bool ino_match = (e->d_ino == d_ino);
        uint64_t ttl_ms = (e->d_ino == 0ULL) ? PROC_EACCES_NOINO_TTL_MS : PROC_EACCES_TTL_MS;
        bool expired = (now_ms < e->last_seen_ms) ||
                       ((now_ms - e->last_seen_ms) >= ttl_ms);
        if (!ino_match || expired) {
            /* PID reused (inode changed) or TTL elapsed: drop entry and retry */
            ctx->proc_eacces_count--;
            if (i < ctx->proc_eacces_count) {
                ctx->proc_eacces_cache[i] = ctx->proc_eacces_cache[ctx->proc_eacces_count];
            }
            return false;
        }
        e->last_scan_gen = scan_gen;
        ctx->proc_eacces_hits++;
        return true;
    }
    return false;
}

static void proc_eacces_cache_record_ex(perf_ctx_t *ctx, pid_t pid, uint64_t d_ino,
                                        uint64_t now_ms, uint64_t scan_gen,
                                        bool from_targeted)
{
    if (!ctx || pid <= 2) {
        return;
    }
    for (size_t i = 0; i < ctx->proc_eacces_count; i++) {
        if (ctx->proc_eacces_cache[i].pid == pid) {
            ctx->proc_eacces_cache[i].d_ino = d_ino;
            ctx->proc_eacces_cache[i].last_seen_ms = now_ms;
            ctx->proc_eacces_cache[i].last_scan_gen = scan_gen;
            ctx->proc_eacces_cache[i].from_targeted = from_targeted;
            return;
        }
    }
    if (ctx->proc_eacces_count < MAX_PROC_EACCES_CACHE) {
        proc_eacces_entry_t *e = &ctx->proc_eacces_cache[ctx->proc_eacces_count++];
        e->pid = pid;
        e->d_ino = d_ino;
        e->last_seen_ms = now_ms;
        e->last_scan_gen = scan_gen;
        e->from_targeted = from_targeted;
        return;
    }
    /* Full table: evict only true stale (absent in previous completed scan AND current scan)
     * or already expired entries. Never evict active unexpired entries (prevents thrashing). */
    size_t victim = 0;
    bool victim_found_stale = false;
    bool victim_found_expired = false;
    for (size_t i = 0; i < MAX_PROC_EACCES_CACHE; i++) {
        const proc_eacces_entry_t *e = &ctx->proc_eacces_cache[i];
        bool is_stale = (scan_gen > 1ULL && e->last_scan_gen < scan_gen - 1ULL);
        uint64_t ttl_ms = (e->d_ino == 0ULL) ? PROC_EACCES_NOINO_TTL_MS : PROC_EACCES_TTL_MS;
        bool is_expired = (now_ms < e->last_seen_ms) ||
                          ((now_ms - e->last_seen_ms) >= ttl_ms);
        if (is_stale) {
            if (!victim_found_stale ||
                e->last_seen_ms < ctx->proc_eacces_cache[victim].last_seen_ms ||
                (e->last_seen_ms == ctx->proc_eacces_cache[victim].last_seen_ms &&
                 e->last_scan_gen < ctx->proc_eacces_cache[victim].last_scan_gen)) {
                victim = i;
                victim_found_stale = true;
            }
            continue;
        }
        if (victim_found_stale) {
            continue;
        }
        if (is_expired) {
            if (!victim_found_expired ||
                e->last_seen_ms < ctx->proc_eacces_cache[victim].last_seen_ms ||
                (e->last_seen_ms == ctx->proc_eacces_cache[victim].last_seen_ms &&
                 e->last_scan_gen < ctx->proc_eacces_cache[victim].last_scan_gen)) {
                victim = i;
                victim_found_expired = true;
            }
        }
    }
    if (!victim_found_stale && !victim_found_expired) {
        ctx->proc_eacces_full_skips++;
        return;
    }
    ctx->proc_eacces_cache[victim].pid = pid;
    ctx->proc_eacces_cache[victim].d_ino = d_ino;
    ctx->proc_eacces_cache[victim].last_seen_ms = now_ms;
    ctx->proc_eacces_cache[victim].last_scan_gen = scan_gen;
    ctx->proc_eacces_cache[victim].from_targeted = from_targeted;
    ctx->proc_eacces_evictions++;
}

static void proc_eacces_cache_record(perf_ctx_t *ctx, pid_t pid, uint64_t d_ino,
                                     uint64_t now_ms, uint64_t scan_gen)
{
    proc_eacces_cache_record_ex(ctx, pid, d_ino, now_ms, scan_gen, false);
}

static void prune_stale_proc_eacces_cache(perf_ctx_t *ctx, uint64_t current_gen)
{
    size_t keep = 0;
    for (size_t i = 0; i < ctx->proc_eacces_count; i++) {
        if (ctx->proc_eacces_cache[i].last_scan_gen == current_gen) {
            if (keep != i) {
                ctx->proc_eacces_cache[keep] = ctx->proc_eacces_cache[i];
            }
            keep++;
        }
    }
    ctx->proc_eacces_count = keep;
}

/* Targeted-only scans do not traverse all of /proc: preserve full-scan entries
 * (from_targeted == false, d_ino != 0) until TTL expires or st_ino mismatch, while
 * immediately pruning expired entries and targeted-origin entries that exited foreground cgroups. */
static void prune_expired_proc_eacces_cache(perf_ctx_t *ctx, uint64_t now_ms, uint64_t current_gen)
{
    size_t keep = 0;
    for (size_t i = 0; i < ctx->proc_eacces_count; i++) {
        const proc_eacces_entry_t *e = &ctx->proc_eacces_cache[i];
        uint64_t ttl_ms = (e->d_ino == 0ULL) ? PROC_EACCES_NOINO_TTL_MS : PROC_EACCES_TTL_MS;
        bool expired = (now_ms < e->last_seen_ms) ||
                       ((now_ms - e->last_seen_ms) >= ttl_ms);
        bool targeted_gone = ((e->from_targeted || e->d_ino == 0ULL) &&
                              e->last_scan_gen != current_gen);
        if (!expired && !targeted_gone) {
            if (keep != i) {
                ctx->proc_eacces_cache[keep] = ctx->proc_eacces_cache[i];
            }
            keep++;
        }
    }
    ctx->proc_eacces_count = keep;
}

#define MAX_TARGETED_PROC_CANDS 256U

static bool pid_in_list(const pid_t *list, size_t count, pid_t pid)
{
    for (size_t i = 0; i < count; i++) {
        if (list[i] == pid) {
            return true;
        }
    }
    return false;
}

static void append_targeted_candidate_pid(pid_t *cands, size_t *count, pid_t pid, pid_t self_pid)
{
    if (!cands || !count || pid <= 2 || pid == self_pid) {
        return;
    }
    if (*count >= MAX_TARGETED_PROC_CANDS || pid_in_list(cands, *count, pid)) {
        return;
    }
    cands[(*count)++] = pid;
}

static bool read_cgroup_procs_candidates(const char *path, pid_t *cands, size_t *count, pid_t self_pid)
{
    if (!path || path[0] == '\0' || !cands || !count) {
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0 || *count >= MAX_TARGETED_PROC_CANDS) {
        return true;
    }
    buf[n] = '\0';
    const char *p = buf;
    while (*p != '\0' && *count < MAX_TARGETED_PROC_CANDS) {
        while (*p != '\0' && !isdigit((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *endp = NULL;
        long val = strtol(p, &endp, 10);
        if (endp == p) {
            break;
        }
        if (val > 2L && val < INT_MAX) {
            append_targeted_candidate_pid(cands, count, (pid_t)val, self_pid);
        }
        p = endp;
    }
    return true;
}

/* Wave R3 (P1-12): Enumerate UI/foreground PIDs strictly from cgroup_40
 * top-app/foreground/vip/foreground-app cgroup.procs plus previously cached live core/focus PIDs
 * and active game_bridge_pid, avoiding blind /proc/<other_domain> dir {search} AVCs. */
static size_t collect_targeted_cgroup_pids(const perf_ctx_t *ctx,
                                           pid_t prev_rs,
                                           pid_t prev_comp,
                                           pid_t prev_sb,
                                           pid_t prev_focus,
                                           pid_t self_pid,
                                           pid_t *cands,
                                           size_t *cg_procs_readable_out)
{
    static const char *const k_fg_groups[] = {"top-app", "foreground", "vip", "foreground-app"};
    size_t count = 0;
    size_t readable = 0;
    if (cg_procs_readable_out) {
        *cg_procs_readable_out = 0;
    }
    if (!ctx || !cands) {
        return 0;
    }

    append_targeted_candidate_pid(cands, &count, prev_rs, self_pid);
    append_targeted_candidate_pid(cands, &count, prev_comp, self_pid);
    append_targeted_candidate_pid(cands, &count, prev_sb, self_pid);
    append_targeted_candidate_pid(cands, &count, prev_focus, self_pid);
    if (ctx->game_bridge_active && ctx->game_bridge_pid > 2) {
        append_targeted_candidate_pid(cands, &count, ctx->game_bridge_pid, self_pid);
    }

    char p[PATH_MAX];
    if (ctx->cpuset_ready && ctx->cpuset_root[0] != '\0') {
        for (size_t i = 0; i < sizeof(k_fg_groups) / sizeof(k_fg_groups[0]); i++) {
            int wn = snprintf(p, sizeof(p), "%s/%s/cgroup.procs", ctx->cpuset_root, k_fg_groups[i]);
            if (wn > 0 && (size_t)wn < sizeof(p)) {
                if (read_cgroup_procs_candidates(p, cands, &count, self_pid)) {
                    readable++;
                }
            }
        }
    }
    if (ctx->cpuctl_root[0] != '\0') {
        for (size_t i = 0; i < sizeof(k_fg_groups) / sizeof(k_fg_groups[0]); i++) {
            int wn = snprintf(p, sizeof(p), "%s/%s/cgroup.procs", ctx->cpuctl_root, k_fg_groups[i]);
            if (wn > 0 && (size_t)wn < sizeof(p)) {
                if (read_cgroup_procs_candidates(p, cands, &count, self_pid)) {
                    readable++;
                }
            }
        }
    }
    if (cg_procs_readable_out) {
        *cg_procs_readable_out = readable;
    }
    return count;
}

static void scan_classify_one_pid(perf_ctx_t *ctx,
                                  const char *proc_dir,
                                  const char *pid_name,
                                  pid_t pid,
                                  uint64_t d_ino,
                                  bool from_targeted,
                                  bool live_root,
                                  uint64_t now_ms,
                                  bool *sb_exact_match,
                                  pid_t *best_app_pid,
                                  char *best_app_comm,
                                  size_t best_app_comm_cap,
                                  uint64_t *best_app_delta,
                                  uint32_t *vip_cnt,
                                  uint32_t *bg_cnt)
{
    if (proc_eacces_cache_hit(ctx, pid, d_ino, now_ms, ctx->proc_scan_count)) {
        return;
    }

    char comm_p[PATH_MAX], comm[64] = {0}, cmdline[192] = {0};
    snprintf(comm_p, sizeof(comm_p), "%s/%s/comm", proc_dir, pid_name);
    errno = 0;
    if (read_text_file(comm_p, comm, sizeof(comm)) <= 0) {
        if (errno == EACCES || errno == EPERM) {
            ctx->proc_eacces_misses++;
            proc_eacces_cache_record_ex(ctx, pid, d_ino, now_ms, ctx->proc_scan_count, from_targeted);
        }
        return;
    }

    /* Fast comm-first classification to cut unnecessary /proc/<pid>/{cmdline,status,stat}
     * opens and SELinux proc AVC records on live systems. */
    if (strcmp(comm, "render_service") == 0) {
        ctx->cached_rs_pid = pid;
        ctx->seen_rs_ever = true;
        snprintf(ctx->cached_rs_comm, sizeof(ctx->cached_rs_comm), "%s", comm);
        write_cgroup_member(ctx, "top-app", false, (int)pid);
        *vip_cnt += bind_render_threads_to_vip(ctx, pid);
        return;
    }
    if (strcmp(comm, "composer_host") == 0) {
        ctx->cached_composer_pid = pid;
        ctx->seen_composer_ever = true;
        snprintf(ctx->cached_composer_comm, sizeof(ctx->cached_composer_comm), "%s", comm);
        write_cgroup_member(ctx, "top-app", false, (int)pid);
        *vip_cnt += bind_render_threads_to_vip(ctx, pid);
        return;
    }
    if (is_sceneboard_main_comm(comm)) {
        read_proc_cmdline_str(proc_dir, pid_name, cmdline, sizeof(cmdline));
        if (cmdline[0] != '\0') {
            if (is_exact_argv0_token(cmdline, "com.ohos.sceneboard")) {
                ctx->cached_sceneboard_pid = pid;
                ctx->seen_sceneboard_ever = true;
                *sb_exact_match = true;
                snprintf(ctx->cached_sceneboard_comm, sizeof(ctx->cached_sceneboard_comm), "%s", comm);
                write_cgroup_member(ctx, "top-app", false, (int)pid);
                *vip_cnt += bind_render_threads_to_vip(ctx, pid);
                return;
            }
            if (is_sceneboard_subproc_cmdline(cmdline)) {
                return;
            }
        } else if (!(*sb_exact_match) && ctx->cached_sceneboard_pid == 0 &&
                   (strcmp(comm, "ohos.sceneboard") == 0 || strcmp(comm, "sceneboard") == 0)) {
            /* Comm-only fallback when cmdline is empty (never trust truncated "com.ohos.sceneb") */
            ctx->cached_sceneboard_pid = pid;
            ctx->seen_sceneboard_ever = true;
            snprintf(ctx->cached_sceneboard_comm, sizeof(ctx->cached_sceneboard_comm), "%s", comm);
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            *vip_cnt += bind_render_threads_to_vip(ctx, pid);
            return;
        }
    }
    if (is_background_daemon_name(comm, "")) {
        write_cgroup_member(ctx, "background", false, (int)pid);
        (*bg_cnt)++;
        return;
    }
    if (live_root && is_obvious_kthread_comm(comm)) {
        return;
    }

    /* Obtain UID via stat(/proc/<pid>) on live root (zero /proc/<pid>/status opens);
     * under synthetic mock sys_root fall back to read_proc_uid(). */
    uint32_t uid = 0;
    bool have_uid = false;
    if (live_root) {
        char pid_dir[32];
        struct stat pst;
        snprintf(pid_dir, sizeof(pid_dir), "/proc/%d", (int)pid);
        errno = 0;
        if (stat(pid_dir, &pst) == 0) {
            uid = (uint32_t)pst.st_uid;
            have_uid = true;
        } else if (errno == EACCES || errno == EPERM) {
            ctx->proc_eacces_misses++;
            proc_eacces_cache_record_ex(ctx, pid, d_ino, now_ms, ctx->proc_scan_count, from_targeted);
            return;
        }
    } else {
        have_uid = read_proc_uid(ctx, pid, &uid);
    }

    /* Only read cmdline for mock sys_root, app UIDs (>=10000), or generic host wrappers */
    bool need_cmdline = (!live_root) ||
                        (have_uid && uid >= 10000U) ||
                        (strcmp(comm, "sa_main") == 0) ||
                        (strcmp(comm, "hdf_devhost") == 0) ||
                        (strncmp(comm, "dijun_", 6) == 0);
    if (need_cmdline) {
        read_proc_cmdline_str(proc_dir, pid_name, cmdline, sizeof(cmdline));
        if (is_exact_argv0_token(cmdline, "render_service")) {
            ctx->cached_rs_pid = pid;
            ctx->seen_rs_ever = true;
            snprintf(ctx->cached_rs_comm, sizeof(ctx->cached_rs_comm), "%s", comm);
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            *vip_cnt += bind_render_threads_to_vip(ctx, pid);
            return;
        }
        if (is_exact_argv0_token(cmdline, "composer_host")) {
            ctx->cached_composer_pid = pid;
            ctx->seen_composer_ever = true;
            snprintf(ctx->cached_composer_comm, sizeof(ctx->cached_composer_comm), "%s", comm);
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            *vip_cnt += bind_render_threads_to_vip(ctx, pid);
            return;
        }
        if (is_exact_argv0_token(cmdline, "com.ohos.sceneboard")) {
            ctx->cached_sceneboard_pid = pid;
            ctx->seen_sceneboard_ever = true;
            *sb_exact_match = true;
            snprintf(ctx->cached_sceneboard_comm, sizeof(ctx->cached_sceneboard_comm), "%s", comm);
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            *vip_cnt += bind_render_threads_to_vip(ctx, pid);
            return;
        }
        if (is_sceneboard_subproc_cmdline(cmdline)) {
            /* Skip SceneBoard UIExtAbility/EngineServiceAbility subprocesses */
            return;
        }
        if (is_background_daemon_name(comm, cmdline)) {
            write_cgroup_member(ctx, "background", false, (int)pid);
            (*bg_cnt)++;
            return;
        }
    }

    /* Detect active foreground OHOS application (UID >= 10000) */
    if (have_uid && uid >= 10000U) {
        uint64_t jif = 0;
        if (read_proc_jiffies(ctx, pid, &jif)) {
            uint64_t delta = lookup_and_update_proc_ticks(ctx, pid, jif);
            if (delta >= *best_app_delta && (delta > 0 || *best_app_pid == 0)) {
                *best_app_delta = delta;
                *best_app_pid = pid;
                snprintf(best_app_comm, best_app_comm_cap, "%s", comm);
            }
        }
    }
}

static void scan_and_bind_processes_at(perf_ctx_t *ctx, uint64_t now_ms)
{
    ctx->proc_scan_count++;
    char proc_dir[PATH_MAX];
    build_path(ctx, proc_dir, sizeof(proc_dir), "/proc");

    const bool live_root = (ctx->sys_root[0] == '\0');
    pid_t self_pid = getpid();
    pid_t prev_rs = ctx->cached_rs_pid;
    pid_t prev_comp = ctx->cached_composer_pid;
    pid_t prev_sb = ctx->cached_sceneboard_pid;
    pid_t prev_focus = ctx->cached_focus_app_pid;

    pid_t best_app_pid = 0;
    char best_app_comm[64] = {0};
    uint64_t best_app_delta = 0;
    uint32_t vip_cnt = 0;
    uint32_t bg_cnt = 0;

    ctx->cached_rs_pid = 0;
    ctx->cached_composer_pid = 0;
    ctx->cached_sceneboard_pid = 0;
    ctx->cached_rs_comm[0] = '\0';
    ctx->cached_composer_comm[0] = '\0';
    ctx->cached_sceneboard_comm[0] = '\0';
    bool sb_exact_match = false;

    /* Pass 1 (cgroup-targeted): inspect ONLY top-app/foreground/vip/foreground-app
     * cgroup.procs + previously cached live UI/focus PIDs + active game_bridge_pid. */
    pid_t cands[MAX_TARGETED_PROC_CANDS];
    size_t cg_procs_readable = 0U;
    size_t cand_count = collect_targeted_cgroup_pids(
        ctx, prev_rs, prev_comp, prev_sb, prev_focus, self_pid, cands, &cg_procs_readable);
    for (size_t i = 0; i < cand_count; i++) {
        char pid_name[24];
        snprintf(pid_name, sizeof(pid_name), "%d", (int)cands[i]);

        /* Verify /proc/<pid> st_ino on host mock roots and whenever a non-zero cached
         * EACCES inode exists (prevents 1h stale entry from skipping a reused PID, while
         * avoiding repeat dir:getattr AVCs on targeted-only denied foreground HAPs). */
        uint64_t cand_ino = 0ULL;
        bool has_nonzero_cached = proc_eacces_has_nonzero_ino(ctx, cands[i]);
        if (!live_root || has_nonzero_cached) {
            char pid_dir[PATH_MAX];
            struct stat pst;
            int wn = snprintf(pid_dir, sizeof(pid_dir), "%s/%s", proc_dir, pid_name);
            if (wn > 0 && (size_t)wn < sizeof(pid_dir)) {
                errno = 0;
                if (lstat(pid_dir, &pst) == 0) {
                    cand_ino = (uint64_t)pst.st_ino;
                } else if (has_nonzero_cached && (errno == EACCES || errno == EPERM)) {
                    /* Confirmed still denied on live SELinux; downgrade to targeted no-ino
                     * entry so subsequent scans avoid repeat dir:getattr AVCs. */
                    proc_eacces_cache_record_ex(ctx, cands[i], 0ULL, now_ms, ctx->proc_scan_count, true);
                    ctx->proc_eacces_hits++;
                    continue;
                }
            }
        }

        scan_classify_one_pid(ctx, proc_dir, pid_name, cands[i], cand_ino, true,
                              live_root, now_ms, &sb_exact_match,
                              &best_app_pid, best_app_comm, sizeof(best_app_comm),
                              &best_app_delta, &vip_cnt, &bg_cnt);
    }

    /* Wave R3 (P1-12 / P1-2): Whenever foreground cgroup.procs files are mounted and
     * readable (cg_procs_readable > 0), NEVER fall back to blind opendir("/proc") even
     * during early boot before all three core UI daemons start (strict_max=0 AVCs).
     * Full /proc traversal is retained strictly for cgroup-less environments (cg_procs_readable == 0). */
    bool ran_full_scan = false;
    if (cg_procs_readable == 0U) {
        DIR *d = opendir(proc_dir);
        if (d) {
            ran_full_scan = true;
            ctx->proc_full_scan_count++;
            struct dirent *de = NULL;
            while ((de = readdir(d)) != NULL) {
                if (!isdigit((unsigned char)de->d_name[0])) {
                    continue;
                }
                pid_t pid = (pid_t)atoi(de->d_name);
                if (pid <= 2 || pid == self_pid) {
                    continue;
                }
                if (pid_in_list(cands, cand_count, pid)) {
                    continue;
                }
                scan_classify_one_pid(ctx, proc_dir, de->d_name, pid, (uint64_t)de->d_ino, false,
                                      live_root, now_ms, &sb_exact_match,
                                      &best_app_pid, best_app_comm, sizeof(best_app_comm),
                                      &best_app_delta, &vip_cnt, &bg_cnt);
            }
            closedir(d);
        } else if (cand_count == 0U) {
            return;
        }
    } else {
        ctx->proc_targeted_scan_count++;
        ctx->proc_targeted_candidates_total += (uint64_t)cand_count;
    }

    /* Pin self daemon into system-background (0-3) so perf daemon never steals X925 cycles */
    if (live_root) {
        write_cgroup_member(ctx, "system-background", false, (int)self_pid);
    }

    if (best_app_pid > 1) {
        ctx->cached_focus_app_pid = best_app_pid;
        snprintf(ctx->cached_focus_app_comm, sizeof(ctx->cached_focus_app_comm), "%s", best_app_comm);
        write_cgroup_member(ctx, "top-app", false, (int)best_app_pid);
        vip_cnt += bind_render_threads_to_vip(ctx, best_app_pid);
    } else {
        ctx->cached_focus_app_pid = 0;
        ctx->cached_focus_app_comm[0] = '\0';
    }
    /* Always prune stale cg_cache entries on BOTH targeted and full scans so cg_cache[128]
     * never leaks/saturates during long steady-state uptime. */
    prune_stale_cgroup_cache(ctx, ctx->proc_scan_count);
    if (ran_full_scan) {
        prune_stale_proc_eacces_cache(ctx, ctx->proc_scan_count);
        ctx->bound_bg_pids = bg_cnt;
    } else {
        prune_expired_proc_eacces_cache(ctx, now_ms, ctx->proc_scan_count);
        if (bg_cnt > 0U) {
            ctx->bound_bg_pids = bg_cnt;
        }
    }
    ctx->bound_vip_tids = vip_cnt;
}

static void maintain_cached_processes(perf_ctx_t *ctx, uint64_t now_ms)
{
    bool need_full = false;
    if (ctx->last_proc_scan_ms == 0ULL || now_ms < ctx->last_proc_scan_ms ||
        (now_ms - ctx->last_proc_scan_ms) >= PROC_RESCAN_INTERVAL_MS) {
        need_full = true;
    } else if (ctx->last_proc_verify_ms == 0ULL || now_ms < ctx->last_proc_verify_ms ||
               (now_ms - ctx->last_proc_verify_ms) >= PROC_VERIFY_INTERVAL_MS) {
        ctx->last_proc_verify_ms = now_ms;
        ctx->proc_fast_verify_count++;

        if (ctx->cached_rs_pid > 1 &&
            !verify_cached_pid_alive(ctx, ctx->cached_rs_pid, ctx->cached_rs_comm)) {
            ctx->cached_rs_pid = 0;
            ctx->cached_rs_comm[0] = '\0';
            need_full = true;
        }
        if (ctx->cached_composer_pid > 1 &&
            !verify_cached_pid_alive(ctx, ctx->cached_composer_pid, ctx->cached_composer_comm)) {
            ctx->cached_composer_pid = 0;
            ctx->cached_composer_comm[0] = '\0';
            need_full = true;
        }
        if (ctx->cached_sceneboard_pid > 1 &&
            !verify_cached_pid_alive(ctx, ctx->cached_sceneboard_pid, ctx->cached_sceneboard_comm)) {
            ctx->cached_sceneboard_pid = 0;
            ctx->cached_sceneboard_comm[0] = '\0';
            need_full = true;
        }
        if (ctx->cached_focus_app_pid > 1 &&
            !verify_cached_pid_alive(ctx, ctx->cached_focus_app_pid, ctx->cached_focus_app_comm)) {
            ctx->cached_focus_app_pid = 0;
            ctx->cached_focus_app_comm[0] = '\0';
            need_full = true;
        }
        /* Bounded single early-boot catch-up scan if a core UI daemon started late */
        if (!need_full && ctx->proc_warmup_rescans == 0U &&
            (!ctx->seen_rs_ever || !ctx->seen_composer_ever || !ctx->seen_sceneboard_ever) &&
            (now_ms - ctx->last_proc_scan_ms) >= PROC_WARMUP_RETRY_MS) {
            ctx->proc_warmup_rescans = 1U;
            need_full = true;
        }
        /* Re-scan with bounded 15s backoff if a previously-seen core daemon stays missing
         * (immediate recovery scan already ran on the verify tick where its PID exited!). */
        if (!need_full &&
            (now_ms - ctx->last_proc_scan_ms) >= PROC_WARMUP_RETRY_MS &&
            ((ctx->seen_rs_ever && ctx->cached_rs_pid <= 1) ||
             (ctx->seen_composer_ever && ctx->cached_composer_pid <= 1) ||
             (ctx->seen_sceneboard_ever && ctx->cached_sceneboard_pid <= 1))) {
            need_full = true;
        }
    }

    if (need_full) {
        ctx->last_proc_scan_ms = now_ms;
        ctx->last_proc_verify_ms = now_ms;
        scan_and_bind_processes_at(ctx, now_ms);
    }
}

static bool sample_render_busy(perf_ctx_t *ctx)
{
    uint64_t sum = 0;
    uint64_t j = 0;
    bool ok = false;
    if (ctx->cached_rs_pid > 1 && read_proc_jiffies(ctx, ctx->cached_rs_pid, &j)) {
        sum += j;
        ok = true;
    }
    if (ctx->cached_composer_pid > 1 && read_proc_jiffies(ctx, ctx->cached_composer_pid, &j)) {
        sum += j;
        ok = true;
    }
    if (!ok) {
        return false;
    }
    uint64_t prev = ctx->prev_render_jiffies;
    ctx->prev_render_jiffies = sum;
    if (prev == 0 || sum < prev) {
        return false;
    }
    return (sum - prev) >= RENDER_BUSY_JIFFY_DELTA;
}

/* ---------- 3b. Dynamic perf_mode.conf Reader (inotify + heartbeat) ---------- */

static perf_mode_t parse_perf_mode_token(const char *raw)
{
    if (!raw || raw[0] == '\0') {
        return PERF_MODE_BALANCE;
    }
    while (*raw && isspace((unsigned char)*raw)) {
        raw++;
    }
    char tok[32];
    size_t n = 0;
    while (raw[n] && !isspace((unsigned char)raw[n]) && n + 1 < sizeof(tok)) {
        tok[n] = (char)tolower((unsigned char)raw[n]);
        n++;
    }
    tok[n] = '\0';

    if (strcmp(tok, "powersave") == 0) {
        return PERF_MODE_POWERSAVE;
    }
    if (strcmp(tok, "balance") == 0 || strcmp(tok, "balanced") == 0) {
        return PERF_MODE_BALANCE;
    }
    if (strcmp(tok, "performance") == 0) {
        return PERF_MODE_PERFORMANCE;
    }
    if (strcmp(tok, "monster") == 0) {
        return PERF_MODE_MONSTER;
    }
    return PERF_MODE_BALANCE;
}

static bool is_watched_perf_conf_name(const char *name)
{
    if (!name || name[0] == '\0') {
        return false;
    }
    return strcmp(name, "perf_mode.conf") == 0 ||
           strcmp(name, "refresh_mode.conf") == 0 ||
           strcmp(name, "wifi_ps_policy.conf") == 0 ||
           strcmp(name, "thermal_ceiling.conf") == 0 ||
           strcmp(name, "thermal_aware.optin") == 0 ||
           strcmp(name, "fas_dvfs.conf") == 0 ||
           strcmp(name, "aod.conf") == 0 ||
           strcmp(name, "smart_aod.conf") == 0 ||
           strcmp(name, "smart_aod.state") == 0 ||
           strcmp(name, "aod_gesture.conf") == 0 ||
           strcmp(name, "game_bridge.state") == 0 ||
           strcmp(name, "safe500.lock") == 0;
}

static void init_perf_mode_watch(perf_ctx_t *ctx)
{
    if (!ctx || ctx->perf_mode_path[0] == '\0') {
        return;
    }
    if (ctx->inotify_wd >= 0 && ctx->inotify_fd >= 0) {
        return;
    }
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", ctx->perf_mode_path);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) {
        return;
    }
    *slash = '\0';
    struct stat st;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return;
    }
    if (ctx->inotify_fd < 0) {
        ctx->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    }
    if (ctx->inotify_fd < 0) {
        return;
    }
    /* Bug-Hunt #13: omit IN_MODIFY and close fd immediately if watch setup fails */
    ctx->inotify_wd = inotify_add_watch(
        ctx->inotify_fd, dir,
        IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_ATTRIB);
    if (ctx->inotify_wd < 0) {
        close(ctx->inotify_fd);
        ctx->inotify_fd = -1;
    }
}

static bool drain_perf_mode_inotify(perf_ctx_t *ctx)
{
    if (!ctx || ctx->inotify_fd < 0) {
        return false;
    }
    bool relevant = false;
    char evbuf[2048] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (unsigned batch = 0; batch < MAX_INOTIFY_DRAIN_BATCHES; batch++) {
        ssize_t n = read(ctx->inotify_fd, evbuf, sizeof(evbuf));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(ctx->inotify_fd);
                ctx->inotify_fd = -1;
                ctx->inotify_wd = -1;
            }
            break;
        }
        size_t off = 0;
        while (off + sizeof(struct inotify_event) <= (size_t)n) {
            const struct inotify_event *ev = (const struct inotify_event *)(evbuf + off);
            if (ev->mask & IN_IGNORED) {
                ctx->inotify_wd = -1;
            }
            if (ev->mask & IN_Q_OVERFLOW) {
                relevant = true;
            } else if (ev->len > 0 && is_watched_perf_conf_name(ev->name)) {
                relevant = true;
            } else {
                ctx->inotify_ignored_events++;
            }
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    if (relevant) {
        ctx->pending_inotify_dirty = true;
    }
    return relevant;
}

static void init_uevent_socket(perf_ctx_t *ctx)
{
    if (!ctx || ctx->uevent_fd >= 0) {
        return;
    }
    /* Keep synthetic sys_root unit tests isolated from host uevents unless explicitly enabled */
    if (ctx->sys_root[0] != '\0' && getenv("DIJUN_PERF_ENABLE_UEVENT_IN_TEST") == NULL) {
        return;
    }
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (fd < 0) {
        return;
    }
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_nl nl;
    memset(&nl, 0, sizeof(nl));
    nl.nl_family = AF_NETLINK;
    nl.nl_pid = 0;
    nl.nl_groups = 1U;
    if (bind(fd, (struct sockaddr *)&nl, sizeof(nl)) != 0) {
        close(fd);
        return;
    }
    ctx->uevent_fd = fd;
}

enum {
    PERF_UEV_NONE = 0,
    PERF_UEV_COALESCE_PWR = 1, /* power_supply/typec/extcon/leds/ENOBUFS (1000ms debounce) */
    PERF_UEV_COALESCE_BL  = 2, /* screen-on backlight/drm smooth fade (100ms debounce) */
    PERF_UEV_IMMEDIATE    = 3, /* screen-off/AOD display wake or missing devfreq hotload */
};

static __attribute__((unused)) int drain_uevent_socket(perf_ctx_t *ctx, perf_state_t cur_state,
                                                       bool *out_devfreq_ev, bool *out_fatal_err,
                                                       bool *out_drained_any)
{
    if (out_devfreq_ev) {
        *out_devfreq_ev = false;
    }
    if (out_fatal_err) {
        *out_fatal_err = false;
    }
    if (out_drained_any) {
        *out_drained_any = false;
    }
    if (!ctx || ctx->uevent_fd < 0) {
        return PERF_UEV_NONE;
    }
    const bool need_devfreq = (!ctx->devfreq_gpu_present ||
                               !ctx->devfreq_ddr_present ||
                               !ctx->devfreq_l3_present);
    const bool display_sleeping = (cur_state == PERF_STATE_STANDBY ||
                                   cur_state == PERF_STATE_AOD_DOZE);
    int wake_kind = PERF_UEV_NONE;
    unsigned batch = 0U;
    unsigned enobufs_cnt = 0U;
    char buf[4096];
    while (batch < PERF_UEVENT_MAX_BATCH) {
        ssize_t n = recv(ctx->uevent_fd, buf, sizeof(buf) - 1, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOBUFS) {
                /* Netlink receive overrun cleared sk_err: coalesce without closing uevent_fd! */
                if (wake_kind < PERF_UEV_COALESCE_PWR) {
                    wake_kind = PERF_UEV_COALESCE_PWR;
                }
                if (++enobufs_cnt >= PERF_UEVENT_MAX_ENOBUFS) {
                    break;
                }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (out_fatal_err) {
                *out_fatal_err = true;
            }
            break;
        }
        if (n == 0) {
            if (out_fatal_err) {
                *out_fatal_err = true;
            }
            break;
        }
        batch++;
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\0') {
                buf[i] = '\n';
            }
        }
        buf[n] = '\0';
        if (strstr(buf, "SUBSYSTEM=devfreq") != NULL) {
            if (need_devfreq) {
                wake_kind = PERF_UEV_IMMEDIATE;
                if (out_devfreq_ev) {
                    *out_devfreq_ev = true;
                }
            }
        } else if (strstr(buf, "SUBSYSTEM=backlight") != NULL ||
                   strstr(buf, "SUBSYSTEM=drm") != NULL ||
                   strstr(buf, "SUBSYSTEM=mi_display") != NULL) {
            int k = display_sleeping ? PERF_UEV_IMMEDIATE : PERF_UEV_COALESCE_BL;
            if (k > wake_kind) {
                wake_kind = k;
            }
        } else if (strstr(buf, "SUBSYSTEM=power_supply") != NULL ||
                   strstr(buf, "SUBSYSTEM=leds") != NULL ||
                   strstr(buf, "SUBSYSTEM=typec") != NULL ||
                   strstr(buf, "SUBSYSTEM=extcon") != NULL) {
            if (wake_kind < PERF_UEV_COALESCE_PWR) {
                wake_kind = PERF_UEV_COALESCE_PWR;
            }
        }
    }
    if (out_drained_any && (batch > 0U || enobufs_cnt > 0U)) {
        *out_drained_any = true;
    }
    return wake_kind;
}

static refresh_mode_t parse_refresh_mode_token(const char *raw)
{
    if (!raw || !raw[0]) {
        return REFRESH_MODE_SMART;
    }
    const char *p = raw;
    const char *eq = strchr(p, '=');
    if (eq && eq[1]) {
        p = eq + 1;
    }
    while (*p == ' ' || *p == '\t') p++;
    char tok[32];
    size_t n = 0;
    while (p[n] && !isspace((unsigned char)p[n]) && n + 1 < sizeof(tok)) {
        tok[n] = (char)tolower((unsigned char)p[n]);
        n++;
    }
    tok[n] = '\0';
    if (strcmp(tok, "lock60") == 0 || strcmp(tok, "global60") == 0 ||
        strcmp(tok, "standard") == 0 || strcmp(tok, "60") == 0 || strcmp(tok, "1") == 0) {
        return REFRESH_MODE_LOCK60;
    }
    if (strcmp(tok, "high") == 0 || strcmp(tok, "2") == 0) {
        return REFRESH_MODE_HIGH;
    }
    if (strcmp(tok, "lock120") == 0 || strcmp(tok, "global120") == 0 ||
        strcmp(tok, "120") == 0 || strcmp(tok, "3") == 0) {
        return REFRESH_MODE_LOCK120;
    }
    return REFRESH_MODE_SMART;
}

/* R3.1-G Root-Cause Fix for 8x SIGSEGV in libhitracechain.so (HiTraceChainGetInfo+64):
 * Loading librender_service_client.z.so pulls in heavy OHOS C++ runtime DSOs
 * (libipc_single.z.so with persistent OS_IPC Binder threads, libhilog_inner.so,
 * libhitracechain.so, libimage_native.z.so). Unloading via dlclose leaves a dangling
 * callback pointer inside libhitracechain.so (low 16-bit offset 0x396c), causing a
 * deterministic SIGSEGV on the very next HiLog call during subsequent dlopen().
 * Fix: lazy-open ONCE with RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE, permanently cache
 * the DSO handle and resolved symbols, and NEVER unload the handle. */
typedef void *(*rs_hgm_get_inst_fn)(void);
typedef void (*rs_hgm_set_mode_fn)(void *, int32_t);
typedef int32_t (*rs_hgm_get_mode_fn)(void *);

typedef struct {
    pthread_mutex_t mu;
    void *lib;
    rs_hgm_get_inst_fn get_inst;
    rs_hgm_set_mode_fn set_mode;
    rs_hgm_get_mode_fn get_mode;
    bool syms_missing;
    char loaded_path[PATH_MAX];
    uint64_t dlopen_calls;
    uint64_t apply_calls;
} rs_hgm_cache_t;

static rs_hgm_cache_t g_rs_hgm_cache = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .lib = NULL,
    .get_inst = NULL,
    .set_mode = NULL,
    .get_mode = NULL,
    .syms_missing = false,
    .loaded_path = {0},
    .dlopen_calls = 0ULL,
    .apply_calls = 0ULL,
};

static int apply_hgm_mode_live_rs_path(const char *lib_path, int32_t mode_id, int32_t *out_readback)
{
    if (!lib_path || !lib_path[0]) {
        return -EINVAL;
    }
    pthread_mutex_lock(&g_rs_hgm_cache.mu);
    if (!g_rs_hgm_cache.lib) {
        int flags = RTLD_NOW | RTLD_LOCAL;
#ifdef RTLD_NODELETE
        flags |= RTLD_NODELETE;
#endif
        g_rs_hgm_cache.dlopen_calls++;
        void *lib = dlopen(lib_path, flags);
        if (!lib) {
            pthread_mutex_unlock(&g_rs_hgm_cache.mu);
            return -ENOENT;
        }
        g_rs_hgm_cache.lib = lib;
        snprintf(g_rs_hgm_cache.loaded_path, sizeof(g_rs_hgm_cache.loaded_path), "%s", lib_path);
        g_rs_hgm_cache.get_inst = (rs_hgm_get_inst_fn)dlsym(
            lib, "_ZN4OHOS5Rosen12RSInterfaces11GetInstanceEv");
        g_rs_hgm_cache.set_mode = (rs_hgm_set_mode_fn)dlsym(
            lib, "_ZN4OHOS5Rosen12RSInterfaces18SetRefreshRateModeEi");
        g_rs_hgm_cache.get_mode = (rs_hgm_get_mode_fn)dlsym(
            lib, "_ZN4OHOS5Rosen12RSInterfaces25GetCurrentRefreshRateModeEv");
        if (!g_rs_hgm_cache.get_inst || !g_rs_hgm_cache.set_mode || !g_rs_hgm_cache.get_mode) {
            /* NEVER unload a loaded OHOS DSO even on symbol mismatch! */
            g_rs_hgm_cache.syms_missing = true;
            pthread_mutex_unlock(&g_rs_hgm_cache.mu);
            return -ENOSYS;
        }
    } else if (g_rs_hgm_cache.syms_missing) {
        pthread_mutex_unlock(&g_rs_hgm_cache.mu);
        return -ENOSYS;
    }

    void *client = g_rs_hgm_cache.get_inst();
    if (!client) {
        /* Keep cached handle & symbols for bounded retry without re-opening */
        pthread_mutex_unlock(&g_rs_hgm_cache.mu);
        return -ENODEV;
    }
    g_rs_hgm_cache.set_mode(client, mode_id);
    int32_t after = g_rs_hgm_cache.get_mode(client);
    if (after != mode_id && mode_id == REFRESH_MODE_LOCK120) {
        g_rs_hgm_cache.set_mode(client, REFRESH_MODE_HIGH);
        after = g_rs_hgm_cache.get_mode(client);
    }
    g_rs_hgm_cache.apply_calls++;
    pthread_mutex_unlock(&g_rs_hgm_cache.mu);

    if (out_readback) {
        *out_readback = after;
    }
    return (after == mode_id || (mode_id == REFRESH_MODE_LOCK120 && after == REFRESH_MODE_HIGH)) ? 0 : -EAGAIN;
}

static int apply_hgm_mode_live_rs(int32_t mode_id, int32_t *out_readback, void *user)
{
    (void)user;
    return apply_hgm_mode_live_rs_path("librender_service_client.z.so", mode_id, out_readback);
}

static bool reload_refresh_mode_if_needed(perf_ctx_t *ctx, bool force, bool inotify_dirty)
{
    if (!ctx || ctx->refresh_mode_path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (stat(ctx->refresh_mode_path, &st) != 0) {
        bool changed = false;
        if (ctx->refresh_mode_present) {
            ctx->refresh_mode_present = false;
            ctx->refresh_mode_mtime_sec = 0;
            ctx->refresh_mode_mtime_nsec = 0;
            ctx->refresh_mode_size = 0;
            if (ctx->refresh_mode != REFRESH_MODE_SMART) {
                ctx->refresh_mode = REFRESH_MODE_SMART;
                ctx->refresh_reloads++;
                ctx->refresh_pending_apply = true;
                ctx->refresh_bri0_logged = false;
                changed = true;
            }
        }
        return changed;
    }

    if (!force && !inotify_dirty && ctx->refresh_mode_present &&
        st.st_mtim.tv_sec == ctx->refresh_mode_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->refresh_mode_mtime_nsec &&
        st.st_size == ctx->refresh_mode_size) {
        return false;
    }

    ctx->refresh_mode_present = true;
    ctx->refresh_mode_mtime_sec = st.st_mtim.tv_sec;
    ctx->refresh_mode_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->refresh_mode_size = st.st_size;

    char buf[64] = {0};
    refresh_mode_t parsed = REFRESH_MODE_SMART;
    if (read_text_file(ctx->refresh_mode_path, buf, sizeof(buf)) > 0) {
        parsed = parse_refresh_mode_token(buf);
    }
    if (parsed != ctx->refresh_mode || force) {
        refresh_mode_t prev = ctx->refresh_mode;
        ctx->refresh_mode = parsed;
        if (parsed != prev || !ctx->refresh_pending_apply) {
            ctx->refresh_reloads++;
        }
        bool already_applied = (ctx->refresh_applied_id == (int32_t)parsed) ||
                               (parsed == REFRESH_MODE_LOCK120 &&
                                ctx->refresh_applied_id == (int32_t)REFRESH_MODE_HIGH);
        if (!already_applied || parsed != prev) {
            ctx->refresh_pending_apply = true;
            ctx->refresh_bri0_logged = false;
            ctx->last_refresh_retry_ms = 0;
        }
        if (parsed != prev) {
            log_msg(ctx, "refresh_mode changed %s -> %s (id=%d screen=%d)",
                    refresh_mode_name(prev), refresh_mode_name(parsed),
                    (int)parsed, ctx->screen_on ? 1 : 0);
            return true;
        }
    }
    return false;
}

static bool sync_refresh_mode_if_needed(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx || !ctx->refresh_pending_apply) {
        return false;
    }
    /* HARD STANDBY / AOD GUARD: NEVER invoke RSInterfaces / force high refresh when BRI == 0 or in AOD DOZE! */
    if (!ctx->screen_on || ctx->aod_doze_active) {
        if (!ctx->refresh_bri0_logged) {
            ctx->refresh_bri0_logged = true;
            ctx->refresh_bri0_skips++;
            log_msg(ctx, "refresh_mode %s (id=%d) deferred: %s guard",
                    refresh_mode_name(ctx->refresh_mode), (int)ctx->refresh_mode,
                    ctx->aod_doze_active ? "AOD_DOZE" : "BRI==0 standby");
        }
        return false;
    }
    ctx->refresh_bri0_logged = false;
    if (ctx->last_refresh_retry_ms != 0 &&
        now_ms >= ctx->last_refresh_retry_ms &&
        (now_ms - ctx->last_refresh_retry_ms) < REFRESH_RETRY_INTERVAL_MS) {
        return false;
    }
    ctx->last_refresh_retry_ms = now_ms;

    if (ctx->dry_run && !ctx->hgm_apply_hook) {
        ctx->refresh_applied_id = (int32_t)ctx->refresh_mode;
        ctx->refresh_pending_apply = false;
        ctx->refresh_applies++;
        return true;
    }
    /* In host sys_root tests without an injected hook, avoid dlopening host libs */
    if (ctx->sys_root[0] != '\0' && !ctx->hgm_apply_hook) {
        return false;
    }

    perf_hgm_apply_hook_t fn = ctx->hgm_apply_hook ? ctx->hgm_apply_hook : apply_hgm_mode_live_rs;
    int32_t rb = 0;
    int rc = fn((int32_t)ctx->refresh_mode, &rb, ctx->hgm_apply_user);
    if (rc == 0) {
        ctx->refresh_applied_id = rb;
        ctx->refresh_pending_apply = false;
        ctx->refresh_applies++;
        log_msg(ctx, "refresh_mode applied %s (req=%d applied=%d)",
                refresh_mode_name(ctx->refresh_mode), (int)ctx->refresh_mode, rb);
        return true;
    }
    return false;
}

/* ---------- 3c. W46-P1 400ms Screen-Off Debounce -> MT6639 PowerSave / CAM_OFF ---------- */

static bool is_safe_wifi_token(const char *s, size_t max_len)
{
    if (!s || !s[0]) {
        return false;
    }
    size_t len = 0;
    for (const char *p = s; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '/')) {
            return false;
        }
        len++;
        if (len >= max_len) {
            return false;
        }
    }
    return true;
}

static bool is_safe_wifi_ifname(const char *s, size_t max_len)
{
    if (!s || !s[0] || strcmp(s, ".") == 0 || strcmp(s, "..") == 0) {
        return false;
    }
    size_t len = 0;
    for (const char *p = s; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.')) {
            return false;
        }
        len++;
        if (len >= max_len) {
            return false;
        }
    }
    return true;
}

static bool is_wifi_iface_oper_up(const perf_ctx_t *ctx)
{
    if (!ctx || !is_safe_wifi_ifname(ctx->wifi_ifname, sizeof(ctx->wifi_ifname))) {
        return false;
    }
    char rel[128], path[PATH_MAX];
    int rn = snprintf(rel, sizeof(rel), "/sys/class/net/%s/operstate", ctx->wifi_ifname);
    if (rn <= 0 || (size_t)rn >= sizeof(rel)) {
        return false;
    }
    build_path(ctx, path, sizeof(path), rel);

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) {
        return false;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return (strcmp(buf, "up") == 0);
}

static uint64_t wifi_ps_current_backoff_ms(const perf_ctx_t *ctx)
{
    if (!ctx || ctx->wifi_ps_consec_fails == 0U) {
        return 0ULL;
    }
    uint64_t base = (ctx->wifi_ps_retry_cooldown_ms > 0ULL)
                        ? ctx->wifi_ps_retry_cooldown_ms
                        : DEFAULT_WIFI_PS_RETRY_MS;
    if (ctx->wifi_ps_consec_fails <= 1U) {
        return base;
    }
    if (ctx->wifi_ps_consec_fails == 2U) {
        uint64_t step2 = (base > WIFI_PS_BACKOFF_MAX_MS / WIFI_PS_BACKOFF_STEP2_MULT)
                             ? WIFI_PS_BACKOFF_MAX_MS
                             : (base * WIFI_PS_BACKOFF_STEP2_MULT);
        return (step2 > WIFI_PS_BACKOFF_MAX_MS) ? WIFI_PS_BACKOFF_MAX_MS : step2;
    }
    uint64_t step3 = (base > WIFI_PS_BACKOFF_MAX_MS / WIFI_PS_BACKOFF_STEP3_MULT)
                         ? WIFI_PS_BACKOFF_MAX_MS
                         : (base * WIFI_PS_BACKOFF_STEP3_MULT);
    return (step3 > WIFI_PS_BACKOFF_MAX_MS) ? WIFI_PS_BACKOFF_MAX_MS : step3;
}

static void reset_wifi_ps_backoff(perf_ctx_t *ctx)
{
    if (!ctx) return;
    ctx->wifi_ps_consec_fails = 0U;
    ctx->last_wifi_ps_attempt_ms = 0ULL;
    ctx->wifi_ps_last_fail_target = -1;
}

static int exec_mt6639_set_ps(bool enable_ps, const char *ifname, const char *ctl_path, void *user)
{
    (void)user;
    if (!ctl_path || ctl_path[0] != '/' || !is_safe_wifi_token(ctl_path, PATH_MAX) ||
        !ifname || !is_safe_wifi_token(ifname, 32)) {
        return -EINVAL;
    }
    if (access(ctl_path, X_OK) != 0) {
        return -ENOENT;
    }

    pid_t pid = fork();
    if (pid < 0) {
        return -errno;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        const char *mode_arg = enable_ps ? "1" : "0";
        char *const argv[] = {
            (char *)ctl_path,
            (char *)"--ifname",
            (char *)ifname,
            (char *)"set-ps",
            (char *)mode_arg,
            NULL
        };
        execv(ctl_path, argv);
        _exit(127);
    }

    int status = 0;
    uint64_t deadline = monotonic_ms() + WIFI_PS_EXEC_TIMEOUT_MS;
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                return 0;
            }
            return -EIO;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (monotonic_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            return -ETIMEDOUT;
        }
        struct timespec ts = {0, 10000000L}; /* 10 ms */
        (void)nanosleep(&ts, NULL);
    }
}

static bool reload_wifi_ps_policy_if_needed(perf_ctx_t *ctx, bool force, bool inotify_dirty)
{
    if (!ctx || ctx->wifi_ps_conf_path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (stat(ctx->wifi_ps_conf_path, &st) != 0) {
        bool changed = false;
        if (ctx->wifi_ps_conf_present) {
            ctx->wifi_ps_conf_present = false;
            ctx->wifi_ps_conf_mtime_sec = 0;
            ctx->wifi_ps_conf_mtime_nsec = 0;
            ctx->wifi_ps_conf_size = 0;
            if (!ctx->wifi_ps_enabled || ctx->wifi_ps_debounce_ms != DEFAULT_WIFI_PS_DEBOUNCE_MS) {
                ctx->wifi_ps_enabled = true;
                ctx->wifi_ps_debounce_ms = DEFAULT_WIFI_PS_DEBOUNCE_MS;
                ctx->wifi_ps_retry_cooldown_ms = DEFAULT_WIFI_PS_RETRY_MS;
                ctx->wifi_ps_conf_reloads++;
                changed = true;
            }
        }
        return changed;
    }

    if (!force && !inotify_dirty && ctx->wifi_ps_conf_present &&
        st.st_mtim.tv_sec == ctx->wifi_ps_conf_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->wifi_ps_conf_mtime_nsec &&
        st.st_size == ctx->wifi_ps_conf_size) {
        return false;
    }

    ctx->wifi_ps_conf_present = true;
    ctx->wifi_ps_conf_mtime_sec = st.st_mtim.tv_sec;
    ctx->wifi_ps_conf_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->wifi_ps_conf_size = st.st_size;

    char buf[512] = {0};
    if (read_text_file(ctx->wifi_ps_conf_path, buf, sizeof(buf)) <= 0) {
        return false;
    }

    bool new_en = ctx->wifi_ps_enabled;
    uint64_t new_deb = ctx->wifi_ps_debounce_ms;
    uint64_t new_retry = ctx->wifi_ps_retry_cooldown_ms;
    uint64_t new_tp_win = ctx->wifi_tp_window_ms;
    uint64_t new_tp_max = ctx->wifi_tp_max_bps;
    char new_if[32];
    char new_ctl[PATH_MAX];
    snprintf(new_if, sizeof(new_if), "%s", ctx->wifi_ifname);
    snprintf(new_ctl, sizeof(new_ctl), "%s", ctx->mt6639_ctl_path);

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '\0' || *line == '#') continue;
        char *cr = strchr(line, '\r');
        if (cr) *cr = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        while (*v == ' ' || *v == '\t') v++;
        if (strcmp(k, "enable") == 0) {
            new_en = (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
        } else if (strcmp(k, "debounce_ms") == 0) {
            unsigned long dv = strtoul(v, NULL, 10);
            if (dv >= 50UL && dv <= 60000UL) {
                new_deb = (uint64_t)dv;
            }
        } else if (strcmp(k, "retry_cooldown_ms") == 0) {
            unsigned long rv = strtoul(v, NULL, 10);
            if (rv >= 500UL && rv <= 120000UL) {
                new_retry = (uint64_t)rv;
            }
        } else if (strcmp(k, "tp_window_ms") == 0) {
            unsigned long wv = strtoul(v, NULL, 10);
            if (wv >= 500UL && wv <= 30000UL) {
                new_tp_win = (uint64_t)wv;
            }
        } else if (strcmp(k, "tp_max_bps") == 0) {
            unsigned long bv = strtoul(v, NULL, 10);
            if (bv >= 1024UL && bv <= 1073741824UL) {
                new_tp_max = (uint64_t)bv;
            }
        } else if (strcmp(k, "ifname") == 0 && is_safe_wifi_ifname(v, sizeof(new_if))) {
            snprintf(new_if, sizeof(new_if), "%s", v);
        } else if (strcmp(k, "ctl_path") == 0 && v[0] == '/' && is_safe_wifi_token(v, sizeof(new_ctl))) {
            snprintf(new_ctl, sizeof(new_ctl), "%s", v);
        }
    }

    bool changed = (new_en != ctx->wifi_ps_enabled) ||
                   (new_deb != ctx->wifi_ps_debounce_ms) ||
                   (new_retry != ctx->wifi_ps_retry_cooldown_ms) ||
                   (new_tp_win != ctx->wifi_tp_window_ms) ||
                   (new_tp_max != ctx->wifi_tp_max_bps) ||
                   (strcmp(new_if, ctx->wifi_ifname) != 0) ||
                   (strcmp(new_ctl, ctx->mt6639_ctl_path) != 0);
    if (changed) {
        if (strcmp(new_if, ctx->wifi_ifname) != 0) {
            memset(ctx->wifi_tp_ring, 0, sizeof(ctx->wifi_tp_ring));
            ctx->wifi_tp_head = 0U;
            ctx->wifi_ps_state = WIFI_PS_UNKNOWN;
            reset_wifi_ps_backoff(ctx);
        }
        ctx->wifi_ps_enabled = new_en;
        ctx->wifi_ps_debounce_ms = new_deb;
        ctx->wifi_ps_retry_cooldown_ms = new_retry;
        ctx->wifi_tp_window_ms = new_tp_win;
        ctx->wifi_tp_max_bps = new_tp_max;
        snprintf(ctx->wifi_ifname, sizeof(ctx->wifi_ifname), "%s", new_if);
        snprintf(ctx->mt6639_ctl_path, sizeof(ctx->mt6639_ctl_path), "%s", new_ctl);
        ctx->wifi_ps_conf_reloads++;
        log_msg(ctx, "wifi_ps_policy reloaded enable=%d debounce_ms=%" PRIu64 " tp_win=%" PRIu64 " tp_max=%" PRIu64 " ifname=%s",
                ctx->wifi_ps_enabled ? 1 : 0, ctx->wifi_ps_debounce_ms,
                ctx->wifi_tp_window_ms, ctx->wifi_tp_max_bps, ctx->wifi_ifname);
    }
    return changed;
}

static bool read_wifi_total_bytes(const perf_ctx_t *ctx, uint64_t *out_total)
{
    if (!ctx || !ctx->wifi_ifname[0] || !out_total) {
        return false;
    }
    char rel_rx[128], rel_tx[128], path_rx[PATH_MAX], path_tx[PATH_MAX];
    snprintf(rel_rx, sizeof(rel_rx), "/sys/class/net/%s/statistics/rx_bytes", ctx->wifi_ifname);
    snprintf(rel_tx, sizeof(rel_tx), "/sys/class/net/%s/statistics/tx_bytes", ctx->wifi_ifname);
    build_path(ctx, path_rx, sizeof(path_rx), rel_rx);
    build_path(ctx, path_tx, sizeof(path_tx), rel_tx);

    uint64_t rx = 0ULL, tx = 0ULL;
    bool got_rx = read_u64_file(path_rx, &rx);
    bool got_tx = read_u64_file(path_tx, &tx);
    if (!got_rx && !got_tx) {
        return false;
    }
    *out_total = rx + tx;
    return true;
}

static void record_wifi_tp_sample(perf_ctx_t *ctx, uint64_t now_ms, bool force_push)
{
    uint64_t cur_bytes = 0ULL;
    if (!read_wifi_total_bytes(ctx, &cur_bytes)) {
        return;
    }
    uint64_t ts = (now_ms > 0ULL) ? now_ms : 1ULL;
    if (ctx->wifi_tp_ring[ctx->wifi_tp_head].valid) {
        uint64_t prev_ts = ctx->wifi_tp_ring[ctx->wifi_tp_head].ts_ms;
        uint64_t prev_b  = ctx->wifi_tp_ring[ctx->wifi_tp_head].total_bytes;
        if (cur_bytes < prev_b || ts < prev_ts) {
            /* Netdev counter wrapped or interface recreated: reset ring cleanly */
            memset(ctx->wifi_tp_ring, 0, sizeof(ctx->wifi_tp_ring));
            ctx->wifi_tp_head = 0U;
        } else if (!force_push && (ts - prev_ts) < WIFI_TP_SAMPLE_STEP_MS) {
            return;
        } else {
            ctx->wifi_tp_head = (ctx->wifi_tp_head + 1U) % WIFI_TP_RING_SLOTS;
        }
    }
    ctx->wifi_tp_ring[ctx->wifi_tp_head].ts_ms = ts;
    ctx->wifi_tp_ring[ctx->wifi_tp_head].total_bytes = cur_bytes;
    ctx->wifi_tp_ring[ctx->wifi_tp_head].valid = true;
}

/* Evaluate 3-second sliding throughput before issuing screen-off set-ps 1.
 * Returns true if 3s throughput is verified < wifi_tp_max_bps (64 KB/s) or stats sysfs is absent;
 * returns false if 3s window has not yet elapsed (*out_window_ready=false) or throughput >= 64 KB/s. */
static bool check_wifi_tp_below_limit(perf_ctx_t *ctx, uint64_t now_ms,
                                      uint64_t *out_bps, bool *out_window_ready)
{
    if (out_bps) *out_bps = 0ULL;
    if (out_window_ready) *out_window_ready = true;

    uint64_t cur_bytes = 0ULL;
    if (!read_wifi_total_bytes(ctx, &cur_bytes)) {
        ctx->wifi_ps_last_bps = 0ULL;
        return true;
    }

    uint64_t ts = (now_ms > 0ULL) ? now_ms : 1ULL;
    uint64_t win_ms = (ctx->wifi_tp_window_ms > 0ULL) ? ctx->wifi_tp_window_ms : DEFAULT_WIFI_TP_WINDOW_MS;
    uint64_t best_ts = 0ULL;
    uint64_t best_bytes = 0ULL;
    bool found_mature = false;
    bool any_valid = false;

    for (uint32_t i = 0U; i < WIFI_TP_RING_SLOTS; ++i) {
        if (!ctx->wifi_tp_ring[i].valid) continue;
        uint64_t s_ts = ctx->wifi_tp_ring[i].ts_ms;
        uint64_t s_b  = ctx->wifi_tp_ring[i].total_bytes;
        if (ts < s_ts || cur_bytes < s_b) continue;
        any_valid = true;
        uint64_t age = ts - s_ts;
        if (age >= win_ms) {
            /* Pick the most recent sample whose age >= 3000ms so we measure [now - ~3s, now] */
            if (!found_mature || s_ts > best_ts) {
                found_mature = true;
                best_ts = s_ts;
                best_bytes = s_b;
            }
        }
    }

    if (!any_valid) {
        record_wifi_tp_sample(ctx, ts, true);
        if (out_window_ready) *out_window_ready = false;
        return false;
    }
    if (!found_mature) {
        if (out_window_ready) *out_window_ready = false;
        return false;
    }

    uint64_t span_ms = ts - best_ts;
    uint64_t bps = (span_ms > 0ULL) ? (((cur_bytes - best_bytes) * 1000ULL) / span_ms) : 0ULL;
    ctx->wifi_ps_last_bps = bps;
    if (out_bps) *out_bps = bps;
    return (bps < ctx->wifi_tp_max_bps);
}

static int invoke_wifi_ps_ctl(perf_ctx_t *ctx, bool enable_ps)
{
    if (ctx->wifi_ps_hook) {
        return ctx->wifi_ps_hook(enable_ps, ctx->wifi_ifname, ctx->mt6639_ctl_path, ctx->wifi_ps_user);
    }
    if (ctx->dry_run) {
        return 0;
    }
    /* In synthetic sys_root tests without an injected hook or explicit local mock executable,
     * never touch host /vendor/bin/dijun_mt6639_ctl. */
    if (ctx->sys_root[0] != '\0' && strncmp(ctx->mt6639_ctl_path, ctx->sys_root, strlen(ctx->sys_root)) != 0) {
        return 0;
    }
    return exec_mt6639_set_ps(enable_ps, ctx->wifi_ifname, ctx->mt6639_ctl_path, NULL);
}

static bool attempt_wifi_ps_transition(perf_ctx_t *ctx, bool enable_ps, uint64_t now_ms,
                                       const char *ok_reason)
{
    wifi_ps_state_t target_state = enable_ps ? WIFI_PS_ON : WIFI_PS_CAM_OFF;
    if (ctx->wifi_ps_state == target_state) {
        return false;
    }
    int want_dir = enable_ps ? 1 : 0;
    if (ctx->wifi_ps_last_fail_target != -1 && ctx->wifi_ps_last_fail_target != want_dir) {
        /* Target direction genuinely changed (e.g. screen wake after PS_ON fail): reset backoff */
        reset_wifi_ps_backoff(ctx);
    }
    if (ctx->last_wifi_ps_attempt_ms != 0ULL && now_ms >= ctx->last_wifi_ps_attempt_ms) {
        uint64_t cooldown_ms = wifi_ps_current_backoff_ms(ctx);
        if ((now_ms - ctx->last_wifi_ps_attempt_ms) < cooldown_ms) {
            ctx->wifi_ps_backoff_skips++;
            return false;
        }
    }

    int rc = invoke_wifi_ps_ctl(ctx, enable_ps);
    if (rc == 0) {
        ctx->wifi_ps_state = target_state;
        if (enable_ps) {
            ctx->wifi_ps_on_calls++;
        } else {
            ctx->wifi_ps_off_calls++;
        }
        reset_wifi_ps_backoff(ctx);
        if (ok_reason && ok_reason[0]) {
            log_msg(ctx, "%s", ok_reason);
        }
        return true;
    }

    ctx->wifi_ps_fail_count++;
    if (ctx->wifi_ps_consec_fails < 100U) {
        ctx->wifi_ps_consec_fails++;
    }
    ctx->wifi_ps_last_fail_target = want_dir;
    ctx->last_wifi_ps_attempt_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
    log_msg(ctx, "wifi_ps %s failed rc=%d (fail_count=%" PRIu64 " consec=%u next_backoff_ms=%" PRIu64 ")",
            enable_ps ? "PS_ON" : "CAM_OFF", rc, ctx->wifi_ps_fail_count,
            ctx->wifi_ps_consec_fails, wifi_ps_current_backoff_ms(ctx));
    return false;
}

static bool sync_wifi_power_save(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return false;
    }

    /* R3.1-G (#341 SEC-5): verify /sys/class/net/<ifname>/operstate == "up" BEFORE any wifi_ps
     * invocation. When wlan0 is absent or down, silently skip without error logging or fail spam. */
    bool prev_up = ctx->wifi_iface_up;
    bool iface_up = is_wifi_iface_oper_up(ctx);
    ctx->wifi_iface_up = iface_up;
    if (!iface_up) {
        ctx->wifi_ps_ifdown_skips++;
        ctx->screen_off_since_ms = 0ULL;
        bool state_reset = false;
        if (ctx->wifi_ps_state != WIFI_PS_UNKNOWN) {
            ctx->wifi_ps_state = WIFI_PS_UNKNOWN;
            state_reset = true;
        }
        if (ctx->wifi_ps_consec_fails > 0U || ctx->last_wifi_ps_attempt_ms != 0ULL) {
            reset_wifi_ps_backoff(ctx);
        }
        if (prev_up) {
            memset(ctx->wifi_tp_ring, 0, sizeof(ctx->wifi_tp_ring));
            ctx->wifi_tp_head = 0U;
        }
        return (prev_up != iface_up) || state_reset;
    }

    if (!ctx->wifi_ps_enabled) {
        ctx->screen_off_since_ms = 0;
        if (ctx->wifi_ps_state == WIFI_PS_ON) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "wifi_ps disabled by policy -> CAM_OFF restored (ifname=%s)",
                     ctx->wifi_ifname);
            return attempt_wifi_ps_transition(ctx, false, now_ms, msg);
        }
        return false;
    }

    /* Screen-off debounce + W49B-T5 3s < 64 KB/s throughput guard (never arm during cold-boot guard) */
    if (!ctx->boot_guard_active && !ctx->screen_on && ctx->dsi_disabled) {
        if (ctx->screen_off_since_ms == 0ULL) {
            ctx->screen_off_since_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
            record_wifi_tp_sample(ctx, now_ms, true);
            return false;
        }
        record_wifi_tp_sample(ctx, now_ms, false);
        uint64_t elapsed = (now_ms >= ctx->screen_off_since_ms) ? (now_ms - ctx->screen_off_since_ms) : 0ULL;
        if (elapsed < ctx->wifi_ps_debounce_ms) {
            return false;
        }

        uint64_t cur_bps = 0ULL;
        bool win_ready = true;
        bool tp_quiet = check_wifi_tp_below_limit(ctx, now_ms, &cur_bps, &win_ready);
        if (!tp_quiet) {
            if (!win_ready) {
                ctx->wifi_ps_tp_deferrals++;
                return false;
            }
            ctx->wifi_ps_tp_blocks++;
            if (ctx->wifi_ps_state == WIFI_PS_ON) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "wifi_ps active transfer %" PRIu64 " B/s >= %" PRIu64 " B/s -> CAM_OFF restored",
                         cur_bps, ctx->wifi_tp_max_bps);
                return attempt_wifi_ps_transition(ctx, false, now_ms, msg);
            }
            return false;
        }

        if (ctx->wifi_ps_state == WIFI_PS_ON) {
            return false;
        }
        char msg[192];
        snprintf(msg, sizeof(msg),
                 "wifi_ps transition -> PS_ON (dsi_off_ms=%" PRIu64 " >= %" PRIu64 " tp_bps=%" PRIu64 " ifname=%s)",
                 elapsed, ctx->wifi_ps_debounce_ms, cur_bps, ctx->wifi_ifname);
        return attempt_wifi_ps_transition(ctx, true, now_ms, msg);
    }

    record_wifi_tp_sample(ctx, now_ms, false);

    /* Screen-on active wake path (or cold-boot guard): cancel pending debounce and restore CAM_OFF */
    if (ctx->boot_guard_active || (ctx->screen_on && !ctx->aod_doze_active)) {
        if (ctx->screen_off_since_ms != 0ULL) {
            if (ctx->wifi_ps_state != WIFI_PS_ON) {
                ctx->wifi_ps_debounce_aborts++;
                log_msg(ctx, "wifi_ps screen-off debounce aborted before %" PRIu64 "ms (aborts=%" PRIu64 ")",
                        ctx->wifi_ps_debounce_ms, ctx->wifi_ps_debounce_aborts);
            }
            ctx->screen_off_since_ms = 0ULL;
        }
        if (ctx->wifi_ps_state != WIFI_PS_CAM_OFF) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "wifi_ps transition -> CAM_OFF on screen wake (ifname=%s)",
                     ctx->wifi_ifname);
            return attempt_wifi_ps_transition(ctx, false, now_ms, msg);
        }
    } else {
        /* AOD_DOZE or non-DSI-disabled transition: disarm screen-off debounce timer */
        ctx->screen_off_since_ms = 0ULL;
    }
    return false;
}

/* ---------- 4b. R8-r10 P1-2: 4-Gate Screen-Off Idle Maintenance Trigger ---------- */

static bool is_safe_idle_maint_name(const char *s)
{
    if (!s || s[0] == '\0') {
        return false;
    }
    if ((s[0] == '.' && s[1] == '\0') ||
        (s[0] == '.' && s[1] == '.' && s[2] == '\0')) {
        return false;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

static ssize_t idle_maint_read_reg_text(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2U) {
        errno = EINVAL;
        return -1;
    }
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = ELOOP;
        return -1;
    }
    size_t total = 0U;
    while (total + 1U < cap) {
        ssize_t n = read(fd, buf + total, cap - 1U - total);
        if (n > 0) {
            total += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(fd);
    buf[total] = '\0';
    while (total > 0U &&
           (buf[total - 1U] == '\n' || buf[total - 1U] == '\r' ||
            buf[total - 1U] == ' ' || buf[total - 1U] == '\t')) {
        buf[--total] = '\0';
    }
    return (ssize_t)total;
}

static bool idle_maint_read_i64_reg(const char *path, int64_t *out_val)
{
    char buf[64];
    if (!out_val || idle_maint_read_reg_text(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0') {
        return false;
    }
    errno = 0;
    char *endp = NULL;
    long long v = strtoll(p, &endp, 10);
    if (errno != 0 || endp == p || (*endp != '\0' && *endp != ' ' && *endp != '\t')) {
        return false;
    }
    *out_val = (int64_t)v;
    return true;
}

static void im_wire_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void im_wire_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static uint32_t im_wire_get32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int im_rem_deadline_ms(uint64_t deadline_ms)
{
    uint64_t now = monotonic_ms();
    if (now >= deadline_ms) {
        return 0;
    }
    uint64_t rem = deadline_ms - now;
    return (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
}

static int im_poll_fd_deadline(int fd, short events, uint64_t deadline_ms)
{
    for (;;) {
        int rem = im_rem_deadline_ms(deadline_ms);
        if (rem <= 0) {
            return -ETIMEDOUT;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, rem);
        if (pr > 0) {
            return 0;
        }
        if (pr == 0) {
            return -ETIMEDOUT;
        }
        if (errno != EINTR) {
            return -errno;
        }
    }
}

/* Pure-C OHOS paramservice SET_PARAM client (zero libbegetutil, zero shell/fork).
 * Non-blocking connect/send/recv with EINTR retry, short-IO loops, and <=100ms total budget. */
static int perf_paramservice_set_uds_id(const char *sockpath, const char *key,
                                        const char *val, uint32_t msg_id)
{
    if (!sockpath || sockpath[0] != '/' || !key || !val) {
        return -EINVAL;
    }
    if (msg_id == 0U) {
        msg_id = 1U;
    }
    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    if (klen == 0U || klen >= PARAM_WIRE_NAME_MAX || vlen >= 96U) {
        return -EINVAL;
    }
    size_t need = PARAM_WIRE_MSG_BASE + PARAM_WIRE_CONTENT_HDR + ((vlen + 1U + 3U) & ~3U);
    uint8_t msg[256];
    uint8_t rsp[256];
    if (need > sizeof(msg)) {
        return -ENAMETOOLONG;
    }
    memset(msg, 0, need);
    memset(rsp, 0, sizeof(rsp));
    im_wire_put32(msg + 0U, PARAM_WIRE_MSG_SET_PARAM);
    im_wire_put32(msg + 4U, (uint32_t)need);
    im_wire_put32(msg + 8U, msg_id);
    memcpy(msg + 12U, key, klen);
    msg[PARAM_WIRE_MSG_BASE] = PARAM_WIRE_CONTENT_VALUE;
    msg[PARAM_WIRE_MSG_BASE + 1U] = 0U;
    im_wire_put16(msg + PARAM_WIRE_MSG_BASE + 2U, (uint16_t)(vlen + 1U));
    memcpy(msg + PARAM_WIRE_MSG_BASE + PARAM_WIRE_CONTENT_HDR, val, vlen);

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    size_t slen = strlen(sockpath);
    if (slen >= sizeof(sa.sun_path)) {
        return -ENAMETOOLONG;
    }
    memcpy(sa.sun_path, sockpath, slen + 1U);

    uint64_t deadline_ms = monotonic_ms() + (uint64_t)IDLE_MAINT_IPC_TIMEOUT_MS;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }

    socklen_t salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen);
    int crc = -1;
    for (;;) {
        crc = connect(fd, (const struct sockaddr *)&sa, salen);
        if (crc == 0) {
            break;
        }
        if (errno == EINTR) {
            if (im_rem_deadline_ms(deadline_ms) <= 0) {
                close(fd);
                return -ETIMEDOUT;
            }
            continue;
        }
        if (errno == EINPROGRESS || errno == EAGAIN) {
            int pr = im_poll_fd_deadline(fd, POLLOUT, deadline_ms);
            if (pr != 0) {
                close(fd);
                return pr;
            }
            int so_err = 0;
            socklen_t elen = (socklen_t)sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0) {
                int e = -errno;
                close(fd);
                return e;
            }
            if (so_err != 0) {
                close(fd);
                return -so_err;
            }
            break;
        }
        int e = -errno;
        close(fd);
        return e;
    }

    size_t sent = 0U;
    while (sent < need) {
        int pr = im_poll_fd_deadline(fd, POLLOUT, deadline_ms);
        if (pr != 0) {
            close(fd);
            return pr;
        }
        ssize_t w = send(fd, msg + sent, need - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
        } else if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        } else {
            int e = (w < 0) ? -errno : -EIO;
            close(fd);
            return e;
        }
    }

    size_t got = 0U;
    while (got < PARAM_WIRE_RESP_MIN) {
        int pr = im_poll_fd_deadline(fd, POLLIN, deadline_ms);
        if (pr != 0) {
            close(fd);
            return pr;
        }
        ssize_t z = recv(fd, rsp + got, sizeof(rsp) - got, 0);
        if (z > 0) {
            got += (size_t)z;
        } else if (z == 0) {
            break;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            int e = -errno;
            close(fd);
            return e;
        }
    }
    close(fd);
    if (got < PARAM_WIRE_RESP_MIN) {
        return -EPROTO;
    }
    uint32_t rsp_type = im_wire_get32(rsp + 0U);
    uint32_t rsp_id = im_wire_get32(rsp + 8U);
    if (rsp_type != PARAM_WIRE_MSG_SET_PARAM || rsp_id != msg_id) {
        return -EPROTO;
    }
    uint32_t ret = im_wire_get32(rsp + PARAM_WIRE_MSG_BASE);
    return (ret == 0U) ? 0 : -EIO;
}

#ifdef DIJUN_PERF_DAEMON_TEST
static uint32_t im_next_static_msg_id(void)
{
    static uint32_t s_msg_id = 0U;
    uint32_t id = __atomic_add_fetch(&s_msg_id, 1U, __ATOMIC_RELAXED);
    if (id == 0U) {
        id = __atomic_add_fetch(&s_msg_id, 1U, __ATOMIC_RELAXED);
    }
    return id;
}

static int perf_paramservice_set_uds(const char *sockpath, const char *key, const char *val)
{
    return perf_paramservice_set_uds_id(sockpath, key, val, im_next_static_msg_id());
}
#endif

/* Exact DEF-11 parity with dijun_opt4_v331_tune_ae.sh: bit0 (0x01) & bit4 (0x10) == 0x11. */
static bool parse_smart_chg_bypass_str(const char *raw)
{
    if (!raw) {
        return false;
    }
    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0U && (p[len - 1U] == ' ' || p[len - 1U] == '\t' ||
                        p[len - 1U] == '\r' || p[len - 1U] == '\n')) {
        len--;
    }
    if (len == 0U) {
        return false;
    }
    if (len >= 3U && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        size_t hlen = len - 2U;
        if (hlen > 16U) {
            return false;
        }
        uint64_t val = 0ULL;
        for (size_t i = 0U; i < hlen; i++) {
            unsigned char c = (unsigned char)p[2U + i];
            uint64_t nib = 0ULL;
            if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
            else if (c >= 'a' && c <= 'f') nib = (uint64_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') nib = (uint64_t)(c - 'A' + 10);
            else return false;
            val = (val << 4) | nib;
        }
        return (val & 0x11ULL) == 0x11ULL;
    }
    /* Decimal (leading-zero safe: "0017" is decimal 17 == 0x11, never octal) */
    size_t idx = 0U;
    while (idx + 1U < len && p[idx] == '0') {
        idx++;
    }
    size_t dlen = len - idx;
    if (dlen > 20U) {
        return false;
    }
    unsigned int mod32 = 0U;
    for (size_t i = idx; i < len; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c < '0' || c > '9') {
            return false;
        }
        mod32 = (mod32 * 10U + (unsigned int)(c - '0')) % 32U;
    }
    return (mod32 & 17U) == 17U;
}

static bool im_has_delim_tok(const char *buf, const char *tok)
{
    if (!buf || !tok) {
        return false;
    }
    size_t tlen = strlen(tok);
    const char *p = buf;
    while ((p = strstr(p, tok)) != NULL) {
        bool left_ok = (p == buf) || (p[-1] == ',' || p[-1] == '{' || p[-1] == ' ' ||
                                      p[-1] == '\t' || p[-1] == '\n' || p[-1] == '\r' || p[-1] == ';');
        char rc = p[tlen];
        bool right_ok = (rc == '\0' || rc == ',' || rc == '}' || rc == ' ' ||
                         rc == '\t' || rc == '\n' || rc == '\r' || rc == ';');
        if (left_ok && right_ok) {
            return true;
        }
        p += tlen;
    }
    return false;
}

static bool status_text_has_bypass_hint(const char *buf)
{
    if (!buf || buf[0] == '\0') {
        return false;
    }
    if (im_has_delim_tok(buf, "\"bypass_active\":1") ||
        im_has_delim_tok(buf, "bypass_active=1") ||
        im_has_delim_tok(buf, "mode=bypass80")) {
        return true;
    }
    const char *key = "\"smart_chg_hex\":\"";
    const char *p = strstr(buf, key);
    while (p != NULL) {
        const char *vs = p + strlen(key);
        const char *ve = strchr(vs, '"');
        if (ve != NULL && ve > vs && (size_t)(ve - vs) <= 18U) {
            char tok[20];
            size_t tlen = (size_t)(ve - vs);
            memcpy(tok, vs, tlen);
            tok[tlen] = '\0';
            if (parse_smart_chg_bypass_str(tok)) {
                return true;
            }
        }
        p = strstr(vs, key);
    }
    return false;
}

static bool sample_idle_maint_bypass_active(const perf_ctx_t *ctx)
{
    static const char *const k_sc_paths[] = {
        "/sys/class/xm_power/charger/smart_charge/smart_chg",
        "/sys/devices/platform/smart_charge/smart_chg",
        "/sys/class/xm_power/charger/charge_interface/smart_chg",
        NULL
    };
    char p[PATH_MAX];
    char buf[1024];
    for (size_t i = 0U; k_sc_paths[i]; i++) {
        build_path(ctx, p, sizeof(p), k_sc_paths[i]);
        if (idle_maint_read_reg_text(p, buf, sizeof(buf)) > 0 &&
            parse_smart_chg_bypass_str(buf)) {
            return true;
        }
    }
    static const char *const k_st_paths[] = {
        "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
        "/data/vendor/dijun/charge_policy.state",
        "/data/vendor/dijun/pd_jeita_guard.status",
        NULL
    };
    for (size_t i = 0U; k_st_paths[i]; i++) {
        build_path(ctx, p, sizeof(p), k_st_paths[i]);
        if (idle_maint_read_reg_text(p, buf, sizeof(buf)) > 0 &&
            status_text_has_bypass_hint(buf)) {
            return true;
        }
    }
    return false;
}

static bool sample_any_ext_power_online(const perf_ctx_t *ctx)
{
    static const char *const k_pwr_paths[] = {
        "/sys/class/power_supply/usb/online",
        "/sys/class/power_supply/ac/online",
        "/sys/class/power_supply/wireless/online",
        NULL
    };
    char p[PATH_MAX];
    for (size_t i = 0U; k_pwr_paths[i]; i++) {
        int64_t v = 0;
        build_path(ctx, p, sizeof(p), k_pwr_paths[i]);
        if (idle_maint_read_i64_reg(p, &v) && v > 0) {
            return true;
        }
    }
    return false;
}

static bool sample_idle_maint_battery_state_ok(const perf_ctx_t *ctx)
{
    char p[PATH_MAX];
    char buf[64];
    build_path(ctx, p, sizeof(p), "/sys/class/power_supply/battery/status");
    ssize_t n = idle_maint_read_reg_text(p, buf, sizeof(buf));
    if (n <= 0) {
        return true;
    }
    if (strcasecmp(buf, "Charging") == 0 ||
        strcasecmp(buf, "Full") == 0 ||
        strcasecmp(buf, "Not charging") == 0) {
        return true;
    }
    return false;
}

static bool sample_idle_maint_power_ok(const perf_ctx_t *ctx, bool *out_ext_online, bool *out_bypass)
{
    bool ext_online = sample_any_ext_power_online(ctx);
    bool bypass = sample_idle_maint_bypass_active(ctx);
    bool batt_ok = sample_idle_maint_battery_state_ok(ctx);
    if (out_ext_online) *out_ext_online = ext_online;
    if (out_bypass) *out_bypass = bypass;
    return ext_online && (bypass || batt_ok);
}

static bool parse_battery_temp_tenths_to_mc(const char *raw, int *out_mc)
{
    if (!raw || !out_mc) {
        return false;
    }
    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0U && (p[len - 1U] == ' ' || p[len - 1U] == '\t' ||
                        p[len - 1U] == '\r' || p[len - 1U] == '\n')) {
        len--;
    }
    if (len == 0U) {
        return false;
    }
    bool neg = false;
    size_t i = 0U;
    if (p[0] == '-') {
        neg = true;
        i = 1U;
        if (i >= len) {
            return false;
        }
    }
    while (i + 1U < len && p[i] == '0') {
        i++;
    }
    size_t dlen = len - i;
    if (dlen == 0U || dlen > 6U) {
        return false;
    }
    int64_t mag = 0;
    for (size_t j = i; j < len; j++) {
        unsigned char c = (unsigned char)p[j];
        if (c < '0' || c > '9') {
            return false;
        }
        mag = mag * 10 + (int64_t)(c - '0');
    }
    int64_t tenths = neg ? -mag : mag;
    if (tenths <= -100 || tenths >= 350) {
        return false;
    }
    *out_mc = (int)(tenths * 100);
    return true;
}

static bool sample_idle_maint_temp_ok(const perf_ctx_t *ctx, int *out_batt_mc)
{
    if (out_batt_mc) *out_batt_mc = TEMP_INVALID_MC;
    char p[PATH_MAX];
    char buf[64];
    build_path(ctx, p, sizeof(p), "/sys/class/power_supply/battery/temp");
    if (idle_maint_read_reg_text(p, buf, sizeof(buf)) <= 0) {
        return false;
    }
    int batt_mc = TEMP_INVALID_MC;
    if (!parse_battery_temp_tenths_to_mc(buf, &batt_mc)) {
        return false;
    }
    if (out_batt_mc) *out_batt_mc = batt_mc;
    if (ctx->batt_temp_mc != TEMP_INVALID_MC &&
        (ctx->batt_temp_mc <= IDLE_MAINT_TEMP_MIN_MC ||
         ctx->batt_temp_mc >= IDLE_MAINT_TEMP_MAX_MC)) {
        return false;
    }
    if (ctx->therm >= THERM_WARN) {
        return false;
    }
    return true;
}

static uint32_t force_f2fs_gc_urgent_zero(perf_ctx_t *ctx)
{
    if (!ctx) {
        return 0U;
    }
    char f2fs_dir[PATH_MAX];
    build_path(ctx, f2fs_dir, sizeof(f2fs_dir), "/sys/fs/f2fs");
    DIR *d = opendir(f2fs_dir);
    if (!d) {
        int e = errno;
        if (e != ENOENT) {
            ctx->idle_maint_gc_reset_fails++;
            log_msg(ctx, "idle_maint gc_urgent=0 opendir failed path=%s errno=%d", f2fs_dir, e);
        }
        return 0U;
    }
    uint32_t resets = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *name = de->d_name;
        if (!is_safe_idle_maint_name(name) ||
            strcmp(name, "features") == 0 ||
            strcmp(name, "tuning") == 0) {
            continue;
        }
        char gpath[PATH_MAX];
        int n = snprintf(gpath, sizeof(gpath), "%s/%s/gc_urgent", f2fs_dir, name);
        if (n <= 0 || (size_t)n >= sizeof(gpath)) {
            continue;
        }
        char cur[32];
        errno = 0;
        if (idle_maint_read_reg_text(gpath, cur, sizeof(cur)) < 0) {
            int re = errno;
            if (re != ENOENT && re != ELOOP) {
                ctx->idle_maint_gc_reset_fails++;
                log_msg(ctx, "idle_maint gc_urgent=0 read failed path=%s errno=%d", gpath, re);
            }
            continue;
        }
        if (strcmp(cur, "0") == 0) {
            continue;
        }
        if (ctx->dry_run) {
            continue;
        }
        int fd = open(gpath, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            int oe = errno;
            ctx->idle_maint_gc_reset_fails++;
            log_msg(ctx, "idle_maint gc_urgent=0 open failed path=%s errno=%d", gpath, oe);
            continue;
        }
        struct stat st;
        if (fstat(fd, &st) != 0) {
            int fe = errno;
            ctx->idle_maint_gc_reset_fails++;
            log_msg(ctx, "idle_maint gc_urgent=0 fstat failed path=%s errno=%d", gpath, fe);
        } else if (!S_ISREG(st.st_mode)) {
            ctx->idle_maint_gc_reset_fails++;
            log_msg(ctx, "idle_maint gc_urgent=0 non-regular path=%s", gpath);
        } else {
            ssize_t w = write(fd, "0\n", 2U);
            if (w == 2) {
                resets++;
                ctx->idle_maint_gc_resets++;
                ctx->sysfs_writes++;
            } else {
                int we = (w < 0) ? errno : EIO;
                ctx->idle_maint_gc_reset_fails++;
                log_msg(ctx, "idle_maint gc_urgent=0 write failed path=%s written=%zd errno=%d",
                        gpath, w, we);
            }
        }
        close(fd);
    }
    closedir(d);
    return resets;
}

typedef enum {
    IM_IPC_NONE = 0,
    IM_IPC_TRIGGER = 1,
    IM_IPC_RESET = 2
} im_ipc_op_t;

typedef struct {
    im_ipc_op_t op;
    uint64_t req_gen;
    uint64_t req_now_ms;
    uint64_t req_dwell_ms;
    int req_batt_mc;
    uint32_t msg_id;
    char sock_path[PATH_MAX];
    perf_idle_maint_hook_t hook;
    void *user;
    bool dry_run;
    bool has_sys_root;
} im_ipc_plan_t;

static uint32_t im_next_ctx_msg_id(perf_ctx_t *ctx)
{
    ctx->idle_maint_param_msg_id++;
    if (ctx->idle_maint_param_msg_id == 0U) {
        ctx->idle_maint_param_msg_id = 1U;
    }
    return ctx->idle_maint_param_msg_id;
}

static void im_fill_plan_common(perf_ctx_t *ctx, im_ipc_plan_t *plan,
                                im_ipc_op_t op, uint64_t now_ms)
{
    memset(plan, 0, sizeof(*plan));
    plan->op = op;
    plan->req_gen = ctx->idle_maint_gen;
    plan->req_now_ms = now_ms;
    plan->msg_id = im_next_ctx_msg_id(ctx);
    snprintf(plan->sock_path, sizeof(plan->sock_path), "%s", ctx->idle_maint_param_sock);
    plan->hook = ctx->idle_maint_hook;
    plan->user = ctx->idle_maint_user;
    plan->dry_run = ctx->dry_run;
    plan->has_sys_root = (ctx->sys_root[0] != '\0');
}

static int exec_idle_maint_ipc_unlocked(const im_ipc_plan_t *plan)
{
    if (!plan || plan->op == IM_IPC_NONE || plan->dry_run) {
        return 0;
    }
    bool trigger = (plan->op == IM_IPC_TRIGGER);
    const char *val = trigger ? "1" : "0";
    if (plan->hook != NULL) {
        return plan->hook(trigger, IDLE_MAINT_TRIGGER_PARAM, val, plan->user);
    }
    if (plan->has_sys_root && strcmp(plan->sock_path, DEFAULT_PARAMSERVICE_SOCK) == 0) {
        return -ENOENT;
    }
    return perf_paramservice_set_uds_id(plan->sock_path, IDLE_MAINT_TRIGGER_PARAM,
                                        val, plan->msg_id);
}

static bool sync_idle_maint_prepare(perf_ctx_t *ctx, uint64_t now_ms, im_ipc_plan_t *out_plan)
{
    memset(out_plan, 0, sizeof(*out_plan));
    if (!ctx) {
        return false;
    }
    /* Bound idle_maint_active lifetime so a run that finished hours ago is not miscounted
     * as an abort when the screen later wakes; also clear gc_urgent=0 on clean expiry so
     * unplugging or warming up after the window never leaves gc_urgent=2 latched. */
    bool window_expired = false;
    if (ctx->idle_maint_active &&
        ctx->idle_maint_active_since_ms > 0ULL &&
        now_ms >= ctx->idle_maint_active_since_ms &&
        (now_ms - ctx->idle_maint_active_since_ms) >= IDLE_MAINT_ACTIVE_WINDOW_MS) {
        uint32_t done_resets = force_f2fs_gc_urgent_zero(ctx);
        ctx->idle_maint_active = false;
        ctx->idle_maint_active_since_ms = 0ULL;
        window_expired = true;
        log_msg(ctx, "idle_maint active window expired (complete) -> gc_urgent=0 (resets=%u aborts=%" PRIu64 ")",
                done_resets, ctx->idle_maint_aborts);
    }

    bool screen_off = (!ctx->boot_guard_active && !ctx->screen_on && ctx->dsi_disabled);
    if (!screen_off) {
        bool woke_from_off = (!ctx->idle_maint_prev_screen_on &&
                              (ctx->screen_on || !ctx->dsi_disabled));
        bool in_recheck = (ctx->idle_maint_cancel_recheck_until_ms > 0ULL &&
                           now_ms <= ctx->idle_maint_cancel_recheck_until_ms);
        ctx->idle_maint_prev_screen_on = true;
        ctx->idle_maint_screen_off_since_ms = 0ULL;
        ctx->idle_maint_triggered_this_sleep = false;

        if (ctx->idle_maint_active || woke_from_off || in_recheck) {
            uint32_t resets = force_f2fs_gc_urgent_zero(ctx);
            if (ctx->idle_maint_active) {
                ctx->idle_maint_active = false;
                ctx->idle_maint_active_since_ms = 0ULL;
                ctx->idle_maint_gen++;
                ctx->idle_maint_aborts++;
                ctx->idle_maint_cancel_recheck_until_ms = now_ms + IDLE_MAINT_RECHECK_MS;
                im_fill_plan_common(ctx, out_plan, IM_IPC_RESET, now_ms);
                log_msg(ctx, "idle_maint aborted on screen wake -> gc_urgent=0 (resets=%u aborts=%" PRIu64 ")",
                        resets, ctx->idle_maint_aborts);
                return true;
            }
            if (woke_from_off && ctx->idle_maint_ipc_inflight) {
                ctx->idle_maint_gen++;
                ctx->idle_maint_cancel_recheck_until_ms = now_ms + IDLE_MAINT_RECHECK_MS;
            } else if (!in_recheck) {
                ctx->idle_maint_cancel_recheck_until_ms = 0ULL;
            }
            return window_expired || (resets > 0U);
        }
        ctx->idle_maint_cancel_recheck_until_ms = 0ULL;
        return window_expired;
    }

    ctx->idle_maint_prev_screen_on = false;
    if (ctx->idle_maint_screen_off_since_ms == 0ULL ||
        now_ms < ctx->idle_maint_screen_off_since_ms) {
        ctx->idle_maint_screen_off_since_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
        return window_expired;
    }

    uint32_t recheck_resets = 0U;
    bool in_recheck = (ctx->idle_maint_cancel_recheck_until_ms > 0ULL &&
                       now_ms <= ctx->idle_maint_cancel_recheck_until_ms);
    if (in_recheck) {
        recheck_resets = force_f2fs_gc_urgent_zero(ctx);
    } else if (ctx->idle_maint_cancel_recheck_until_ms > 0ULL) {
        ctx->idle_maint_cancel_recheck_until_ms = 0ULL;
    }

    if (!ctx->idle_maint_enabled) {
        return window_expired || (recheck_resets > 0U);
    }

    bool ext_online = false;
    bool bypass_active = false;
    int batt_mc = TEMP_INVALID_MC;
    bool power_ok = sample_idle_maint_power_ok(ctx, &ext_online, &bypass_active);
    bool temp_ok = sample_idle_maint_temp_ok(ctx, &batt_mc);

    if (ctx->idle_maint_active) {
        if (!power_ok || !temp_ok) {
            uint32_t resets = recheck_resets + force_f2fs_gc_urgent_zero(ctx);
            ctx->idle_maint_active = false;
            ctx->idle_maint_active_since_ms = 0ULL;
            ctx->idle_maint_gen++;
            ctx->idle_maint_aborts++;
            ctx->idle_maint_cancel_recheck_until_ms = now_ms + IDLE_MAINT_RECHECK_MS;
            im_fill_plan_common(ctx, out_plan, IM_IPC_RESET, now_ms);
            log_msg(ctx, "idle_maint aborted on gate drop (ext=%d bypass=%d temp_ok=%d batt_mc=%d resets=%u)",
                    ext_online ? 1 : 0, bypass_active ? 1 : 0, temp_ok ? 1 : 0, batt_mc, resets);
            return true;
        }
        return window_expired || (recheck_resets > 0U);
    }

    if (ctx->idle_maint_ipc_inflight || ctx->idle_maint_triggered_this_sleep) {
        return window_expired || (recheck_resets > 0U);
    }
    uint64_t dwell_ms = now_ms - ctx->idle_maint_screen_off_since_ms;
    if (dwell_ms < IDLE_MAINT_DWELL_MS) {
        return window_expired || (recheck_resets > 0U);
    }
    if (!power_ok || !temp_ok) {
        return window_expired || (recheck_resets > 0U);
    }
    if (ctx->idle_maint_last_trigger_ms > 0ULL &&
        now_ms >= ctx->idle_maint_last_trigger_ms &&
        (now_ms - ctx->idle_maint_last_trigger_ms) < IDLE_MAINT_COOLDOWN_MS) {
        return window_expired || (recheck_resets > 0U);
    }
    if (ctx->idle_maint_last_fail_ms > 0ULL &&
        now_ms >= ctx->idle_maint_last_fail_ms &&
        (now_ms - ctx->idle_maint_last_fail_ms) < IDLE_MAINT_RETRY_MS) {
        return window_expired || (recheck_resets > 0U);
    }

    ctx->idle_maint_ipc_inflight = true;
    im_fill_plan_common(ctx, out_plan, IM_IPC_TRIGGER, now_ms);
    out_plan->req_dwell_ms = dwell_ms;
    out_plan->req_batt_mc = batt_mc;
    return window_expired || (recheck_resets > 0U);
}

static bool sync_idle_maint_commit(perf_ctx_t *ctx, const im_ipc_plan_t *plan, int rc,
                                   im_ipc_plan_t *out_followup_reset)
{
    if (out_followup_reset) {
        memset(out_followup_reset, 0, sizeof(*out_followup_reset));
    }
    if (!ctx || !plan || plan->op == IM_IPC_NONE) {
        return false;
    }
    if (plan->op == IM_IPC_RESET) {
        if (rc != 0) {
            log_msg(ctx, "idle_maint reset param failed rc=%d", rc);
        }
        return false;
    }

    ctx->idle_maint_ipc_inflight = false;
    if (rc == 0) {
        bool screen_off = (!ctx->boot_guard_active && !ctx->screen_on && ctx->dsi_disabled);
        if (ctx->idle_maint_gen != plan->req_gen || !screen_off) {
            (void)force_f2fs_gc_urgent_zero(ctx);
            ctx->idle_maint_aborts++;
            uint64_t recheck_end = plan->req_now_ms + IDLE_MAINT_RECHECK_MS;
            if (recheck_end > ctx->idle_maint_cancel_recheck_until_ms) {
                ctx->idle_maint_cancel_recheck_until_ms = recheck_end;
            }
            if (out_followup_reset) {
                im_fill_plan_common(ctx, out_followup_reset, IM_IPC_RESET, plan->req_now_ms);
            }
            log_msg(ctx, "idle_maint trigger superseded during IPC -> sending reset (aborts=%" PRIu64 ")",
                    ctx->idle_maint_aborts);
            return true;
        }
        ctx->idle_maint_active = true;
        ctx->idle_maint_active_since_ms = (plan->req_now_ms > 0ULL) ? plan->req_now_ms : 1ULL;
        ctx->idle_maint_triggered_this_sleep = true;
        ctx->idle_maint_last_trigger_ms = (plan->req_now_ms > 0ULL) ? plan->req_now_ms : 1ULL;
        ctx->idle_maint_last_fail_ms = 0ULL;
        ctx->idle_maint_triggers++;
        log_msg(ctx, "idle_maint triggered (dwell_ms=%" PRIu64 " batt_mc=%d triggers=%" PRIu64 ")",
                plan->req_dwell_ms, plan->req_batt_mc, ctx->idle_maint_triggers);
        return true;
    }

    ctx->idle_maint_last_fail_ms = (plan->req_now_ms > 0ULL) ? plan->req_now_ms : 1ULL;
    ctx->idle_maint_fail_count++;
    log_msg(ctx, "idle_maint trigger failed rc=%d (fails=%" PRIu64 ")", rc, ctx->idle_maint_fail_count);
    return false;
}

static bool reload_perf_mode_if_needed(perf_ctx_t *ctx, bool force)
{
    if (!ctx || ctx->perf_mode_path[0] == '\0') {
        return false;
    }
    if (ctx->inotify_wd < 0) {
        init_perf_mode_watch(ctx);
    }
    bool drained_now = drain_perf_mode_inotify(ctx);
    bool inotify_dirty = ctx->pending_inotify_dirty || drained_now;
    ctx->pending_inotify_dirty = false;
    bool refresh_changed = reload_refresh_mode_if_needed(ctx, force, inotify_dirty);
    bool wifi_pol_changed = reload_wifi_ps_policy_if_needed(ctx, force, inotify_dirty);
    bool aux_changed = refresh_changed || wifi_pol_changed;

    struct stat st;
    if (stat(ctx->perf_mode_path, &st) != 0) {
        bool changed = aux_changed;
        if (ctx->perf_mode_present) {
            ctx->perf_mode_present = false;
            ctx->perf_mode_mtime_sec = 0;
            ctx->perf_mode_mtime_nsec = 0;
            ctx->perf_mode_size = 0;
            if (ctx->perf_mode != PERF_MODE_BALANCE) {
                ctx->perf_mode = PERF_MODE_BALANCE;
                ctx->perf_mode_reloads++;
                changed = true;
            }
        }
        return changed;
    }

    if (!force && !inotify_dirty && ctx->perf_mode_present &&
        st.st_mtim.tv_sec == ctx->perf_mode_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->perf_mode_mtime_nsec &&
        st.st_size == ctx->perf_mode_size) {
        return aux_changed;
    }

    ctx->perf_mode_present = true;
    ctx->perf_mode_mtime_sec = st.st_mtim.tv_sec;
    ctx->perf_mode_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->perf_mode_size = st.st_size;

    char buf[64] = {0};
    perf_mode_t parsed = PERF_MODE_BALANCE;
    if (read_text_file(ctx->perf_mode_path, buf, sizeof(buf)) > 0) {
        parsed = parse_perf_mode_token(buf);
    }
    if (parsed != ctx->perf_mode) {
        perf_mode_t prev = ctx->perf_mode;
        ctx->perf_mode = parsed;
        ctx->perf_mode_reloads++;
        log_msg(ctx, "perf_mode changed %s -> %s (screen=%d)",
                perf_mode_name(prev), perf_mode_name(parsed),
                ctx->screen_on ? 1 : 0);
        return true;
    }
    return aux_changed;
}

/* ---------- 3d. Opt4 Anti-Fight: DTPC-v1 thermd Decoupling, 64KB Heaps Prewarm, Boot 500mA Cleanup ---------- */

static void invalidate_freq_write_caches(perf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        ctx->clusters[i].last_written_max_khz = 0ULL;
    }
    for (size_t i = 0; i < ctx->devfreq_count && i < MAX_DEVFREQ_DEVS; i++) {
        ctx->devfreqs[i].last_written_max_hz = 0ULL;
    }
}

/* Check PID liveness strictly via /proc/<pid>/stat (O_NOFOLLOW).
 * Never calls kill(pid, 0), which checks CAP_KILL (capability=5) on cross-UID
 * targets such as dijun_xring_thermd (uid=system) from dijun_xring_perf_daemon
 * (uid=root) and emits SELinux { kill } AVCs on every poll tick.
 * When /proc/<pid> exists but SELinux denies dir:search / file:open (e.g.,
 * vendor_common.cil dontaudit on dijun_xring_thermd), open() fails with
 * EACCES/EPERM rather than ENOENT; treat that as alive so the timestamp
 * freshness check remains the authoritative hang/PID-reuse backstop. */
static bool proc_pid_stat_is_alive(const char *proc_root, pid_t pid)
{
    if (!proc_root || proc_root[0] == '\0' || pid <= 0) {
        return false;
    }
    char path[PATH_MAX];
    int pn = snprintf(path, sizeof(path), "%s/%d/stat", proc_root, (int)pid);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return false;
    }
    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return (errno == EPERM || errno == EACCES);
    }
    char buf[512];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    int saved_errno = (n < 0) ? errno : 0;
    close(fd);
    if (n <= 0) {
        return (n < 0 && (saved_errno == EPERM || saved_errno == EACCES));
    }
    buf[n] = '\0';
    const char *rparen = strrchr(buf, ')');
    if (!rparen || !rparen[1]) {
        return false;
    }
    const char *p = rparen + 1;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0' || *p == 'Z' || *p == 'X' || *p == 'x') {
        return false;
    }
    return true;
}

static bool thermd_pid_is_alive(const perf_ctx_t *ctx, pid_t pid)
{
    if (pid <= 0) {
        return false;
    }
    if (ctx && ctx->thermd_pid_alive_fn) {
        return ctx->thermd_pid_alive_fn(pid, ctx->thermd_pid_alive_user);
    }
    /* In synthetic sys_root tests without an injected PID probe, never query host PID table */
    if (ctx && ctx->sys_root[0] != '\0') {
        return true;
    }
    return proc_pid_stat_is_alive("/proc", pid);
}

static bool thermd_ceiling_is_fresh_active(const perf_ctx_t *ctx,
                                           pid_t pid,
                                           bool has_ts,
                                           uint64_t ts_ms,
                                           bool standby_yield,
                                           uint64_t now_ms)
{
    /* Strictly preserve #10B screen-off STANDBY_YIELD zero-heartbeat deep sleep */
    if (!ctx || !ctx->screen_on || ctx->aod_doze_active) {
        return true;
    }
    if (pid > 0 && !thermd_pid_is_alive(ctx, pid)) {
        return false;
    }
    if (has_ts && ts_ms > 0ULL && now_ms > ts_ms) {
        /* Grant brief post-wake grace for thermd to exit STANDBY_YIELD and refresh */
        if (ctx->last_screen_wake_ms > 0ULL && now_ms >= ctx->last_screen_wake_ms &&
            (now_ms - ctx->last_screen_wake_ms) < THERMD_WAKE_GRACE_MS) {
            return true;
        }
        if ((now_ms - ts_ms) > THERMD_CEILING_STALE_MS) {
            return false;
        }
    }
    (void)standby_yield;
    return true;
}

static void clear_thermd_ceiling_state(perf_ctx_t *ctx)
{
    ctx->thermd_online = false;
    for (size_t i = 0; i < MAX_CLUSTERS; i++) ctx->thermd_cpu_ceiling_khz[i] = 0ULL;
    ctx->thermd_gpu_ceiling_hz = 0ULL;
    ctx->thermd_ddr_ceiling_hz = 0ULL;
    ctx->thermd_npu_ceiling_hz = 0ULL;
    ctx->thermd_overall_level = 0;
    ctx->thermd_skin_level = 0;
    ctx->thermd_cpu_level = 0;
    ctx->thermd_gpu_level = 0;
    ctx->thermd_ddr_level = 0;
    ctx->thermd_skin_temp_mc = TEMP_INVALID_MC;
}

static bool reload_thermd_ceiling_ex(perf_ctx_t *ctx, bool force, uint64_t now_ms)
{
    if (!ctx || ctx->thermd_ceiling_path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (stat(ctx->thermd_ceiling_path, &st) != 0) {
        ctx->thermd_ceiling_loaded_once = false;
        ctx->thermd_pid = 0;
        ctx->thermd_ceiling_ts_ms = 0ULL;
        ctx->thermd_ceiling_has_ts = false;
        ctx->thermd_standby_yield = false;
        if (ctx->thermd_online) {
            clear_thermd_ceiling_state(ctx);
            invalidate_freq_write_caches(ctx);
            return true;
        }
        return false;
    }
    if (!force && ctx->thermd_ceiling_loaded_once &&
        st.st_mtim.tv_sec == ctx->thermd_ceiling_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->thermd_ceiling_mtime_nsec &&
        st.st_size == ctx->thermd_ceiling_size) {
        /* Even on unchanged file, verify active screen-on PID & timestamp freshness */
        if (ctx->thermd_online &&
            !thermd_ceiling_is_fresh_active(ctx, ctx->thermd_pid,
                                            ctx->thermd_ceiling_has_ts,
                                            ctx->thermd_ceiling_ts_ms,
                                            ctx->thermd_standby_yield,
                                            now_ms)) {
            clear_thermd_ceiling_state(ctx);
            invalidate_freq_write_caches(ctx);
            return true;
        }
        return false;
    }

    char buf[2048] = {0};
    if (read_text_file(ctx->thermd_ceiling_path, buf, sizeof(buf)) <= 0) {
        /* Transient read error while file exists: preserve prior state and retry next cycle */
        ctx->thermd_ceiling_mtime_sec = 0;
        ctx->thermd_ceiling_mtime_nsec = 0;
        ctx->thermd_ceiling_size = 0;
        ctx->thermd_ceiling_loaded_once = false;
        return false;
    }
    ctx->thermd_ceiling_mtime_sec = st.st_mtim.tv_sec;
    ctx->thermd_ceiling_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->thermd_ceiling_size = st.st_size;
    ctx->thermd_ceiling_loaded_once = true;

    bool alive = false;
    pid_t pid_v = 0;
    uint64_t ts_v = 0ULL;
    bool has_ts_v = false;
    bool sb_yield_v = false;
    uint64_t c[MAX_CLUSTERS] = {0, 0, 0, 0};
    uint64_t gpu_c = 0, ddr_c = 0, npu_c = 0;
    int ov_lvl = 0, sk_lvl = 0, cp_lvl = 0, gp_lvl = 0, dd_lvl = 0;
    int sk_mc = TEMP_INVALID_MC;
    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '\0' || *line == '#') continue;
        char *cr = strchr(line, '\r');
        if (cr) *cr = '\0';
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *ke = eq;
        while (ke > line && (ke[-1] == ' ' || ke[-1] == '\t')) *--ke = '\0';
        const char *k = line;
        char *v = eq + 1;
        while (*v == ' ' || *v == '\t') v++;
        size_t vlen = strlen(v);
        while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) v[--vlen] = '\0';
        if (strcmp(k, "thermd_alive") == 0) {
            alive = (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
        } else if (strcmp(k, "thermd_pid") == 0) {
            long pv = strtol(v, NULL, 10);
            if (pv > 0L) pid_v = (pid_t)pv;
        } else if (strcmp(k, "timestamp_ms") == 0) {
            ts_v = (uint64_t)strtoull(v, NULL, 10);
            has_ts_v = true;
        } else if (strcmp(k, "owner_mode") == 0) {
            sb_yield_v = (strcmp(v, "STANDBY_YIELD") == 0);
        } else if (strcmp(k, "cpu0_ceiling_khz") == 0 || strcmp(k, "policy0_ceiling_khz") == 0) {
            c[0] = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "cpu2_ceiling_khz") == 0 || strcmp(k, "policy2_ceiling_khz") == 0) {
            c[1] = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "cpu4_ceiling_khz") == 0 || strcmp(k, "policy4_ceiling_khz") == 0) {
            c[2] = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "cpu8_ceiling_khz") == 0 || strcmp(k, "policy8_ceiling_khz") == 0) {
            c[3] = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "gpu_ceiling_hz") == 0) {
            gpu_c = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "ddr_ceiling_hz") == 0) {
            ddr_c = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "npu_ceiling_hz") == 0) {
            npu_c = (uint64_t)strtoull(v, NULL, 10);
        } else if (strcmp(k, "overall_level") == 0) {
            ov_lvl = atoi(v);
        } else if (strcmp(k, "skin_level") == 0) {
            sk_lvl = atoi(v);
        } else if (strcmp(k, "cpu_level") == 0) {
            cp_lvl = atoi(v);
        } else if (strcmp(k, "gpu_level") == 0) {
            gp_lvl = atoi(v);
        } else if (strcmp(k, "ddr_level") == 0) {
            dd_lvl = atoi(v);
        } else if (strcmp(k, "skin_temp_mc") == 0) {
            sk_mc = atoi(v);
        }
    }

    ctx->thermd_pid = pid_v;
    ctx->thermd_ceiling_ts_ms = ts_v;
    ctx->thermd_ceiling_has_ts = has_ts_v;
    ctx->thermd_standby_yield = sb_yield_v;
    if (alive && !thermd_ceiling_is_fresh_active(ctx, pid_v, has_ts_v, ts_v, sb_yield_v, now_ms)) {
        alive = false;
    }

    bool prev_online = ctx->thermd_online;
    uint64_t prev_cpu[MAX_CLUSTERS];
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        prev_cpu[i] = ctx->thermd_cpu_ceiling_khz[i];
    }
    uint64_t prev_gpu = ctx->thermd_gpu_ceiling_hz;
    uint64_t prev_ddr = ctx->thermd_ddr_ceiling_hz;
    int prev_ov = ctx->thermd_overall_level;
    int prev_sk = ctx->thermd_skin_level;

    ctx->thermd_online = alive;
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        ctx->thermd_cpu_ceiling_khz[i] = alive ? c[i] : 0ULL;
    }
    ctx->thermd_gpu_ceiling_hz = alive ? gpu_c : 0ULL;
    ctx->thermd_ddr_ceiling_hz = alive ? ddr_c : 0ULL;
    ctx->thermd_npu_ceiling_hz = alive ? npu_c : 0ULL;
    ctx->thermd_overall_level = alive ? ov_lvl : 0;
    ctx->thermd_skin_level = alive ? sk_lvl : 0;
    ctx->thermd_cpu_level = alive ? cp_lvl : 0;
    ctx->thermd_gpu_level = alive ? gp_lvl : 0;
    ctx->thermd_ddr_level = alive ? dd_lvl : 0;
    ctx->thermd_skin_temp_mc = alive ? sk_mc : TEMP_INVALID_MC;
    ctx->thermd_ceiling_reloads++;

    bool eff_changed = (ctx->thermd_online != prev_online) ||
                       (ctx->thermd_gpu_ceiling_hz != prev_gpu) ||
                       (ctx->thermd_ddr_ceiling_hz != prev_ddr) ||
                       (ctx->thermd_overall_level != prev_ov) ||
                       (ctx->thermd_skin_level != prev_sk);
    bool ceiling_lifted = (prev_online && !ctx->thermd_online) ||
                          (prev_gpu > 0ULL && (ctx->thermd_gpu_ceiling_hz == 0ULL || ctx->thermd_gpu_ceiling_hz > prev_gpu)) ||
                          (prev_ddr > 0ULL && (ctx->thermd_ddr_ceiling_hz == 0ULL || ctx->thermd_ddr_ceiling_hz > prev_ddr));
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        if (ctx->thermd_cpu_ceiling_khz[i] != prev_cpu[i]) {
            eff_changed = true;
        }
        if (prev_cpu[i] > 0ULL &&
            (ctx->thermd_cpu_ceiling_khz[i] == 0ULL || ctx->thermd_cpu_ceiling_khz[i] > prev_cpu[i])) {
            ceiling_lifted = true;
        }
    }
    if (ceiling_lifted) {
        invalidate_freq_write_caches(ctx);
    }
    return eff_changed;
}

static bool reload_thermd_ceiling_if_needed(perf_ctx_t *ctx, bool force)
{
    return reload_thermd_ceiling_ex(ctx, force, ctx ? ctx->perf_hb_mono_ms : 0ULL);
}

static void prewarm_xring_heaps_64k(perf_ctx_t *ctx)
{
    if (!ctx || ctx->heaps_64k_prewarmed) {
        return;
    }
    static const struct {
        const char *rel;
        const char *val;
    } k_heap_params[] = {
        { "/sys/module/xr_heaps/parameters/system_pool_resv_pages",   "16384" },
        { "/sys/module/xr_heaps/parameters/system_pool_fill_mark",    "104857600" },
        { "/sys/module/xr_heaps/parameters/system_pool_low_mark",     "41943040" },
        { "/sys/module/xring_heaps/parameters/system_pool_resv_pages","16384" },
        { "/sys/module/xring_heaps/parameters/system_pool_fill_mark", "104857600" },
        { "/sys/module/xring_heaps/parameters/system_pool_low_mark",  "41943040" },
    };
    uint64_t writes = 0;
    for (size_t i = 0; i < sizeof(k_heap_params) / sizeof(k_heap_params[0]); i++) {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), k_heap_params[i].rel);
        if (access(p, F_OK) == 0) {
            if (write_sysfs_str(ctx, p, k_heap_params[i].val) == 0) {
                writes++;
            }
        }
    }

    /* Live device only: allocate and release 4 x 64KB (order 4) dmabufs to warm xr_dmabuf_pagepool */
    if (!ctx->dry_run && ctx->sys_root[0] == '\0') {
        int hfd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
        if (hfd >= 0) {
            int fds[DMA_HEAP_64K_SLOTS];
            size_t got = 0;
            for (size_t i = 0; i < DMA_HEAP_64K_SLOTS; i++) {
                struct dijun_dma_heap_alloc_data ad;
                memset(&ad, 0, sizeof(ad));
                ad.len = DMA_HEAP_64K_BYTES;
                ad.fd_flags = O_RDWR | O_CLOEXEC;
                if (ioctl(hfd, DIJUN_DMA_HEAP_IOCTL_ALLOC, &ad) == 0 && (int)ad.fd >= 0) {
                    fds[got++] = (int)ad.fd;
                }
            }
            for (size_t i = 0; i < got; i++) {
                close(fds[i]);
            }
            close(hfd);
            if (got > 0) {
                writes += (uint64_t)got;
            }
        }
    }
    ctx->heaps_64k_param_writes += writes;
    if (writes > 0 || ctx->dry_run) {
        ctx->heaps_64k_prewarmed = true;
    }
}

static void cleanup_boot_500ma_limit_once(perf_ctx_t *ctx)
{
    if (!ctx || ctx->boot_500ma_cleared) {
        return;
    }
    char lock_p[PATH_MAX];
    build_path(ctx, lock_p, sizeof(lock_p), DEFAULT_SAFE500_LOCK_PATH);
    if (access(lock_p, F_OK) == 0) {
        /* Respect active escape-hatch safe500 safety fuse */
        ctx->boot_500ma_cleared = true;
        return;
    }

    /* Safety guard: abort cleanup if battery >= 42.0C (420 tenths-C or 42000 mC) */
    char bt_p[PATH_MAX];
    int64_t bt_val = 0;
    build_path(ctx, bt_p, sizeof(bt_p), "/sys/class/power_supply/battery/temp");
    if (read_i64_file(bt_p, &bt_val)) {
        int64_t bt_mc = (bt_val > 0 && bt_val < 1000) ? (bt_val * 100) : bt_val;
        if (bt_mc >= 42000) {
            return;
        }
    }

    uint64_t cleared = 0;
    char p[PATH_MAX], cur[128];

    build_path(ctx, p, sizeof(p), "/sys/class/xm_power/charger/charge_interface/iin_limit");
    if (read_text_file(p, cur, sizeof(cur)) > 0 &&
        ((strstr(cur, "charge_guard") != NULL && strstr(cur, "500") != NULL) ||
         strcmp(cur, "500") == 0 || strcmp(cur, "500000") == 0)) {
        if (write_sysfs_str(ctx, p, "charge_guard buck 4500\n") == 0) cleared++;
    }

    build_path(ctx, p, sizeof(p), "/sys/class/xm_power/charger/charge_interface/ichg_limit");
    if (read_text_file(p, cur, sizeof(cur)) > 0 &&
        ((strstr(cur, "charge_guard") != NULL && strstr(cur, "500") != NULL) ||
         strcmp(cur, "500") == 0 || strcmp(cur, "500000") == 0)) {
        if (write_sysfs_str(ctx, p, "charge_guard buck 18000\n") == 0) cleared++;
    }

    build_path(ctx, p, sizeof(p), "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr");
    if (read_text_file(p, cur, sizeof(cur)) > 0 && strcmp(cur, "500000") == 0) {
        if (write_sysfs_str(ctx, p, "18000000\n") == 0) cleared++;
    }

    build_path(ctx, p, sizeof(p), "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit");
    if (read_text_file(p, cur, sizeof(cur)) > 0 && strcmp(cur, "15") == 0) {
        if (write_sysfs_str(ctx, p, "0\n") == 0) cleared++;
    }

    ctx->boot_500ma_clear_writes += cleared;
    ctx->boot_500ma_cleared = true;
}

/* ---------- 4. Coordinated 4-Cluster CPU + Devfreq + Cgroup Actuation ---------- */

/* Wave G1-FIX NEW-Q: Stepped OPP ceiling ramp helper for smooth non-EMERG thermal wall
 * entry & recovery (never used on THERM_EMERG, STANDBY, or AOD_DOZE). */
static uint64_t step_thermal_ceiling_opp(uint64_t cur, uint64_t tgt,
                                         const uint64_t *opps, size_t opp_count,
                                         unsigned max_steps,
                                         uint64_t *steps_counter,
                                         bool *still_ramping_out)
{
    if (cur == 0ULL || tgt == 0ULL || cur == tgt || !opps || opp_count < 2U || max_steps == 0U) {
        return tgt;
    }
    size_t cur_idx = 0U;
    size_t tgt_idx = 0U;
    uint64_t best_cur_diff = UINT64_MAX;
    uint64_t best_tgt_diff = UINT64_MAX;
    for (size_t i = 0U; i < opp_count; i++) {
        uint64_t dc = (opps[i] >= cur) ? (opps[i] - cur) : (cur - opps[i]);
        uint64_t dt = (opps[i] >= tgt) ? (opps[i] - tgt) : (tgt - opps[i]);
        if (dc < best_cur_diff) {
            best_cur_diff = dc;
            cur_idx = i;
        }
        if (dt < best_tgt_diff) {
            best_tgt_diff = dt;
            tgt_idx = i;
        }
    }
    if (cur_idx == tgt_idx) {
        return tgt;
    }
    size_t dist = (tgt_idx > cur_idx) ? (tgt_idx - cur_idx) : (cur_idx - tgt_idx);
    if (dist <= (size_t)max_steps) {
        if (steps_counter) (*steps_counter)++;
        return tgt;
    }
    size_t next_idx = (tgt_idx > cur_idx) ? (cur_idx + (size_t)max_steps)
                                          : (cur_idx - (size_t)max_steps);
    if (steps_counter) (*steps_counter)++;
    if (still_ramping_out) *still_ramping_out = true;
    return opps[next_idx];
}

static bool parse_optin_bool_token(const char *raw, bool *out_val)
{
    if (!raw || !out_val) {
        return false;
    }
    while (*raw && isspace((unsigned char)*raw)) {
        raw++;
    }
    if (*raw == '\0' || *raw == '#') {
        return false;
    }
    if (strncmp(raw, "thermal_aware_opt_in=", 21U) == 0) {
        raw += 21U;
    } else if (strncmp(raw, "enable=", 7U) == 0) {
        raw += 7U;
    }
    char tok[16];
    size_t n = 0U;
    while (raw[n] && !isspace((unsigned char)raw[n]) && n + 1U < sizeof(tok)) {
        tok[n] = (char)tolower((unsigned char)raw[n]);
        n++;
    }
    tok[n] = '\0';
    if (strcmp(tok, "1") == 0 || strcmp(tok, "true") == 0 ||
        strcmp(tok, "on") == 0 || strcmp(tok, "yes") == 0 || strcmp(tok, "enable") == 0) {
        *out_val = true;
        return true;
    }
    if (strcmp(tok, "0") == 0 || strcmp(tok, "false") == 0 ||
        strcmp(tok, "off") == 0 || strcmp(tok, "no") == 0 || strcmp(tok, "disable") == 0) {
        *out_val = false;
        return true;
    }
    return false;
}

static bool reload_thermal_aware_optin_if_needed(perf_ctx_t *ctx, bool force)
{
    if (!ctx || ctx->thermal_aware_optin_path[0] == '\0' || ctx->thermal_aware_optin_api_override) {
        return false;
    }
    struct stat st;
    if (stat(ctx->thermal_aware_optin_path, &st) != 0) {
        bool was_present = ctx->thermal_aware_optin_present;
        ctx->thermal_aware_optin_present = false;
        ctx->thermal_aware_optin_mtime_sec = 0;
        ctx->thermal_aware_optin_mtime_nsec = 0;
        ctx->thermal_aware_optin_size = 0;
        bool want = ctx->thermal_aware_optin_env_default;
        bool prev = ctx->thermal_aware_opt_in;
        if (was_present || force || prev != want) {
            ctx->thermal_aware_opt_in = want;
            return (prev != want);
        }
        return false;
    }
    if (!force && ctx->thermal_aware_optin_present &&
        st.st_mtim.tv_sec == ctx->thermal_aware_optin_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->thermal_aware_optin_mtime_nsec &&
        st.st_size == ctx->thermal_aware_optin_size) {
        return false;
    }
    char buf[256] = {0};
    if (read_text_file(ctx->thermal_aware_optin_path, buf, sizeof(buf)) < 0) {
        return false;
    }
    ctx->thermal_aware_optin_present = true;
    ctx->thermal_aware_optin_mtime_sec = st.st_mtim.tv_sec;
    ctx->thermal_aware_optin_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->thermal_aware_optin_size = st.st_size;
    ctx->thermal_aware_optin_reloads++;

    bool parsed = ctx->thermal_aware_optin_env_default;
    char *saveptr = NULL;
    for (char *ln = strtok_r(buf, "\n", &saveptr); ln != NULL; ln = strtok_r(NULL, "\n", &saveptr)) {
        bool v = false;
        if (parse_optin_bool_token(ln, &v)) {
            parsed = v;
            break;
        }
    }
    bool changed = (ctx->thermal_aware_opt_in != parsed);
    ctx->thermal_aware_opt_in = parsed;
    return changed;
}

static void apply_cluster_bounds(perf_ctx_t *ctx, size_t idx, uint64_t req_min_khz, uint64_t req_max_khz)
{
    if (idx >= MAX_CLUSTERS || !ctx->clusters[idx].present) {
        return;
    }
    if (ctx->socperf_apply_overlay && ctx->socperf_target_valid && ctx->socperf_target.active) {
        uint64_t sp_min = ctx->socperf_target.cpu_min_khz[idx];
        if (sp_min > req_min_khz) {
            req_min_khz = sp_min;
        }
    }
    cpu_cluster_t *c = &ctx->clusters[idx];
    uint64_t hard_cap_khz = 0ULL;
    if (!ctx->cooler_clip_active && ctx->ztt_cpu_ceil_khz[idx] > 0ULL) {
        hard_cap_khz = ctx->ztt_cpu_ceil_khz[idx];
    }
    if (ctx->thermd_online && ctx->thermd_cpu_ceiling_khz[idx] > 0ULL) {
        if (hard_cap_khz == 0ULL || ctx->thermd_cpu_ceiling_khz[idx] < hard_cap_khz) {
            hard_cap_khz = ctx->thermd_cpu_ceiling_khz[idx];
        }
    }
    if (hard_cap_khz > 0ULL && hard_cap_khz < req_max_khz) {
        req_max_khz = hard_cap_khz;
    }
    uint64_t hard_cap_opp_khz = 0ULL;
    if (hard_cap_khz > 0ULL) {
        hard_cap_opp_khz = snap_to_opp_floor(c->opp_khz, c->opp_count, hard_cap_khz,
                                             c->cpuinfo_min_khz, c->cpuinfo_max_khz);
        if (c->opp_count == 0 && hard_cap_opp_khz > hard_cap_khz) {
            hard_cap_opp_khz = hard_cap_khz;
        }
    }
    uint64_t tgt_min = snap_to_opp(c->opp_khz, c->opp_count, req_min_khz,
                                   c->cpuinfo_min_khz, c->cpuinfo_max_khz);
    bool floor_max = (hard_cap_khz > 0ULL) ||
                     (ctx->fas_dvfs_decision_valid && ctx->fas_dvfs_decision.active);
    uint64_t tgt_max = floor_max
                           ? snap_to_opp_floor(c->opp_khz, c->opp_count, req_max_khz,
                                               c->cpuinfo_min_khz, c->cpuinfo_max_khz)
                           : snap_to_opp(c->opp_khz, c->opp_count, req_max_khz,
                                         c->cpuinfo_min_khz, c->cpuinfo_max_khz);
    if (hard_cap_opp_khz > 0ULL && tgt_max > hard_cap_opp_khz) {
        tgt_max = hard_cap_opp_khz;
    }
    if (ctx->therm_ramp_active_now && ctx->therm < THERM_EMERG &&
        c->last_written_max_khz > 0ULL && idx >= 2U && c->opp_count >= 2U) {
        uint64_t desired_tgt_max = tgt_max;
        if (ctx->therm_ramp_step_allowed) {
            unsigned rstep = ctx->thermal_aware_opt_in ? THERM_RAMP_STEP_OPTIN : THERM_RAMP_STEP_DEFAULT;
            uint64_t steps_before = ctx->therm_ramp_steps;
            bool dummy_pending = false;
            tgt_max = step_thermal_ceiling_opp(c->last_written_max_khz, desired_tgt_max,
                                               c->opp_khz, c->opp_count, rstep,
                                               &ctx->therm_ramp_steps, &dummy_pending);
            if (ctx->therm_ramp_steps > steps_before) {
                ctx->therm_ramp_stepped_now = true;
            }
        } else if (desired_tgt_max != c->last_written_max_khz) {
            /* Hold ramped ceiling between 1s ramp ticks (50ms frame updates cannot rush ramp) */
            tgt_max = c->last_written_max_khz;
        }
        /* Hard invariant (P0-3): ramp/hold may NEVER exceed active thermd/ztt hard ceiling */
        if (hard_cap_opp_khz > 0ULL && tgt_max > hard_cap_opp_khz) {
            tgt_max = hard_cap_opp_khz;
        }
        if (tgt_max != desired_tgt_max) {
            ctx->therm_ramp_pending = true;
        }
    }
    if (hard_cap_opp_khz > 0ULL && tgt_max > hard_cap_opp_khz) {
        tgt_max = hard_cap_opp_khz;
    }
    if (tgt_min < c->cpuinfo_min_khz) tgt_min = c->cpuinfo_min_khz;
    if (tgt_max > c->cpuinfo_max_khz) tgt_max = c->cpuinfo_max_khz;
    if (tgt_min > tgt_max) tgt_min = tgt_max;

    if (c->last_written_min_khz == tgt_min && c->last_written_max_khz == tgt_max) {
        ctx->sysfs_dedup_hits++;
        return;
    }

    char p_min[PATH_MAX], p_max[PATH_MAX];
    snprintf(p_min, sizeof(p_min), "%s/scaling_min_freq", c->dir_path);
    snprintf(p_max, sizeof(p_max), "%s/scaling_max_freq", c->dir_path);

    /* Safe ordering: raise max before raising min; lower min before lowering max */
    if (tgt_max >= c->last_written_max_khz) {
        if (c->last_written_max_khz != tgt_max) {
            if (write_sysfs_u64(ctx, p_max, tgt_max) == 0) c->last_written_max_khz = tgt_max;
        }
        if (c->last_written_min_khz != tgt_min) {
            if (write_sysfs_u64(ctx, p_min, tgt_min) == 0) c->last_written_min_khz = tgt_min;
        }
    } else {
        if (c->last_written_min_khz != tgt_min) {
            if (write_sysfs_u64(ctx, p_min, tgt_min) == 0) c->last_written_min_khz = tgt_min;
        }
        if (c->last_written_max_khz != tgt_max) {
            if (write_sysfs_u64(ctx, p_max, tgt_max) == 0) c->last_written_max_khz = tgt_max;
        }
    }
}

static void apply_devfreq_pct(perf_ctx_t *ctx, devfreq_node_t *df, unsigned min_pct, unsigned max_pct)
{
    if (!df || !df->present) {
        return;
    }
    if (ctx->socperf_apply_overlay && ctx->socperf_target_valid && ctx->socperf_target.active &&
        df->kind == DEVFREQ_KIND_L3 && ctx->socperf_target.l3_min_pct > min_pct) {
        min_pct = ctx->socperf_target.l3_min_pct;
    }
    uint64_t tgt_min = pick_opp_percent(df->opp_hz, df->opp_count, min_pct,
                                        df->hw_min_hz, df->hw_max_hz);
    uint64_t tgt_max = pick_opp_percent(df->opp_hz, df->opp_count, max_pct,
                                        df->hw_min_hz, df->hw_max_hz);
    if (ctx->socperf_apply_overlay && ctx->socperf_target_valid && ctx->socperf_target.active) {
        uint64_t sp_hz = 0ULL;
        if (df->kind == DEVFREQ_KIND_GPU) {
            sp_hz = ctx->socperf_target.gpu_min_hz;
        } else if (df->kind == DEVFREQ_KIND_DDR) {
            sp_hz = ctx->socperf_target.ddr_min_hz;
        }
        if (sp_hz > tgt_min) {
            tgt_min = snap_to_opp(df->opp_hz, df->opp_count, sp_hz, df->hw_min_hz, df->hw_max_hz);
        }
    }
    uint64_t hard_cap_hz = 0ULL;
    if (!ctx->cooler_clip_active && df->kind == DEVFREQ_KIND_GPU &&
        ctx->ztt_gpu_ceil_hz > 0ULL) {
        hard_cap_hz = snap_legal_xring_gpu_opp_hz(ctx->ztt_gpu_ceil_hz, true);
    }
    if (ctx->thermd_online) {
        uint64_t cap_hz = 0ULL;
        if (df->kind == DEVFREQ_KIND_GPU) cap_hz = ctx->thermd_gpu_ceiling_hz;
        else if (df->kind == DEVFREQ_KIND_DDR) cap_hz = ctx->thermd_ddr_ceiling_hz;
        if (cap_hz > 0ULL) {
            uint64_t snapped_cap = snap_to_opp(df->opp_hz, df->opp_count, cap_hz,
                                               df->hw_min_hz, df->hw_max_hz);
            if (snapped_cap > cap_hz && df->opp_count > 0) {
                /* Floor-snap so effective max never exceeds thermd thermal ceiling */
                uint64_t best = df->opp_hz[0];
                for (size_t j = 0; j < df->opp_count; j++) {
                    if (df->opp_hz[j] <= cap_hz) best = df->opp_hz[j];
                }
                snapped_cap = best;
            }
            if (df->kind == DEVFREQ_KIND_GPU && !is_legal_xring_gpu_opp_hz(snapped_cap)) {
                snapped_cap = snap_legal_xring_gpu_opp_hz(snapped_cap, true);
            }
            if (hard_cap_hz == 0ULL || snapped_cap < hard_cap_hz) {
                hard_cap_hz = snapped_cap;
            }
        }
    }
    if (hard_cap_hz > 0ULL && hard_cap_hz < tgt_max) {
        tgt_max = hard_cap_hz;
    }
    if (df->kind == DEVFREQ_KIND_GPU) {
        if (!is_legal_xring_gpu_opp_hz(tgt_max)) {
            tgt_max = snap_legal_xring_gpu_opp_hz(tgt_max, true);
        }
        if (ctx->therm_ramp_active_now && ctx->therm < THERM_EMERG &&
            df->last_written_max_hz > 0ULL && df->opp_count >= 2U) {
            uint64_t desired_tgt_max = tgt_max;
            if (ctx->therm_ramp_step_allowed) {
                unsigned rstep = ctx->thermal_aware_opt_in ? THERM_RAMP_STEP_OPTIN : THERM_RAMP_STEP_DEFAULT;
                uint64_t steps_before = ctx->therm_ramp_steps;
                bool dummy_pending = false;
                tgt_max = step_thermal_ceiling_opp(df->last_written_max_hz, desired_tgt_max,
                                                   df->opp_hz, df->opp_count, rstep,
                                                   &ctx->therm_ramp_steps, &dummy_pending);
                if (ctx->therm_ramp_steps > steps_before) {
                    ctx->therm_ramp_stepped_now = true;
                }
            } else if (desired_tgt_max != df->last_written_max_hz) {
                /* Hold ramped GPU ceiling between 1s ramp ticks (50ms frames cannot rush ramp) */
                tgt_max = df->last_written_max_hz;
            }
            /* Hard invariant (P0-3): ramp/hold may NEVER exceed active thermd/ztt hard ceiling */
            if (hard_cap_hz > 0ULL && tgt_max > hard_cap_hz) {
                tgt_max = hard_cap_hz;
            }
            if (!is_legal_xring_gpu_opp_hz(tgt_max)) {
                tgt_max = snap_legal_xring_gpu_opp_hz(tgt_max, true);
            }
            if (tgt_max != desired_tgt_max) {
                ctx->therm_ramp_pending = true;
            }
        }
        if (hard_cap_hz > 0ULL && tgt_max > hard_cap_hz) {
            tgt_max = hard_cap_hz;
        }
        if (!is_legal_xring_gpu_opp_hz(tgt_min)) {
            tgt_min = snap_legal_xring_gpu_opp_hz(tgt_min, false);
        }
        if (!is_legal_xring_gpu_opp_hz(tgt_max)) {
            tgt_max = snap_legal_xring_gpu_opp_hz(tgt_max, true);
        }
    }
    if (tgt_min > tgt_max) {
        tgt_min = tgt_max;
    }
    if (df->last_written_min_hz == tgt_min && df->last_written_max_hz == tgt_max) {
        ctx->sysfs_dedup_hits++;
        return;
    }

    char p_min[PATH_MAX], p_max[PATH_MAX];
    snprintf(p_min, sizeof(p_min), "%s/min_freq", df->dir_path);
    snprintf(p_max, sizeof(p_max), "%s/max_freq", df->dir_path);

    if (tgt_max >= df->last_written_max_hz) {
        if (df->last_written_max_hz != tgt_max) {
            if (write_sysfs_u64(ctx, p_max, tgt_max) == 0) df->last_written_max_hz = tgt_max;
        }
        if (df->last_written_min_hz != tgt_min) {
            if (write_sysfs_u64(ctx, p_min, tgt_min) == 0) df->last_written_min_hz = tgt_min;
        }
    } else {
        if (df->last_written_min_hz != tgt_min) {
            if (write_sysfs_u64(ctx, p_min, tgt_min) == 0) df->last_written_min_hz = tgt_min;
        }
        if (df->last_written_max_hz != tgt_max) {
            if (write_sysfs_u64(ctx, p_max, tgt_max) == 0) df->last_written_max_hz = tgt_max;
        }
    }
}

static void write_cpuset_cpus_dedup(perf_ctx_t *ctx, const char *grp, const char *cpus,
                                    char *cache_buf, size_t cache_cap)
{
    if (!ctx->cpuset_ready) {
        return;
    }
    if (strcmp(cache_buf, cpus) == 0) {
        ctx->sysfs_dedup_hits++;
        return;
    }
    char p1[PATH_MAX], p2[PATH_MAX];
    snprintf(p1, sizeof(p1), "%s/%s/cpus", ctx->cpuset_root, grp);
    snprintf(p2, sizeof(p2), "%s/%s/cpuset.cpus", ctx->cpuset_root, grp);
    if (write_sysfs_str(ctx, p1, cpus) == 0 || write_sysfs_str(ctx, p2, cpus) == 0) {
        snprintf(cache_buf, cache_cap, "%s", cpus);
    }
}

static void write_uclamp_dedup(perf_ctx_t *ctx, const char *grp, const char *leaf,
                               int val, int *cache_slot)
{
    if (!ctx->uclamp_ready) {
        return;
    }
    if (ctx->socperf_apply_overlay && ctx->socperf_target_valid && ctx->socperf_target.active &&
        strcmp(leaf, "cpu.uclamp.min") == 0) {
        if (strcmp(grp, "top-app") == 0 && ctx->socperf_target.top_uclamp_min > val) {
            val = ctx->socperf_target.top_uclamp_min;
        } else if (strcmp(grp, "foreground") == 0 && ctx->socperf_target.fg_uclamp_min > val) {
            val = ctx->socperf_target.fg_uclamp_min;
        }
        if (val > 100) {
            val = 100;
        }
    }
    if (*cache_slot == val) {
        ctx->sysfs_dedup_hits++;
        return;
    }
    char p[PATH_MAX], s[16];
    snprintf(p, sizeof(p), "%s/%s/%s", ctx->cpuctl_root, grp, leaf);
    if (val >= 100) {
        snprintf(s, sizeof(s), "max");
    } else {
        snprintf(s, sizeof(s), "%d", val);
    }
    if (write_sysfs_str(ctx, p, s) == 0) {
        *cache_slot = val;
    }
}

static void apply_walt_xres_gpu_policy(perf_ctx_t *ctx, perf_state_t target)
{
    const char *walt_vals[MAX_WALT_KNOBS];
    /* Per-cluster xres sweetspot tables: [cluster 0..3][knob 0..6]
     * Knobs: 0=hispeed_load, 1=min_sample_time, 2=rate_limit_us,
     *        3=hispeed_freq, 4=rtg_boost_freq, 5=pl_max_freq, 6=target_loads */
    const char *xres_per_c[MAX_CLUSTERS][MAX_XRES_KNOBS];
    const char *gpu_pol = NULL;

    static const char *const k_tl_daily[MAX_CLUSTERS] = {
        "75 1228800:85 1603200:92",
        "75 1363200:85 1718400:92",
        "75 1555200:80 2083200:85 2544000:88 2812800:92",
        "80 2198400:85 2793600:90 3148800:95",
    };
    static const char *const k_tl_game[MAX_CLUSTERS] = {
        "68 1228800:78 1603200:88",
        "70 1363200:80 1718400:88",
        "70 2083200:78 2544000:84 2812800:90",
        "72 2198400:80 2793600:86 3148800:92",
    };
    static const char *const k_tl_eco[MAX_CLUSTERS] = {
        "85 1228800:92",
        "85 1363200:92",
        "85 1555200:88 2083200:92",
        "90 2198400:94",
    };

    const char *hl_c[MAX_CLUSTERS] = { "85", "85", "88", "90" };
    const char *mst_s = "30000";
    const char *rl_s  = "2000";
    const char *hf_c[MAX_CLUSTERS]  = { "1228800", "1363200", "2083200", "2198400" };
    const char *rtg_c[MAX_CLUSTERS] = { "1228800", "1363200", "2544000", "2793600" };
    const char *pl_c[MAX_CLUSTERS]  = { "1228800", "1363200", "2544000", "2793600" };
    const char *const *tl_c = k_tl_daily;

    if (target == PERF_STATE_STANDBY || target == PERF_STATE_AOD_DOZE) {
        walt_vals[0] = "95 95 95"; /* sched_upmigrate */
        walt_vals[1] = "85 85 85"; /* sched_downmigrate */
        walt_vals[2] = "100";      /* sched_group_upmigrate */
        walt_vals[3] = "90";       /* sched_group_downmigrate */
        walt_vals[4] = "51";       /* sched_min_task_util_for_boost */
        walt_vals[5] = "40";       /* sched_min_task_util_for_colocation */
        walt_vals[6] = "0";        /* sched_boost_on_input */
        walt_vals[7] = "0";        /* input_boost_ms */
        hl_c[0] = "95"; hl_c[1] = "95"; hl_c[2] = "95"; hl_c[3] = "95";
        mst_s = "10000"; rl_s = "20000";
        hf_c[0] = "643200"; hf_c[1] = "844800"; hf_c[2] = "940800"; hf_c[3] = "1891200";
        rtg_c[0] = "0"; rtg_c[1] = "0"; rtg_c[2] = "0"; rtg_c[3] = "0";
        pl_c[0] = "643200"; pl_c[1] = "844800"; pl_c[2] = "940800"; pl_c[3] = "1891200";
        tl_c = k_tl_eco;
        /* R4P10-W5 P0: Fixed illegal 300000000 -> legal 334230000 (550mV sweetspot) */
        gpu_pol = "0:90:334230000:12,85:441600000:92:556800000:96";
    } else if (target == PERF_STATE_THERMAL_GUARD) {
        bool emerg = (ctx->therm >= THERM_EMERG);
        bool crit  = (ctx->therm >= THERM_CRIT);
        if (emerg) {
            walt_vals[0] = "92 92 92";
            walt_vals[1] = "82 82 82";
            walt_vals[2] = "105";
            walt_vals[3] = "92";
            walt_vals[4] = "51";
            walt_vals[5] = "45";
            walt_vals[6] = "0";
            walt_vals[7] = "0";
            hl_c[0] = "90"; hl_c[1] = "90"; hl_c[2] = "92"; hl_c[3] = "94";
            mst_s = "10000"; rl_s = "10000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "1555200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2083200"; rtg_c[3] = "2198400";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2083200"; pl_c[3] = "2198400";
            tl_c = k_tl_eco;
            gpu_pol = "0:85:334230000:10,80:334230000:88:441600000:92";
        } else if (crit) {
            walt_vals[0] = "88 88 88";
            walt_vals[1] = "78 78 78";
            walt_vals[2] = "100";
            walt_vals[3] = "88";
            walt_vals[4] = "40";
            walt_vals[5] = "35";
            walt_vals[6] = "1";
            walt_vals[7] = "60";
            hl_c[0] = "86"; hl_c[1] = "88"; hl_c[2] = "90"; hl_c[3] = "92";
            mst_s = "15000"; rl_s = "6000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "1555200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2083200"; rtg_c[3] = "2198400";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2083200"; pl_c[3] = "2198400";
            tl_c = k_tl_eco;
            gpu_pol = "0:78:441600000:8,72:334230000:80:556800000:86:672000000:90";
        } else {
            /* b000041 T3: THERM_WARN keeps foreground apps responsive without 88-95% GPU trap */
            walt_vals[0] = "82 82 82";
            walt_vals[1] = "72 72 72";
            walt_vals[2] = "94";
            walt_vals[3] = "80";
            walt_vals[4] = "30";
            walt_vals[5] = "25";
            walt_vals[6] = "1";
            walt_vals[7] = "100";
            hl_c[0] = "82"; hl_c[1] = "84"; hl_c[2] = "86"; hl_c[3] = "90";
            mst_s = "20000"; rl_s = "3000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "2083200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2380800"; rtg_c[3] = "2553600";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2380800"; pl_c[3] = "2553600";
            tl_c = k_tl_daily;
            gpu_pol = "0:70:556800000:6,62:441600000:74:672000000:80:806400000:86";
        }
    } else if (target == PERF_STATE_INTERACTION) {
        if (ctx->perf_mode == PERF_MODE_POWERSAVE) {
            walt_vals[0] = "85 85 85";
            walt_vals[1] = "75 75 75";
            walt_vals[2] = "95";
            walt_vals[3] = "80";
            walt_vals[4] = "35";
            walt_vals[5] = "30";
            walt_vals[6] = "1";
            walt_vals[7] = "80";
            hl_c[0] = "82"; hl_c[1] = "84"; hl_c[2] = "86"; hl_c[3] = "90";
            mst_s = "20000"; rl_s = "5000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "1555200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2083200"; rtg_c[3] = "2198400";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2083200"; pl_c[3] = "2198400";
            tl_c = k_tl_eco;
            gpu_pol = "0:78:441600000:8,72:334230000:85:672000000:92";
        } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE || ctx->perf_mode == PERF_MODE_MONSTER) {
            walt_vals[0] = "65 65 65";
            walt_vals[1] = "55 55 55";
            walt_vals[2] = "75";
            walt_vals[3] = "60";
            walt_vals[4] = "10";
            walt_vals[5] = "10";
            walt_vals[6] = "1";
            walt_vals[7] = "220";
            hl_c[0] = "70"; hl_c[1] = "75"; hl_c[2] = "80"; hl_c[3] = "85";
            mst_s = "40000"; rl_s = "1500";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "2544000"; hf_c[3] = "2793600";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2812800"; rtg_c[3] = "3148800";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2812800"; pl_c[3] = "3148800";
            tl_c = k_tl_game;
            /* R4P10-W5 P0: Fixed illegal 1036800000 -> legal 1075200000 */
            gpu_pol = "0:55:806400000:4,50:672000000:68:1075200000:78";
        } else {
            walt_vals[0] = "78 78 78";
            walt_vals[1] = "68 68 68";
            walt_vals[2] = "90";
            walt_vals[3] = "75";
            walt_vals[4] = "25";
            walt_vals[5] = "20";
            walt_vals[6] = "1";
            walt_vals[7] = "140";
            hl_c[0] = "78"; hl_c[1] = "80"; hl_c[2] = "85"; hl_c[3] = "88";
            mst_s = "30000"; rl_s = "2000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "2083200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2544000"; rtg_c[3] = "2793600";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2544000"; pl_c[3] = "2793600";
            tl_c = k_tl_daily;
            gpu_pol = ctx->local_heavy_gpu_active
                ? "0:62:672000000:5,55:556800000:72:960000000:82"
                : "0:74:556800000:6,68:441600000:76:672000000:84";
        }
    } else {
        /* PERF_STATE_IDLE */
        if (ctx->perf_mode == PERF_MODE_POWERSAVE) {
            walt_vals[0] = "90 90 90";
            walt_vals[1] = "80 80 80";
            walt_vals[2] = "110";
            walt_vals[3] = "95";
            walt_vals[4] = "45";
            walt_vals[5] = "38";
            walt_vals[6] = "0";
            walt_vals[7] = "60";
            hl_c[0] = "88"; hl_c[1] = "90"; hl_c[2] = "90"; hl_c[3] = "92";
            mst_s = "15000"; rl_s = "8000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "1555200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "1555200"; rtg_c[3] = "2198400";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2083200"; pl_c[3] = "2198400";
            tl_c = k_tl_eco;
            gpu_pol = "0:85:441600000:10,78:334230000:88:672000000:94";
        } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE || ctx->perf_mode == PERF_MODE_MONSTER) {
            walt_vals[0] = "72 72 72";
            walt_vals[1] = "62 62 62";
            walt_vals[2] = "82";
            walt_vals[3] = "68";
            walt_vals[4] = "18";
            walt_vals[5] = "15";
            walt_vals[6] = "1";
            walt_vals[7] = "160";
            hl_c[0] = "75"; hl_c[1] = "78"; hl_c[2] = "82"; hl_c[3] = "86";
            mst_s = "25000"; rl_s = "2000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "2544000"; hf_c[3] = "2793600";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2544000"; rtg_c[3] = "2793600";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2812800"; pl_c[3] = "3148800";
            tl_c = k_tl_game;
            /* R4P10-W5 P0: Fixed illegal 921600000 -> legal 960000000 (750mV sweetspot) */
            gpu_pol = "0:68:672000000:6,62:556800000:78:960000000:86";
        } else {
            walt_vals[0] = "78 78 78";
            walt_vals[1] = "68 68 68";
            walt_vals[2] = "90";
            walt_vals[3] = "75";
            walt_vals[4] = "25";
            walt_vals[5] = "20";
            walt_vals[6] = "1";
            walt_vals[7] = "140";
            hl_c[0] = "82"; hl_c[1] = "84"; hl_c[2] = "86"; hl_c[3] = "90";
            mst_s = "30000"; rl_s = "2000";
            hf_c[0] = "1228800"; hf_c[1] = "1363200"; hf_c[2] = "2083200"; hf_c[3] = "2198400";
            rtg_c[0] = "1228800"; rtg_c[1] = "1363200"; rtg_c[2] = "2544000"; rtg_c[3] = "2793600";
            pl_c[0] = "1228800"; pl_c[1] = "1363200"; pl_c[2] = "2544000"; pl_c[3] = "2793600";
            tl_c = k_tl_daily;
            gpu_pol = "0:78:556800000:6,72:441600000:78:672000000:86";
        }
    }

    for (size_t c = 0; c < MAX_CLUSTERS; c++) {
        xres_per_c[c][0] = hl_c[c];
        xres_per_c[c][1] = mst_s;
        xres_per_c[c][2] = rl_s;
        xres_per_c[c][3] = hf_c[c];
        xres_per_c[c][4] = rtg_c[c];
        xres_per_c[c][5] = pl_c[c];
        xres_per_c[c][6] = tl_c[c];
    }

    if (ctx->walt_ready) {
        for (size_t i = 0; i < MAX_WALT_KNOBS; i++) {
            if (write_cached_knob(ctx, &ctx->walt_knobs[i], walt_vals[i])) {
                ctx->walt_writes++;
            }
        }
    }
    /* Opt4: X925 early 88C/83C thermal rotation (walt_thermal) decoupled from slow skin thermd */
    if (ctx->walt_pp_temp_knob.present) {
        if (write_cached_knob(ctx, &ctx->walt_pp_temp_knob, DEFAULT_WALT_PP_TEMP)) {
            ctx->walt_thermal_writes++;
        }
    }
    if (ctx->walt_pp_delay_knob.present) {
        const char *pp_delay = (target == PERF_STATE_STANDBY || target == PERF_STATE_AOD_DOZE)
                               ? "0"
                               : DEFAULT_WALT_PP_DELAY;
        if (write_cached_knob(ctx, &ctx->walt_pp_delay_knob, pp_delay)) {
            ctx->walt_thermal_writes++;
        }
    }
    if (ctx->xres_ready) {
        for (size_t c = 0; c < MAX_CLUSTERS; c++) {
            if (!ctx->clusters[c].present) {
                continue;
            }
            for (size_t k = 0; k < MAX_XRES_KNOBS; k++) {
                if (write_cached_knob(ctx, &ctx->xres_knobs[c][k], xres_per_c[c][k])) {
                    ctx->xres_writes++;
                }
            }
        }
    }
    if (ctx->gpu_dyn_policy.present && gpu_pol) {
        if (write_cached_knob(ctx, &ctx->gpu_dyn_policy, gpu_pol)) {
            ctx->gpu_policy_writes++;
            /* xr_dynamic_governor.ko policy_parse moves updated policy 0 to list tail
             * without switching active_policy; force policy_index=0 active after update. */
            ctx->gpu_dyn_policy_index.last_val[0] = '\0';
        }
        if (ctx->gpu_dyn_policy_index.present) {
            (void)write_cached_knob(ctx, &ctx->gpu_dyn_policy_index, "0");
        }
    }
    /* Opt4: 8ms single-frame (120Hz) screen-on GPU devfreq polling, 20ms in standby/AOD */
    if (ctx->gpu_polling_knob.present) {
        const char *gpu_poll_ms = (target == PERF_STATE_STANDBY || target == PERF_STATE_AOD_DOZE)
                                  ? DEFAULT_GPU_POLL_STANDBY
                                  : DEFAULT_GPU_POLL_ACTIVE;
        if (write_cached_knob(ctx, &ctx->gpu_polling_knob, gpu_poll_ms)) {
            ctx->gpu_polling_writes++;
        }
    }
}

static void unmap_frame_telemetry_ro(perf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    if (ctx->ft_page != NULL) {
        (void)munmap((void *)(uintptr_t)ctx->ft_page, DIJUN_FRAME_TELEMETRY_PAGE_BYTES);
        ctx->ft_page = NULL;
    }
}

static bool ensure_frame_telemetry_mapped(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return false;
    }
    if (ctx->ft_page != NULL) {
        return true;
    }
    if (ctx->ft_last_map_try_ms != 0ULL &&
        now_ms >= ctx->ft_last_map_try_ms &&
        (now_ms - ctx->ft_last_map_try_ms) < FAS_MAP_RETRY_MS) {
        return false;
    }
    ctx->ft_last_map_try_ms = now_ms > 0ULL ? now_ms : 1ULL;

    int fd = open(ctx->ft_mmap_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size < DIJUN_FRAME_TELEMETRY_PAGE_BYTES) {
        close(fd);
        return false;
    }
    void *mapped = mmap(NULL, DIJUN_FRAME_TELEMETRY_PAGE_BYTES, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        return false;
    }
    ctx->ft_page = (const struct dijun_frame_telemetry_page *)mapped;
    return true;
}

static bool sample_and_update_pure_p_fas(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return false;
    }
    bool prev_active = ctx->fas_stream_active;
    int prev_offset = ctx->fas_opp_offset;

    if (!ctx->screen_on || ctx->aod_doze_active || ctx->boot_guard_active) {
        ctx->fas_stream_active = false;
        ctx->fas_opp_offset = 0;
        ctx->fas_jank_streak = 0;
        return (prev_active != ctx->fas_stream_active) || (prev_offset != ctx->fas_opp_offset);
    }

    if (!ensure_frame_telemetry_mapped(ctx, now_ms)) {
        return false;
    }

    struct dijun_frame_telemetry_sample s;
    if (!dijun_frame_telemetry_read(ctx->ft_page, &s)) {
        if (ctx->fas_stream_active &&
            now_ms >= ctx->fas_last_seen_ms &&
            (now_ms - ctx->fas_last_seen_ms) >= FAS_STREAM_IDLE_MS) {
            ctx->fas_stream_active = false;
            ctx->fas_opp_offset = 0;
            ctx->fas_jank_streak = 0;
        }
        return (prev_active != ctx->fas_stream_active) || (prev_offset != ctx->fas_opp_offset);
    }

    if (s.display_power_on == 0U || s.total_commits == 0ULL || s.present_ts_ns == 0ULL) {
        ctx->fas_stream_active = false;
        ctx->fas_opp_offset = 0;
        ctx->fas_jank_streak = 0;
        return (prev_active != ctx->fas_stream_active) || (prev_offset != ctx->fas_opp_offset);
    }

    /* R4P10 P1-16: Verify monotonic sample freshness & boot generation (reject historical/cross-reboot
     * residual mmap pages whose present_ts_ns lies in the future or older than FAS_STREAM_IDLE_MS!) */
    uint64_t present_ms = s.present_ts_ns / 1000000ULL;
    bool ts_future = (present_ms > now_ms + 50ULL);
    bool ts_stale = (now_ms > present_ms && (now_ms - present_ms) > FAS_STREAM_IDLE_MS);
    if (ts_future || ts_stale) {
        ctx->fas_stale_rejects++;
        ctx->fas_stream_active = false;
        ctx->fas_opp_offset = 0;
        ctx->fas_jank_streak = 0;
        return (prev_active != ctx->fas_stream_active) || (prev_offset != ctx->fas_opp_offset);
    }

    bool fresh = (s.total_commits != ctx->fas_last_commits) ||
                 (s.present_ts_ns != ctx->fas_last_present_ts_ns);
    if (!fresh) {
        if (ctx->fas_stream_active &&
            now_ms >= ctx->fas_last_seen_ms &&
            (now_ms - ctx->fas_last_seen_ms) >= FAS_STREAM_IDLE_MS) {
            ctx->fas_stream_active = false;
            ctx->fas_opp_offset = 0;
            ctx->fas_jank_streak = 0;
        }
        return (prev_active != ctx->fas_stream_active) || (prev_offset != ctx->fas_opp_offset);
    }

    ctx->fas_last_commits = s.total_commits;
    ctx->fas_last_present_ts_ns = s.present_ts_ns;
    ctx->fas_last_seen_ms = now_ms;
    ctx->fas_samples_ok++;

    uint32_t hz = s.active_refresh_hz;
    if (hz < 24U || hz > 144U) {
        if (s.target_period_ns >= 5000000ULL && s.target_period_ns <= 50000000ULL) {
            hz = (uint32_t)((1000000000ULL + (s.target_period_ns / 2ULL)) / s.target_period_ns);
        } else {
            hz = 60U;
        }
    }
    uint64_t floor_ns = 0ULL;
    if (ctx->game_bridge_active) {
        if (ctx->game_bridge_max_fps >= 30 && (uint32_t)ctx->game_bridge_max_fps < hz) {
            hz = (uint32_t)ctx->game_bridge_max_fps;
        }
        /* R4P10 P2-05: Consume game_bridge min_fps as target floor & jank deadline */
        if (ctx->game_bridge_min_fps >= 24 && ctx->game_bridge_min_fps <= 144) {
            uint32_t eff_min_fps = (uint32_t)ctx->game_bridge_min_fps;
            if (ctx->game_bridge_max_fps >= 30 && eff_min_fps > (uint32_t)ctx->game_bridge_max_fps) {
                eff_min_fps = (uint32_t)ctx->game_bridge_max_fps;
            }
            if (hz < eff_min_fps) {
                hz = eff_min_fps;
            }
            floor_ns = 1000000000ULL / (uint64_t)eff_min_fps;
        }
    }

    uint64_t target_ns = 1000000000ULL / (uint64_t)hz;
    uint32_t margin_x10 = (hz <= 65U) ? 15U : ((hz <= 95U) ? 20U : 25U);
    uint32_t eff_fps_x10 = (hz * 10U > margin_x10) ? (hz * 10U - margin_x10) : (hz * 10U);
    uint64_t upper_ns = 10000000000ULL / (uint64_t)eff_fps_x10;
    if (upper_ns < target_ns + FAS_DEADBAND_NS) {
        upper_ns = target_ns + FAS_DEADBAND_NS;
    }

    /* R4P10 P1-16 + Wave G1-FIX NEW-Q: True stateless Pure-P proportional offset with
     * thermal-wall anti-sawtooth damping. Under THERM_CRIT/EMERG, hardware ceilings forbid
     * upward boosts so thermal-capped frames are accounted in fas_therm_suppressed_jumps
     * rather than churning fas_jank_jumps and +6 sawtooth OPP jumps. Under THERM_WARN,
     * upward jumps are bounded to +1 and rate-limited by THERM_WARN_FAS_JUMP_COOLDOWN_MS. */
    int next_off = 0;
    uint64_t actual_ns = s.actual_frame_ns;
    bool hard_jank = (actual_ns >= (target_ns * 135ULL) / 100ULL) ||
                     (s.jank_streak >= 2U) ||
                     (floor_ns > 0ULL && actual_ns > floor_ns);
    if (hard_jank) {
        if (ctx->therm >= THERM_CRIT) {
            next_off = 0;
            ctx->fas_therm_suppressed_jumps++;
        } else if (ctx->therm == THERM_WARN) {
            next_off = 1;
            if (ctx->fas_last_warn_jump_ms == 0ULL || now_ms < ctx->fas_last_warn_jump_ms ||
                (now_ms - ctx->fas_last_warn_jump_ms) >= THERM_WARN_FAS_JUMP_COOLDOWN_MS) {
                ctx->fas_jank_jumps++;
                ctx->fas_last_warn_jump_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
            } else {
                ctx->fas_therm_suppressed_jumps++;
            }
            ctx->fas_last_down_ms = now_ms;
        } else {
            uint64_t err_pct = (actual_ns > target_ns)
                                   ? (((actual_ns - target_ns) * 100ULL) / target_ns)
                                   : 35ULL;
            next_off = 2 + (int)(err_pct / 25ULL);
            if (next_off < 2) next_off = 2;
            ctx->fas_jank_jumps++;
            ctx->fas_last_down_ms = now_ms;
        }
    } else if (actual_ns > upper_ns) {
        if (ctx->therm >= THERM_CRIT) {
            next_off = 0;
        } else {
            uint64_t err_pct = ((actual_ns - target_ns) * 100ULL) / target_ns;
            next_off = (ctx->therm == THERM_WARN) ? 1 : ((err_pct >= 20ULL) ? 2 : 1);
            ctx->fas_up_steps++;
            ctx->fas_last_down_ms = now_ms;
        }
    } else if (actual_ns + FAS_DEADBAND_NS < target_ns && s.jank_streak == 0U) {
        uint64_t slack_pct = ((target_ns - actual_ns) * 100ULL) / target_ns;
        int want_neg = (slack_pct >= 30ULL) ? -2 : -1;
        if (ctx->fas_last_down_ms == 0ULL || now_ms < ctx->fas_last_down_ms ||
            (now_ms - ctx->fas_last_down_ms) >= FAS_DOWN_COOLDOWN_MS) {
            next_off = want_neg;
            ctx->fas_down_steps++;
            ctx->fas_last_down_ms = now_ms;
        } else {
            next_off = (ctx->fas_opp_offset < 0) ? ctx->fas_opp_offset : 0;
        }
    } else {
        /* Inside deadband: zero steady-state integral drift */
        next_off = 0;
    }

    if (next_off < FAS_OPP_OFFSET_MIN) next_off = FAS_OPP_OFFSET_MIN;
    if (next_off > FAS_OPP_OFFSET_MAX) next_off = FAS_OPP_OFFSET_MAX;

    ctx->fas_stream_active = true;
    ctx->fas_opp_offset = next_off;
    ctx->fas_active_hz = hz;
    ctx->fas_jank_streak = s.jank_streak;
    ctx->fas_last_actual_ns = actual_ns;
    ctx->fas_last_target_ns = target_ns;

    return (prev_active != ctx->fas_stream_active) || (prev_offset != ctx->fas_opp_offset);
}

static void apply_devfreq_hz_bounds(perf_ctx_t *ctx, devfreq_node_t *df, uint64_t req_min_hz, uint64_t req_max_hz)
{
    if (!df || !df->present) {
        return;
    }
    if (ctx->socperf_apply_overlay && ctx->socperf_target_valid && ctx->socperf_target.active) {
        uint64_t sp_hz = 0ULL;
        if (df->kind == DEVFREQ_KIND_GPU) {
            sp_hz = ctx->socperf_target.gpu_min_hz;
        } else if (df->kind == DEVFREQ_KIND_DDR) {
            sp_hz = ctx->socperf_target.ddr_min_hz;
        }
        if (sp_hz > req_min_hz) {
            req_min_hz = sp_hz;
        }
    }
    uint64_t tgt_min = snap_to_opp(df->opp_hz, df->opp_count, req_min_hz, df->hw_min_hz, df->hw_max_hz);
    uint64_t tgt_max = snap_to_opp_floor(df->opp_hz, df->opp_count, req_max_hz, df->hw_min_hz, df->hw_max_hz);
    if (!ctx->cooler_clip_active && df->kind == DEVFREQ_KIND_GPU &&
        ctx->ztt_gpu_ceil_hz > 0ULL && ctx->ztt_gpu_ceil_hz < tgt_max) {
        tgt_max = snap_legal_xring_gpu_opp_hz(ctx->ztt_gpu_ceil_hz, true);
    }
    if (ctx->thermd_online) {
        uint64_t cap_hz = 0ULL;
        if (df->kind == DEVFREQ_KIND_GPU) cap_hz = ctx->thermd_gpu_ceiling_hz;
        else if (df->kind == DEVFREQ_KIND_DDR) cap_hz = ctx->thermd_ddr_ceiling_hz;
        if (cap_hz > 0ULL && cap_hz < tgt_max) {
            uint64_t best = df->hw_min_hz;
            for (size_t j = 0; j < df->opp_count; j++) {
                if (df->opp_hz[j] <= cap_hz) best = df->opp_hz[j];
            }
            tgt_max = best;
        }
    }
    if (df->kind == DEVFREQ_KIND_GPU) {
        if (!is_legal_xring_gpu_opp_hz(tgt_min)) {
            tgt_min = snap_legal_xring_gpu_opp_hz(tgt_min, false);
        }
        if (!is_legal_xring_gpu_opp_hz(tgt_max)) {
            tgt_max = snap_legal_xring_gpu_opp_hz(tgt_max, true);
        }
    }
    if (tgt_min > tgt_max) {
        tgt_min = tgt_max;
    }
    if (df->last_written_min_hz == tgt_min && df->last_written_max_hz == tgt_max) {
        ctx->sysfs_dedup_hits++;
        return;
    }
    char p_min[PATH_MAX], p_max[PATH_MAX];
    snprintf(p_min, sizeof(p_min), "%s/min_freq", df->dir_path);
    snprintf(p_max, sizeof(p_max), "%s/max_freq", df->dir_path);
    if (tgt_max >= df->last_written_max_hz) {
        if (df->last_written_max_hz != tgt_max) {
            if (write_sysfs_u64(ctx, p_max, tgt_max) == 0) df->last_written_max_hz = tgt_max;
        }
        if (df->last_written_min_hz != tgt_min) {
            if (write_sysfs_u64(ctx, p_min, tgt_min) == 0) df->last_written_min_hz = tgt_min;
        }
    } else {
        if (df->last_written_min_hz != tgt_min) {
            if (write_sysfs_u64(ctx, p_min, tgt_min) == 0) df->last_written_min_hz = tgt_min;
        }
        if (df->last_written_max_hz != tgt_max) {
            if (write_sysfs_u64(ctx, p_max, tgt_max) == 0) df->last_written_max_hz = tgt_max;
        }
    }
}

static void apply_pure_p_fas_overlay(perf_ctx_t *ctx, perf_state_t target,
                                     uint64_t c0_max, uint64_t c4_max, uint64_t c8_max)
{
    if (!ctx || !ctx->fas_stream_active || target != PERF_STATE_INTERACTION) {
        return;
    }
    static const uint64_t k_p4_ladder[6] = {
        O1_P4_SWEET_650MV_KHZ, O1_P4_SWEET_750MV_KHZ, O1_P4_SWEET_850MV_KHZ,
        O1_P4_SWEET_950MV_KHZ, 3148800ULL, O1_P4_LIVE_MAX_KHZ
    };
    static const uint64_t k_p8_ladder[7] = {
        1891200ULL, O1_P8_SWEET_750MV_KHZ, 2553600ULL, O1_P8_SWEET_850MV_KHZ,
        O1_P8_SWEET_950MV_KHZ, 3552000ULL, O1_P8_LIVE_MAX_KHZ
    };
    static const uint64_t k_gpu_ladder[5] = {
        O1_GPU_SWEET_550MV_HZ, O1_GPU_SWEET_650MV_HZ, O1_GPU_SWEET_750MV_HZ,
        1200000000ULL, O1_GPU_SWEET_850MV_HZ
    };

    const perf_mode_t eff_mode = effective_perf_mode(ctx);
    bool is_game = ctx->game_bridge_active || eff_mode == PERF_MODE_PERFORMANCE;
    int p4_base = (eff_mode == PERF_MODE_MONSTER) ? 3 : (is_game ? 2 : 1);
    int p8_base = (eff_mode == PERF_MODE_MONSTER) ? 4 : (is_game ? 3 : 1);
    int gpu_base = (eff_mode == PERF_MODE_MONSTER) ? 3 : (is_game ? 2 : 1);

    int p4_idx = p4_base + ctx->fas_opp_offset;
    int p8_idx = p8_base + ctx->fas_opp_offset;
    int gpu_idx = gpu_base + ctx->fas_opp_offset;
    if (p4_idx < 0) p4_idx = 0;
    if (p4_idx > 5) p4_idx = 5;
    if (p8_idx < 0) p8_idx = 0;
    if (p8_idx > 6) p8_idx = 6;
    if (gpu_idx < 0) gpu_idx = 0;
    if (gpu_idx > 4) gpu_idx = 4;

    /* Preserve policy0 1228.8 MHz (650mV sweetspot) screen-on anti-starvation floor */
    apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
    apply_cluster_bounds(ctx, 2, k_p4_ladder[p4_idx], c4_max);
    apply_cluster_bounds(ctx, 3, k_p8_ladder[p8_idx], c8_max);

    for (size_t i = 0; i < ctx->devfreq_count; i++) {
        if (ctx->devfreqs[i].kind == DEVFREQ_KIND_GPU) {
            apply_devfreq_hz_bounds(ctx, &ctx->devfreqs[i],
                                    k_gpu_ladder[gpu_idx], ctx->devfreqs[i].hw_max_hz);
        }
    }
}

static bool reload_fas_dvfs_conf_if_needed(perf_ctx_t *ctx, bool force)
{
    if (!ctx || ctx->fas_dvfs_conf_path[0] == '\0' || ctx->fas_dvfs_api_override) {
        return false;
    }
    struct stat st;
    if (stat(ctx->fas_dvfs_conf_path, &st) != 0) {
        bool was_present = ctx->fas_dvfs_conf_present;
        ctx->fas_dvfs_conf_present = false;
        ctx->fas_dvfs_conf_mtime_sec = 0;
        ctx->fas_dvfs_conf_mtime_nsec = 0;
        ctx->fas_dvfs_conf_size = 0;
        bool want = ctx->fas_dvfs_env_default;
        bool prev_en = dijun_fas_dvfs_is_enabled(&ctx->fas_dvfs);
        if (was_present || force || prev_en != want) {
            dijun_fas_dvfs_set_enabled(&ctx->fas_dvfs, want);
            if (!want) {
                dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
                memset(&ctx->last_prfcnt_sample, 0, sizeof(ctx->last_prfcnt_sample));
                ctx->fas_dvfs_decision_valid = false;
                invalidate_freq_write_caches(ctx);
            }
            return (prev_en != want);
        }
        return false;
    }
    if (!force && ctx->fas_dvfs_conf_present &&
        st.st_mtim.tv_sec == ctx->fas_dvfs_conf_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->fas_dvfs_conf_mtime_nsec &&
        st.st_size == ctx->fas_dvfs_conf_size) {
        return false;
    }
    char buf[1024] = {0};
    if (read_text_file(ctx->fas_dvfs_conf_path, buf, sizeof(buf)) < 0) {
        return false;
    }
    ctx->fas_dvfs_conf_present = true;
    ctx->fas_dvfs_conf_mtime_sec = st.st_mtim.tv_sec;
    ctx->fas_dvfs_conf_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->fas_dvfs_conf_size = st.st_size;
    ctx->fas_dvfs_conf_reloads++;

    bool changed = dijun_fas_dvfs_apply_conf_text(&ctx->fas_dvfs, buf);
    if (!dijun_fas_dvfs_is_enabled(&ctx->fas_dvfs)) {
        dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
        memset(&ctx->last_prfcnt_sample, 0, sizeof(ctx->last_prfcnt_sample));
        ctx->fas_dvfs_decision_valid = false;
        if (changed) {
            invalidate_freq_write_caches(ctx);
        }
    }
    return changed;
}

static bool step_fas_prfcnt_dvfs(perf_ctx_t *ctx, uint64_t now_ms, perf_state_t target_state)
{
    if (!ctx) {
        return false;
    }
    bool prev_valid = ctx->fas_dvfs_decision_valid;
    dijun_fas_dvfs_decision_t prev_dec = ctx->fas_dvfs_decision;

    if (!dijun_fas_dvfs_is_enabled(&ctx->fas_dvfs)) {
        if (dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt)) {
            dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
        }
        memset(&ctx->last_prfcnt_sample, 0, sizeof(ctx->last_prfcnt_sample));
        ctx->fas_dvfs_decision_valid = false;
        memset(&ctx->fas_dvfs_decision, 0, sizeof(ctx->fas_dvfs_decision));
        return prev_valid;
    }

    perf_mode_t eff_mode = effective_perf_mode(ctx);
    bool has_frame_stream = ctx->fas_stream_active && (ctx->fas_last_actual_ns > 0ULL);
    bool can_run = (target_state == PERF_STATE_INTERACTION) &&
                   ctx->screen_on && !ctx->aod_doze_active &&
                   !ctx->boot_guard_active && eff_mode != PERF_MODE_POWERSAVE &&
                   has_frame_stream;
    if (!can_run) {
        /* Close /dev/mali0 in IDLE/THERMAL_GUARD/STANDBY/no-stream so Mali CSF PM can sleep */
        if (dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt)) {
            dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
        }
        memset(&ctx->last_prfcnt_sample, 0, sizeof(ctx->last_prfcnt_sample));
        dijun_fas_dvfs_input_t off_in;
        memset(&off_in, 0, sizeof(off_in));
        off_in.now_ms = now_ms;
        off_in.screen_on = ctx->screen_on;
        off_in.aod_doze_active = ctx->aod_doze_active;
        off_in.boot_guard_active = ctx->boot_guard_active;
        off_in.frame_valid = false;
        off_in.perf_mode = (int)eff_mode;
        (void)dijun_fas_dvfs_evaluate(&ctx->fas_dvfs, &off_in, &ctx->fas_dvfs_decision);
        ctx->fas_dvfs_decision_valid = false;
        return prev_valid;
    }

    /* Sample Mali KINSTR_PRFCNT (lazy open with backoff when /dev/mali0 absent) */
    memset(&ctx->last_prfcnt_sample, 0, sizeof(ctx->last_prfcnt_sample));
    if (dijun_fas_dvfs_is_prfcnt_enabled(&ctx->fas_dvfs)) {
        if (!dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt)) {
            bool retry_ok = (ctx->mali_prfcnt_last_open_try_ms == 0ULL) ||
                            (now_ms < ctx->mali_prfcnt_last_open_try_ms) ||
                            ((now_ms - ctx->mali_prfcnt_last_open_try_ms) >= FAS_DVFS_PRFCNT_REOPEN_MS);
            if (retry_ok) {
                ctx->mali_prfcnt_last_open_try_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
                dijun_mali_prfcnt_cfg_t cfg = ctx->mali_prfcnt_cfg;
                if (ctx->mali_prfcnt_has_custom_ops) {
                    cfg.ops = &ctx->mali_prfcnt_ops_storage;
                }
                (void)dijun_mali_prfcnt_open(&ctx->mali_prfcnt, &cfg);
            }
        }
        if (dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt)) {
            int prc = dijun_mali_prfcnt_sample(&ctx->mali_prfcnt,
                                               ctx->last_gpu_cur_freq_hz,
                                               &ctx->last_prfcnt_sample);
            if (prc < 0 && prc != -EAGAIN && prc != -EBADMSG) {
                dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
                if (prc == -EBUSY) {
                    /* Protocol desync / unrecoverable full ring -> allow immediate next-step reopen */
                    ctx->mali_prfcnt_last_open_try_ms = 0ULL;
                }
            }
        }
    } else if (dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt)) {
        dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
    }

    dijun_fas_dvfs_input_t in;
    memset(&in, 0, sizeof(in));
    in.now_ms = now_ms;
    in.screen_on = ctx->screen_on;
    in.aod_doze_active = ctx->aod_doze_active;
    in.boot_guard_active = ctx->boot_guard_active;
    in.frame_valid = ctx->fas_stream_active && (ctx->fas_last_actual_ns > 0ULL);
    in.frame_time_ns = ctx->fas_last_actual_ns;
    in.target_fps = (ctx->fas_active_hz >= 24U && ctx->fas_active_hz <= 144U)
                        ? ctx->fas_active_hz
                        : 60U;
    in.jank_streak = ctx->fas_jank_streak;
    in.perf_mode = (int)eff_mode;
    in.socperf_scene = ctx->socperf_target_valid ? (int)ctx->socperf_target.scene : 0;
    in.prfcnt = ctx->last_prfcnt_sample;

    in.thermal.thermd_alive = ctx->thermd_online;
    in.thermal.overall_level = ctx->thermd_overall_level;
    in.thermal.skin_level = ctx->thermd_skin_level;
    in.thermal.cpu_level = ctx->thermd_cpu_level;
    in.thermal.gpu_level = ctx->thermd_gpu_level;
    in.thermal.ddr_level = ctx->thermd_ddr_level;
    in.thermal.local_therm_level = (int)ctx->therm;
    in.thermal.shell_frame_active = (ctx->thermd_skin_level >= 2) ||
                                    (ctx->thermd_skin_temp_mc != TEMP_INVALID_MC &&
                                     ctx->thermd_skin_temp_mc >= 43000) ||
                                    (ctx->therm >= THERM_CRIT);
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        in.thermal.cpu_ceiling_khz[i] = ctx->thermd_cpu_ceiling_khz[i];
    }
    in.thermal.gpu_ceiling_hz = ctx->thermd_gpu_ceiling_hz;
    in.thermal.ddr_ceiling_hz = ctx->thermd_ddr_ceiling_hz;
    in.thermal.npu_ceiling_hz = ctx->thermd_npu_ceiling_hz;

    (void)dijun_fas_dvfs_evaluate(&ctx->fas_dvfs, &in, &ctx->fas_dvfs_decision);
    ctx->fas_dvfs_decision_valid = ctx->fas_dvfs_decision.active;

    if (prev_valid != ctx->fas_dvfs_decision_valid) {
        return true;
    }
    if (!ctx->fas_dvfs_decision_valid) {
        return false;
    }
    return prev_dec.gpu_min_hz != ctx->fas_dvfs_decision.gpu_min_hz ||
           prev_dec.gpu_max_hz != ctx->fas_dvfs_decision.gpu_max_hz ||
           prev_dec.ddr_min_hz != ctx->fas_dvfs_decision.ddr_min_hz ||
           prev_dec.ddr_max_hz != ctx->fas_dvfs_decision.ddr_max_hz ||
           prev_dec.cpu_min_khz[2] != ctx->fas_dvfs_decision.cpu_min_khz[2] ||
           prev_dec.cpu_max_khz[2] != ctx->fas_dvfs_decision.cpu_max_khz[2] ||
           prev_dec.cpu_min_khz[3] != ctx->fas_dvfs_decision.cpu_min_khz[3] ||
           prev_dec.cpu_max_khz[3] != ctx->fas_dvfs_decision.cpu_max_khz[3] ||
           prev_dec.bottleneck != ctx->fas_dvfs_decision.bottleneck;
}

static void apply_fas_prfcnt_dvfs_overlay(perf_ctx_t *ctx, perf_state_t target)
{
    if (!ctx || !ctx->fas_dvfs_decision_valid || !ctx->fas_dvfs_decision.active ||
        target != PERF_STATE_INTERACTION) {
        return;
    }
    const dijun_fas_dvfs_decision_t *dec = &ctx->fas_dvfs_decision;

    /* Apply strictly clamped cross-subsystem CPU bounds (whitelisted paths only) */
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        if (!ctx->clusters[i].present) {
            continue;
        }
        char chk_min[PATH_MAX], chk_max[PATH_MAX];
        snprintf(chk_min, sizeof(chk_min), "%s/scaling_min_freq", ctx->clusters[i].dir_path);
        snprintf(chk_max, sizeof(chk_max), "%s/scaling_max_freq", ctx->clusters[i].dir_path);
        if (!dijun_fas_dvfs_is_allowed_write_path(ctx->sys_root, chk_min) ||
            !dijun_fas_dvfs_is_allowed_write_path(ctx->sys_root, chk_max)) {
            continue;
        }
        apply_cluster_bounds(ctx, i, dec->cpu_min_khz[i], dec->cpu_max_khz[i]);
    }

    /* Apply strictly clamped GPU & DDR devfreq bounds */
    for (size_t i = 0; i < ctx->devfreq_count; i++) {
        devfreq_node_t *df = &ctx->devfreqs[i];
        if (!df->present) {
            continue;
        }
        char chk_min[PATH_MAX], chk_max[PATH_MAX];
        snprintf(chk_min, sizeof(chk_min), "%s/min_freq", df->dir_path);
        snprintf(chk_max, sizeof(chk_max), "%s/max_freq", df->dir_path);
        if (!dijun_fas_dvfs_is_allowed_write_path(ctx->sys_root, chk_min) ||
            !dijun_fas_dvfs_is_allowed_write_path(ctx->sys_root, chk_max)) {
            continue;
        }
        if (df->kind == DEVFREQ_KIND_GPU) {
            apply_devfreq_hz_bounds(ctx, df, dec->gpu_min_hz, dec->gpu_max_hz);
        } else if (df->kind == DEVFREQ_KIND_DDR) {
            apply_devfreq_hz_bounds(ctx, df, dec->ddr_min_hz, dec->ddr_max_hz);
        }
    }
}

static void apply_ddr_governor(perf_ctx_t *ctx, perf_state_t target)
{
    (void)target;
    /* #10S errata: both ddr_devfreq and l3_devfreq have empty get_dev_status() stubs;
     * NEVER write simple_ondemand (pins frequency at max). Enforce powersave in all states. */
    const char *gov = "powersave";
    for (size_t i = 0; i < ctx->devfreq_count; i++) {
        devfreq_node_t *df = &ctx->devfreqs[i];
        if ((df->kind == DEVFREQ_KIND_DDR || df->kind == DEVFREQ_KIND_L3) &&
            df->has_powersave && df->gov_knob.present) {
            if (write_cached_knob(ctx, &df->gov_knob, gov)) {
                ctx->ddr_gov_writes++;
            }
        }
    }
}

static void apply_perf_profile(perf_ctx_t *ctx, perf_state_t target)
{
    uint64_t c0_max = ctx->clusters[0].present ? ctx->clusters[0].cpuinfo_max_khz : 1795200ULL;
    uint64_t c2_max = ctx->clusters[1].present ? ctx->clusters[1].cpuinfo_max_khz : 1891200ULL;
    uint64_t c4_max = ctx->clusters[2].present ? ctx->clusters[2].cpuinfo_max_khz : 3398400ULL;
    uint64_t c8_max = ctx->clusters[3].present ? ctx->clusters[3].cpuinfo_max_khz : 3897600ULL;

    uint64_t c0_min = ctx->clusters[0].present ? ctx->clusters[0].cpuinfo_min_khz : 334230ULL;
    uint64_t c2_min = ctx->clusters[1].present ? ctx->clusters[1].cpuinfo_min_khz : 417790ULL;
    uint64_t c4_min = ctx->clusters[2].present ? ctx->clusters[2].cpuinfo_min_khz : 691200ULL;
    uint64_t c8_min = ctx->clusters[3].present ? ctx->clusters[3].cpuinfo_min_khz : 1891200ULL;

    apply_ddr_governor(ctx, target);
    bool was_ramp_pending = ctx->therm_ramp_pending;
    ctx->therm_ramp_pending = false;
    ctx->therm_ramp_active_now = (ctx->profile_applied_once &&
                                  target != PERF_STATE_STANDBY &&
                                  target != PERF_STATE_AOD_DOZE &&
                                  ctx->therm < THERM_EMERG &&
                                  (target == PERF_STATE_THERMAL_GUARD ||
                                   ctx->state == PERF_STATE_THERMAL_GUARD ||
                                   was_ramp_pending));
    ctx->socperf_apply_overlay = (target == PERF_STATE_INTERACTION &&
                                  ctx->socperf_target_valid &&
                                  ctx->socperf_target.active &&
                                  ctx->screen_on && !ctx->aod_doze_active &&
                                  !ctx->boot_guard_active);

    switch (target) {
    case PERF_STATE_STANDBY:
        /* Deep 5V/500mA screen-off power floor: minimize prime/mid ceilings + GPU/DDR caps */
        apply_cluster_bounds(ctx, 0, c0_min, 835200ULL);
        apply_cluster_bounds(ctx, 1, c2_min, 1017600ULL);
        apply_cluster_bounds(ctx, 2, c4_min, 1344000ULL);
        apply_cluster_bounds(ctx, 3, c8_min, c8_min);
        for (size_t i = 0; i < ctx->devfreq_count; i++) {
            unsigned max_pct = (ctx->devfreqs[i].kind == DEVFREQ_KIND_GPU) ? 20U : 35U;
            apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, max_pct);
        }
        write_cpuset_cpus_dedup(ctx, "vip",        "0-3", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
        write_cpuset_cpus_dedup(ctx, "top-app",    "0-3", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
        write_cpuset_cpus_dedup(ctx, "foreground", "0-3", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
        write_cpuset_cpus_dedup(ctx, "background", "0-1", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 0,  &ctx->last_top_uclamp_min);
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 30, &ctx->last_top_uclamp_max);
        write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 0,  &ctx->last_fg_uclamp_min);
        write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 15, &ctx->last_bg_uclamp_max);
        break;

    case PERF_STATE_AOD_DOZE:
        /* Low-power 30Hz AP-DOZE / AOD envelope: smooth clock redraw on A520/A725, zero X925 ramp.
         * R4P10-W5 P0: Fixed illegal policy4 1536000 -> verified 650mV sweetspot 1555200 kHz. */
        apply_cluster_bounds(ctx, 0, c0_min, 1036800ULL);
        apply_cluster_bounds(ctx, 1, c2_min, 1200000ULL);
        apply_cluster_bounds(ctx, 2, c4_min, O1_P4_SWEET_650MV_KHZ);
        apply_cluster_bounds(ctx, 3, c8_min, c8_min);
        for (size_t i = 0; i < ctx->devfreq_count; i++) {
            unsigned max_pct = (ctx->devfreqs[i].kind == DEVFREQ_KIND_GPU) ? 25U : 35U;
            apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, max_pct);
        }
        write_cpuset_cpus_dedup(ctx, "vip",        "0-5", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
        write_cpuset_cpus_dedup(ctx, "top-app",    "0-5", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
        write_cpuset_cpus_dedup(ctx, "foreground", "0-3", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
        write_cpuset_cpus_dedup(ctx, "background", "0-1", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 0,  &ctx->last_top_uclamp_min);
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 35, &ctx->last_top_uclamp_max);
        write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 0,  &ctx->last_fg_uclamp_min);
        write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 15, &ctx->last_bg_uclamp_max);
        break;

    case PERF_STATE_IDLE: {
        perf_mode_t eff_mode = effective_perf_mode(ctx);
        if (eff_mode == PERF_MODE_POWERSAVE) {
            apply_cluster_bounds(ctx, 0, c0_min, 1411200ULL);
            apply_cluster_bounds(ctx, 1, c2_min, 1536000ULL);
            apply_cluster_bounds(ctx, 2, c4_min, 2083200ULL);
            apply_cluster_bounds(ctx, 3, c8_min, 2198400ULL);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, 60U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "0-7", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-7", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-5", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 0,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 65, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 0,  &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 30, &ctx->last_bg_uclamp_max);
        } else if (eff_mode == PERF_MODE_PERFORMANCE) {
            apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
            apply_cluster_bounds(ctx, 1, O1_P2_SWEET_650MV_KHZ, c2_max);
            apply_cluster_bounds(ctx, 2, O1_P4_SWEET_650MV_KHZ, c4_max);
            apply_cluster_bounds(ctx, 3, O1_P8_SWEET_750MV_KHZ, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], 30U, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-7", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 25,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 10,  &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 45,  &ctx->last_bg_uclamp_max);
        } else if (eff_mode == PERF_MODE_MONSTER) {
            apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
            apply_cluster_bounds(ctx, 1, O1_P2_SWEET_650MV_KHZ, c2_max);
            apply_cluster_bounds(ctx, 2, O1_P4_SWEET_850MV_KHZ, c4_max);
            apply_cluster_bounds(ctx, 3, O1_P8_SWEET_850MV_KHZ, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], 75U, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-9", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 75,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 30,  &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 50,  &ctx->last_bg_uclamp_max);
        } else {
            /* Balanced screen-on idle:
             *   - Enforce policy0 1228.8 MHz (650mV sweetspot) screen-on anti-starvation floor;
             *   - Keep GPU floor at opp[0] to preserve Mali-G925 52-208MHz dynamic vfreq core-off;
             *   - Under powersave governor (empty get_dev_status stubs), lift DDR/L3 min_freq
             *     modestly when cool (THERM_NORMAL), dropping back to opp[0] on THERM_WARN+. */
            apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
            apply_cluster_bounds(ctx, 1, c2_min, c2_max);
            apply_cluster_bounds(ctx, 2, c4_min, c4_max);
            apply_cluster_bounds(ctx, 3, c8_min, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                unsigned min_pct = 0U;
                if (ctx->therm == THERM_NORMAL) {
                    if (ctx->devfreqs[i].kind == DEVFREQ_KIND_DDR) {
                        min_pct = DEVFREQ_BAL_IDLE_DDR_MIN_PCT;
                    } else if (ctx->devfreqs[i].kind == DEVFREQ_KIND_L3) {
                        min_pct = DEVFREQ_BAL_IDLE_L3_MIN_PCT;
                    }
                }
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], min_pct, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-7", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 5,   &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 0,   &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 40,  &ctx->last_bg_uclamp_max);
        }
        break;
    }

    case PERF_STATE_INTERACTION: {
        perf_mode_t eff_mode = effective_perf_mode(ctx);
        bool fas_dvfs_owns_freq = (ctx->fas_dvfs_decision_valid &&
                                   ctx->fas_dvfs_decision.active &&
                                   eff_mode != PERF_MODE_POWERSAVE);
        if (eff_mode == PERF_MODE_POWERSAVE) {
            apply_cluster_bounds(ctx, 0, 835200ULL,  1411200ULL);
            apply_cluster_bounds(ctx, 1, 1017600ULL, 1536000ULL);
            apply_cluster_bounds(ctx, 2, 1728000ULL, 2380800ULL);
            apply_cluster_bounds(ctx, 3, c8_min,     2400000ULL);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], 25U, 65U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "0-7", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-7", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-5", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 15, &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 70, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 5,  &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 30, &ctx->last_bg_uclamp_max);
        } else if (eff_mode == PERF_MODE_PERFORMANCE) {
            if (!fas_dvfs_owns_freq) {
                apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
                apply_cluster_bounds(ctx, 1, O1_P2_SWEET_650MV_KHZ, c2_max);
                apply_cluster_bounds(ctx, 2, O1_P4_SWEET_850MV_KHZ, c4_max);
                apply_cluster_bounds(ctx, 3, O1_P8_SWEET_850MV_KHZ, c8_max);
            }
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                if (fas_dvfs_owns_freq && ctx->devfreqs[i].kind != DEVFREQ_KIND_L3) {
                    continue;
                }
                unsigned min_pct = 60U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_GPU) min_pct = 67U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_DDR) min_pct = 60U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_L3)  min_pct = 65U;
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], min_pct, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-7", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 60,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 25,  &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 35,  &ctx->last_bg_uclamp_max);
        } else if (eff_mode == PERF_MODE_MONSTER) {
            if (!fas_dvfs_owns_freq) {
                apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
                apply_cluster_bounds(ctx, 1, O1_P2_SWEET_650MV_KHZ, c2_max);
                apply_cluster_bounds(ctx, 2, O1_P4_SWEET_950MV_KHZ, c4_max);
                apply_cluster_bounds(ctx, 3, O1_P8_SWEET_950MV_KHZ, c8_max);
            }
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                if (fas_dvfs_owns_freq && ctx->devfreqs[i].kind != DEVFREQ_KIND_L3) {
                    continue;
                }
                unsigned min_pct = 80U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_GPU) min_pct = 80U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_DDR) min_pct = 75U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_L3)  min_pct = 80U;
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], min_pct, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-9", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 85,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 35,  &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 40,  &ctx->last_bg_uclamp_max);
        } else {
            /*
             * Balanced interaction (touch / render / Celia AI burst):
             *   - Keep CPU floors elastic for kernel touch_boost + WALT + xres;
             *   - Keep GPU floor at opp[0] (dynamic governor handles Mali-G925 ramp & vfreq);
             *   - Under powersave governor (empty get_dev_status stubs on XRING O1), raise
             *     DDR (~3608 MHz at 45%) & L3 (~55% OPP) min_freq floor during active interaction
             *     while cool, step down to 22% on THERM_WARN, and strictly clamp to thermd ceiling.
             * When fas_dvfs owns INTERACTION frequency actuation, skip CPU/GPU/DDR stock writes
             * here so apply_fas_prfcnt_dvfs_overlay() performs the single authoritative write.
             */
            if (!fas_dvfs_owns_freq) {
                apply_cluster_bounds(ctx, 0, O1_P0_SWEET_650MV_KHZ, c0_max);
                apply_cluster_bounds(ctx, 1, c2_min, c2_max);
                apply_cluster_bounds(ctx, 2, c4_min, c4_max);
                apply_cluster_bounds(ctx, 3, c8_min, c8_max);
            }
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                if (fas_dvfs_owns_freq && ctx->devfreqs[i].kind != DEVFREQ_KIND_L3) {
                    continue;
                }
                unsigned min_pct = 0U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_DDR) {
                    min_pct = (ctx->therm == THERM_NORMAL) ? DEVFREQ_BAL_INTER_DDR_MIN_PCT
                            : ((ctx->therm == THERM_WARN)  ? DEVFREQ_BAL_IDLE_DDR_MIN_PCT : 0U);
                } else if (ctx->devfreqs[i].kind == DEVFREQ_KIND_L3) {
                    min_pct = (ctx->therm == THERM_NORMAL) ? DEVFREQ_BAL_INTER_L3_MIN_PCT
                            : ((ctx->therm == THERM_WARN)  ? DEVFREQ_BAL_IDLE_L3_MIN_PCT : 0U);
                }
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], min_pct, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-7", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 15,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 5,   &ctx->last_fg_uclamp_min);
            write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 35,  &ctx->last_bg_uclamp_max);
        }
        break;
    }

    case PERF_STATE_THERMAL_GUARD:
    default: {
        bool emerg = (ctx->therm >= THERM_EMERG);
        bool crit  = (ctx->therm >= THERM_CRIT);
        apply_cluster_bounds(ctx, 0, emerg ? c0_min : O1_P0_SWEET_650MV_KHZ, emerg ? 1411200ULL : c0_max);
        apply_cluster_bounds(ctx, 1, c2_min, emerg ? O1_P2_SWEET_650MV_KHZ : c2_max);
        apply_cluster_bounds(ctx, 2, c4_min, emerg ? O1_P4_SWEET_750MV_KHZ : (crit ? O1_P4_SWEET_850MV_KHZ : O1_P4_SWEET_950MV_KHZ));
        apply_cluster_bounds(ctx, 3, c8_min, emerg ? O1_P8_SWEET_750MV_KHZ : (crit ? O1_P8_SWEET_850MV_KHZ : O1_P8_SWEET_950MV_KHZ));
        for (size_t i = 0; i < ctx->devfreq_count; i++) {
            unsigned max_pct = emerg ? 35U : (crit ? 65U : 85U);
            apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, max_pct);
        }
        write_cpuset_cpus_dedup(ctx, "vip",        emerg ? "0-7" : "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
        write_cpuset_cpus_dedup(ctx, "top-app",    emerg ? "0-7" : "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
        write_cpuset_cpus_dedup(ctx, "foreground", crit  ? "0-5" : "0-7", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
        write_cpuset_cpus_dedup(ctx, "background", "0-2",                 ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 0,  &ctx->last_top_uclamp_min);
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", emerg ? 55 : (crit ? 80 : 90), &ctx->last_top_uclamp_max);
        write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 0,  &ctx->last_fg_uclamp_min);
        write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 20, &ctx->last_bg_uclamp_max);
        break;
    }
    }
    if (ctx->fas_dvfs_decision_valid && ctx->fas_dvfs_decision.active) {
        apply_fas_prfcnt_dvfs_overlay(ctx, target);
    } else {
        apply_pure_p_fas_overlay(ctx, target, c0_max, c4_max, c8_max);
    }
    ctx->socperf_apply_overlay = false;
    ctx->therm_ramp_active_now = false;
    apply_walt_xres_gpu_policy(ctx, target);
    apply_mpam_policy(ctx, target);
}

static void write_status_snapshot_path(const perf_ctx_t *ctx, const char *target_path)
{
    if (!target_path || target_path[0] == '\0' || ctx->dry_run) {
        return;
    }

    dijun_fas_dvfs_telemetry_t fdt;
    memset(&fdt, 0, sizeof(fdt));
    dijun_fas_dvfs_get_telemetry((dijun_fas_dvfs_t *)(uintptr_t)&ctx->fas_dvfs, &fdt);
    bool prfcnt_open = false;
    uint64_t prfcnt_samples_ok = 0ULL;
    dijun_mali_prfcnt_get_stats((dijun_mali_prfcnt_t *)(uintptr_t)&ctx->mali_prfcnt,
                                &prfcnt_open, &prfcnt_samples_ok);

    char body[8192];
    int len = snprintf(
        body, sizeof(body),
        "version=%s\n"
        "build_tag=%s\n"
        "state=%s\n"
        "perf_mode=%s\n"
        "perf_mode_reloads=%" PRIu64 "\n"
        "refresh_mode=%s\n"
        "refresh_target_id=%d\n"
        "refresh_applied_id=%d\n"
        "refresh_reloads=%" PRIu64 "\n"
        "refresh_applies=%" PRIu64 "\n"
        "refresh_bri0_skips=%" PRIu64 "\n"
        "screen_on=%d\n"
        "dsi_disabled=%d\n"
        "aod_doze_active=%d\n"
        "frame_busy=%d\n"
        "wifi_ps_enabled=%d\n"
        "wifi_iface_up=%d\n"
        "wifi_ps_state=%s\n"
        "wifi_ps_debounce_ms=%" PRIu64 "\n"
        "wifi_ps_on_calls=%" PRIu64 "\n"
        "wifi_ps_off_calls=%" PRIu64 "\n"
        "wifi_ps_debounce_aborts=%" PRIu64 "\n"
        "wifi_ps_fail_count=%" PRIu64 "\n"
        "wifi_ps_consec_fails=%u\n"
        "wifi_ps_ifdown_skips=%" PRIu64 "\n"
        "wifi_ps_backoff_skips=%" PRIu64 "\n"
        "wifi_ps_tp_blocks=%" PRIu64 "\n"
        "wifi_ps_last_bps=%" PRIu64 "\n"
        "thermal_level=%d\n"
        "max_temp_mc=%d\n"
        "present_clusters=%zu\n"
        "policy0_min_khz=%" PRIu64 "\n"
        "policy0_max_khz=%" PRIu64 "\n"
        "policy2_min_khz=%" PRIu64 "\n"
        "policy2_max_khz=%" PRIu64 "\n"
        "policy4_min_khz=%" PRIu64 "\n"
        "policy4_max_khz=%" PRIu64 "\n"
        "policy8_min_khz=%" PRIu64 "\n"
        "policy8_max_khz=%" PRIu64 "\n"
        "devfreq_count=%zu\n"
        "devfreq_gpu=%d\n"
        "devfreq_ddr=%d\n"
        "devfreq_l3=%d\n"
        "gpu_min_hz=%" PRIu64 "\n"
        "gpu_max_hz=%" PRIu64 "\n"
        "ddr_min_hz=%" PRIu64 "\n"
        "l3_min_hz=%" PRIu64 "\n"
        "walt_ready=%d\n"
        "xres_ready=%d\n"
        "gpu_dyn_policy_ready=%d\n"
        "walt_writes=%" PRIu64 "\n"
        "walt_thermal_writes=%" PRIu64 "\n"
        "xres_writes=%" PRIu64 "\n"
        "gpu_policy_writes=%" PRIu64 "\n"
        "gpu_polling_writes=%" PRIu64 "\n"
        "heaps_64k_prewarmed=%d\n"
        "boot_500ma_cleared=%d\n"
        "thermd_online=%d\n"
        "vip_cpus=%s\n"
        "rs_pid=%d\n"
        "composer_pid=%d\n"
        "sceneboard_pid=%d\n"
        "focus_app_pid=%d\n"
        "bound_vip_tids=%u\n"
        "bound_bg_pids=%u\n"
        "proc_scan_count=%" PRIu64 "\n"
        "transitions=%" PRIu64 "\n"
        "touch_bursts=%" PRIu64 "\n"
        "render_bursts=%" PRIu64 "\n"
        "standby_spurious_input_drops=%" PRIu64 "\n"
        "standby_poll_ms=%d\n"
        "usb_online=%d\n"
        "ext_power_online=%d\n"
        "audio_active=%d\n"
        "wakelock_held=%d\n"
        "s2idle_ready=%d\n"
        "s2idle_entries=%" PRIu64 "\n"
        "s2idle_poll_infinite_waits=%" PRIu64 "\n"
        "standby_therm_skips=%" PRIu64 "\n"
        "sysfs_writes=%" PRIu64 "\n"
        "sysfs_dedup_hits=%" PRIu64 "\n"
        "cgroup_dedup_hits=%" PRIu64 "\n"
        "ddr_gov_writes=%" PRIu64 "\n"
        "therm_sample_count=%" PRIu64 "\n"
        "therm_zone_reads=%" PRIu64 "\n"
        "touch_fastpath_coalesced=%" PRIu64 "\n"
        "proc_fast_verify_count=%" PRIu64 "\n"
        "boot_completed=%d\n"
        "boot_guard_active=%d\n"
        "boot_guard_timed_out=%d\n"
        "boot_guard_blocks=%" PRIu64 "\n"
        "arch_rev=r4p10-w5\n"
        "zones_bound=%zu\n"
        "ignored_zones=%u\n"
        "quiet_bound=%d\n"
        "batt_bound=%d\n"
        "quiet_mc=%d\n"
        "pcb_mc=%d\n"
        "batt_mc=%d\n"
        "die_mc=%d\n"
        "conn_mc=%d\n"
        "mpam_ready=%d\n"
        "mpam_bg_cpbm=%s\n"
        "game_bridge_active=%d\n"
        "walt_rtg_tid=%d\n"
        "bypass_hint=%d\n"
        "fas_active=%d\n"
        "fas_offset=%d\n"
        "fas_hz=%u\n"
        "fas_jank_jumps=%" PRIu64 "\n"
        "eff_mc=%d\n"
        "pred_mc=%d\n"
        "ztt_pct=%d\n"
        "cooler_clip=%d\n"
        "disp_bl_cap=%d\n"
        "disp_hz_cap=%d\n"
        "perf_hb_mono_ms=%" PRIu64 "\n"
        "perf_hb_ttl_ms=%u\n"
        "tz_valid_mask=0x%" PRIx64 "\n"
        "tz_recognized=%u\n"
        "tz_valid=%u\n"
        "tz_missing=%u\n"
        "tz_dup=%u\n"
        "socperf_rx_rev=%s\n"
        "socperf_rx_fd=%d\n"
        "socperf_scene=%s\n"
        "socperf_active=%d\n"
        "socperf_packets_ok=%" PRIu64 "\n"
        "socperf_rejected_malformed=%" PRIu64 "\n"
        "socperf_rejected_uid=%" PRIu64 "\n"
        "socperf_therm_clamps=%" PRIu64 "\n"
        "socperf_epoll_wakeups=%" PRIu64 "\n"
        "socperf_flushed_screen_off=%" PRIu64 "\n"
        "idle_maint_rev=%s\n"
        "idle_maint_active=%d\n"
        "idle_maint_triggers=%" PRIu64 "\n"
        "idle_maint_aborts=%" PRIu64 "\n"
        "idle_maint_gc_resets=%" PRIu64 "\n"
        "idle_maint_gc_reset_fails=%" PRIu64 "\n"
        "idle_maint_fails=%" PRIu64 "\n"
        "local_heavy_gpu=%d\n"
        "local_heavy_gpu_entries=%" PRIu64 "\n"
        "gpu_util_pct=%u\n"
        "gpu_norm_util_pct=%u\n"
        "gpu_cur_freq_hz=%" PRIu64 "\n"
        "skin_daily_warn_mc=%d\n"
        "skin_daily_crit_mc=%d\n"
        "pcb_emerg_mc=%d\n"
        "emerg_hyst_mc=%d\n"
        "therm_smooth=%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n"
        "fas_dvfs=%d,%d,%d,%s\n",
        PERF_DAEMON_VERSION,
        PERF_DAEMON_BUILD_TAG,
        perf_state_name(ctx->state),
        perf_mode_name(ctx->perf_mode),
        ctx->perf_mode_reloads,
        refresh_mode_name(ctx->refresh_mode),
        (int)ctx->refresh_mode,
        ctx->refresh_applied_id,
        ctx->refresh_reloads,
        ctx->refresh_applies,
        ctx->refresh_bri0_skips,
        ctx->screen_on ? 1 : 0,
        ctx->dsi_disabled ? 1 : 0,
        ctx->aod_doze_active ? 1 : 0,
        ctx->frame_busy ? 1 : 0,
        ctx->wifi_ps_enabled ? 1 : 0,
        ctx->wifi_iface_up ? 1 : 0,
        wifi_ps_state_name(ctx->wifi_ps_state),
        ctx->wifi_ps_debounce_ms,
        ctx->wifi_ps_on_calls,
        ctx->wifi_ps_off_calls,
        ctx->wifi_ps_debounce_aborts,
        ctx->wifi_ps_fail_count,
        ctx->wifi_ps_consec_fails,
        ctx->wifi_ps_ifdown_skips,
        ctx->wifi_ps_backoff_skips,
        ctx->wifi_ps_tp_blocks,
        ctx->wifi_ps_last_bps,
        (int)ctx->therm,
        ctx->max_temp_mc,
        ctx->present_clusters,
        ctx->clusters[0].last_written_min_khz, ctx->clusters[0].last_written_max_khz,
        ctx->clusters[1].last_written_min_khz, ctx->clusters[1].last_written_max_khz,
        ctx->clusters[2].last_written_min_khz, ctx->clusters[2].last_written_max_khz,
        ctx->clusters[3].last_written_min_khz, ctx->clusters[3].last_written_max_khz,
        ctx->devfreq_count,
        ctx->devfreq_gpu_present ? 1 : 0,
        ctx->devfreq_ddr_present ? 1 : 0,
        ctx->devfreq_l3_present ? 1 : 0,
        (ctx->devfreq_count > 0 && ctx->devfreqs[0].kind == DEVFREQ_KIND_GPU) ? ctx->devfreqs[0].last_written_min_hz :
            ((ctx->devfreq_count > 1 && ctx->devfreqs[1].kind == DEVFREQ_KIND_GPU) ? ctx->devfreqs[1].last_written_min_hz :
             ((ctx->devfreq_count > 2 && ctx->devfreqs[2].kind == DEVFREQ_KIND_GPU) ? ctx->devfreqs[2].last_written_min_hz : (uint64_t)0)),
        (ctx->devfreq_count > 0 && ctx->devfreqs[0].kind == DEVFREQ_KIND_GPU) ? ctx->devfreqs[0].last_written_max_hz :
            ((ctx->devfreq_count > 1 && ctx->devfreqs[1].kind == DEVFREQ_KIND_GPU) ? ctx->devfreqs[1].last_written_max_hz :
             ((ctx->devfreq_count > 2 && ctx->devfreqs[2].kind == DEVFREQ_KIND_GPU) ? ctx->devfreqs[2].last_written_max_hz : (uint64_t)0)),
        (ctx->devfreq_count > 0 && ctx->devfreqs[0].kind == DEVFREQ_KIND_DDR) ? ctx->devfreqs[0].last_written_min_hz :
            ((ctx->devfreq_count > 1 && ctx->devfreqs[1].kind == DEVFREQ_KIND_DDR) ? ctx->devfreqs[1].last_written_min_hz :
             ((ctx->devfreq_count > 2 && ctx->devfreqs[2].kind == DEVFREQ_KIND_DDR) ? ctx->devfreqs[2].last_written_min_hz : (uint64_t)0)),
        (ctx->devfreq_count > 0 && ctx->devfreqs[0].kind == DEVFREQ_KIND_L3) ? ctx->devfreqs[0].last_written_min_hz :
            ((ctx->devfreq_count > 1 && ctx->devfreqs[1].kind == DEVFREQ_KIND_L3) ? ctx->devfreqs[1].last_written_min_hz :
             ((ctx->devfreq_count > 2 && ctx->devfreqs[2].kind == DEVFREQ_KIND_L3) ? ctx->devfreqs[2].last_written_min_hz : (uint64_t)0)),
        ctx->walt_ready ? 1 : 0,
        ctx->xres_ready ? 1 : 0,
        ctx->gpu_dyn_policy.present ? 1 : 0,
        ctx->walt_writes,
        ctx->walt_thermal_writes,
        ctx->xres_writes,
        ctx->gpu_policy_writes,
        ctx->gpu_polling_writes,
        ctx->heaps_64k_prewarmed ? 1 : 0,
        ctx->boot_500ma_cleared ? 1 : 0,
        ctx->thermd_online ? 1 : 0,
        ctx->last_vip_cpus[0] ? ctx->last_vip_cpus : "4-9",
        (int)ctx->cached_rs_pid,
        (int)ctx->cached_composer_pid,
        (int)ctx->cached_sceneboard_pid,
        (int)ctx->cached_focus_app_pid,
        ctx->bound_vip_tids,
        ctx->bound_bg_pids,
        ctx->proc_scan_count,
        ctx->transitions,
        ctx->touch_bursts,
        ctx->render_bursts,
        ctx->standby_spurious_input_drops,
        ctx->poll_standby_ms,
        ctx->usb_online ? 1 : 0,
        ctx->ext_power_online ? 1 : 0,
        ctx->audio_active ? 1 : 0,
        ctx->wakelock_held ? 1 : 0,
        ctx->s2idle_ready ? 1 : 0,
        ctx->s2idle_entries,
        ctx->s2idle_poll_infinite_waits,
        ctx->standby_therm_skips,
        ctx->sysfs_writes,
        ctx->sysfs_dedup_hits,
        ctx->cgroup_dedup_hits,
        ctx->ddr_gov_writes,
        ctx->therm_sample_count,
        ctx->therm_zone_reads,
        ctx->touch_fastpath_coalesced,
        ctx->proc_fast_verify_count,
        ctx->boot_completed ? 1 : 0,
        ctx->boot_guard_active ? 1 : 0,
        ctx->boot_guard_timed_out ? 1 : 0,
        ctx->boot_guard_blocks,
        ctx->sensor_count,
        ctx->ignored_thermal_zones,
        ctx->quiet_therm_bound ? 1 : 0,
        ctx->battery_bound ? 1 : 0,
        (ctx->quiet_temp_mc != TEMP_INVALID_MC) ? ctx->quiet_temp_mc : -1,
        (ctx->pcb_temp_mc != TEMP_INVALID_MC) ? ctx->pcb_temp_mc : -1,
        (ctx->batt_temp_mc != TEMP_INVALID_MC) ? ctx->batt_temp_mc : -1,
        (ctx->die_temp_mc != TEMP_INVALID_MC) ? ctx->die_temp_mc : -1,
        (ctx->conn_temp_mc != TEMP_INVALID_MC) ? ctx->conn_temp_mc : -1,
        ctx->mpam_ready ? 1 : 0,
        ctx->last_mpam_bg_cpbm[0] ? ctx->last_mpam_bg_cpbm : "none",
        ctx->game_bridge_active ? 1 : 0,
        ctx->walt_rtg_bound_tid,
        ctx->bypass_hint_active ? 1 : 0,
        ctx->fas_stream_active ? 1 : 0,
        ctx->fas_opp_offset,
        ctx->fas_active_hz,
        ctx->fas_jank_jumps,
        (ctx->eff_skin_mc != TEMP_INVALID_MC) ? ctx->eff_skin_mc : -1,
        (ctx->pred_skin_mc != TEMP_INVALID_MC) ? ctx->pred_skin_mc : -1,
        ctx->ztt_budget_pct,
        ctx->cooler_clip_active ? 1 : 0,
        ctx->disp_bl_cap_pct,
        ctx->disp_hz_cap,
        ctx->perf_hb_mono_ms,
        ctx->perf_hb_ttl_ms,
        ctx->tz_valid_mask,
        ctx->tz_recognized_count,
        ctx->tz_valid_count,
        ctx->tz_missing_count,
        ctx->tz_duplicate_count,
        PERF_SOCPERF_RX_REV,
        ctx->socperf_rx.fd,
        dijun_socperf_scene_name(ctx->socperf_target_valid ? ctx->socperf_target.scene : DIJUN_SP_SCENE_NONE),
        (ctx->socperf_target_valid && ctx->socperf_target.active) ? 1 : 0,
        ctx->socperf_rx.rx_packets_ok,
        ctx->socperf_rx.rx_rejected_malformed,
        ctx->socperf_rx.rx_rejected_uid,
        ctx->socperf_rx.rx_therm_clamps,
        ctx->socperf_epoll_wakeups,
        ctx->socperf_rx.rx_flushed_screen_off,
        PERF_IDLE_MAINT_REV,
        ctx->idle_maint_active ? 1 : 0,
        ctx->idle_maint_triggers,
        ctx->idle_maint_aborts,
        ctx->idle_maint_gc_resets,
        ctx->idle_maint_gc_reset_fails,
        ctx->idle_maint_fail_count,
        ctx->local_heavy_gpu_active ? 1 : 0,
        ctx->local_heavy_gpu_entries,
        ctx->last_gpu_util_pct,
        ctx->last_gpu_norm_util_pct,
        ctx->last_gpu_cur_freq_hz,
        TEMP_SKIN_DAILY_WARN_MC,
        TEMP_SKIN_DAILY_CRIT_MC,
        TEMP_PCB_EMERG_MC,
        TEMP_EMERG_HYST_MC,
        ctx->thermal_aware_opt_in ? 1 : 0,
        ctx->thermal_aware_opt_in ? TEMP_SKIN_CRIT_HYST_OPTIN_MC : TEMP_SKIN_CRIT_HYST_MC,
        (uint64_t)(ctx->thermal_aware_opt_in ? THERM_OPTIN_DEBOUNCE_MS : THERM_TRANSITION_DEBOUNCE_MS),
        ctx->therm_debounce_skips,
        ctx->therm_ramp_steps,
        ctx->fas_therm_suppressed_jumps,
        fdt.enabled ? 1 : 0,
        (ctx->fas_dvfs_decision_valid && ctx->fas_dvfs_decision.active) ? 1 : 0,
        prfcnt_open ? 1 : 0,
        dijun_fas_bottleneck_name(fdt.last_bottleneck));
    if (len <= 0 || (size_t)len >= sizeof(body)) {
        return;
    }
    (void)write_atomic_file_mode(target_path, body, (size_t)len, 0664, 0002);

    /* Only emit sibling fas_dvfs.status on primary status_path while enabled (stop on stock rollback) */
    if (fdt.enabled && strcmp(target_path, ctx->status_path) == 0) {
        char fas_path[PATH_MAX];
        const char *slash = strrchr(target_path, '/');
        if (slash) {
            size_t dir_len = (size_t)(slash - target_path);
            if (dir_len + 16U < sizeof(fas_path)) {
                memcpy(fas_path, target_path, dir_len);
                snprintf(fas_path + dir_len, sizeof(fas_path) - dir_len, "/fas_dvfs.status");
            } else {
                fas_path[0] = '\0';
            }
        } else {
            snprintf(fas_path, sizeof(fas_path), "fas_dvfs.status");
        }
        if (fas_path[0] != '\0') {
            char fbody[1024];
            int flen = snprintf(
                fbody, sizeof(fbody),
                "fas_dvfs_rev=%s\n"
                "fas_dvfs_enabled=%d\n"
                "fas_dvfs_active=%d\n"
                "fas_dvfs_bn=%s\n"
                "fas_dvfs_thermd_clamps=%" PRIu64 "\n"
                "fas_dvfs_fail_safe=%d\n"
                "fas_dvfs_thermal_yield=%d\n"
                "fas_dvfs_oom_events=%" PRIu64 "\n"
                "fas_dvfs_flush_spikes=%" PRIu64 "\n"
                "prfcnt_open=%d\n"
                "prfcnt_samples_ok=%" PRIu64 "\n"
                "prfcnt_gpu_pm=%u\n"
                "prfcnt_sc_pm=%u\n"
                "prfcnt_l2_pm=%u\n"
                "prfcnt_flush_pm=%u\n"
                "prfcnt_oom_stall=%" PRIu64 "\n",
                PERF_FAS_DVFS_REV,
                fdt.enabled ? 1 : 0,
                (ctx->fas_dvfs_decision_valid && ctx->fas_dvfs_decision.active) ? 1 : 0,
                dijun_fas_bottleneck_name(fdt.last_bottleneck),
                fdt.thermd_clamp_events,
                (ctx->fas_dvfs_decision_valid && ctx->fas_dvfs_decision.fail_safe_active) ? 1 : 0,
                (ctx->fas_dvfs_decision_valid && ctx->fas_dvfs_decision.thermal_yield_active) ? 1 : 0,
                fdt.oom_stall_events,
                fdt.cache_flush_spike_events,
                prfcnt_open ? 1 : 0,
                prfcnt_samples_ok,
                ctx->last_prfcnt_sample.gpu_active_permille,
                ctx->last_prfcnt_sample.shader_active_permille,
                ctx->last_prfcnt_sample.l2_bw_pressure_permille,
                ctx->last_prfcnt_sample.cache_flush_permille,
                ctx->last_prfcnt_sample.oom_stall);
            if (flen > 0 && (size_t)flen < sizeof(fbody)) {
                (void)write_atomic_file_mode(fas_path, fbody, (size_t)flen, 0664, 0002);
            }
        }
    }
}

static void maybe_write_status(perf_ctx_t *ctx, uint64_t now_ms, bool force)
{
    if (!force && ctx->s2idle_ready && ctx->state == PERF_STATE_STANDBY) {
        return;
    }
    uint64_t hb_ms = (ctx->state == PERF_STATE_STANDBY || ctx->state == PERF_STATE_AOD_DOZE)
                         ? STANDBY_HEARTBEAT_MS
                         : STATUS_HEARTBEAT_MS;
    if (!force && (now_ms - ctx->last_status_write_ms) < hb_ms) {
        return;
    }
    ctx->last_status_write_ms = now_ms;
    write_status_snapshot_path(ctx, ctx->status_path);
    if (ctx->mirror_legacy_status && ctx->sys_root[0] == '\0') {
        write_status_snapshot_path(ctx, LEGACY_STATUS_PATH);
    }
}

/* ---------- 5. Single Deterministic Step (Testable under ASan + TSan) ---------- */

static int dijun_perf_daemon_init_ex(perf_ctx_t *ctx, const char *sys_root_opt,
                                     const char *socperf_sock_opt, bool no_socperf_rx)
{
    if (!ctx) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    ctx->socperf_rx_disabled = no_socperf_rx;

    if (sys_root_opt && sys_root_opt[0] != '\0') {
        snprintf(ctx->sys_root, sizeof(ctx->sys_root), "%s", sys_root_opt);
        snprintf(ctx->log_path, sizeof(ctx->log_path), "%s/perf_daemon.log", sys_root_opt);
        snprintf(ctx->status_path, sizeof(ctx->status_path), "%s/perf_daemon.status", sys_root_opt);
        ctx->mirror_legacy_status = false;
    } else {
        ctx->sys_root[0] = '\0';
        snprintf(ctx->log_path, sizeof(ctx->log_path), "%s", DEFAULT_LOG_PATH);
        snprintf(ctx->status_path, sizeof(ctx->status_path), "%s", DEFAULT_STATUS_PATH);
        ctx->mirror_legacy_status = true;
    }

    ctx->boost_hold_ms = DEFAULT_BOOST_HOLD_MS;
    ctx->render_hold_ms = DEFAULT_RENDER_HOLD_MS;
    ctx->poll_active_ms = DEFAULT_POLL_ACTIVE_MS;
    ctx->poll_aod_ms = DEFAULT_POLL_AOD_MS;
    ctx->poll_standby_ms = DEFAULT_POLL_STANDBY_MS;
    ctx->state = PERF_STATE_UNINIT;
    ctx->perf_mode = PERF_MODE_BALANCE;
    ctx->refresh_mode = REFRESH_MODE_SMART;
    ctx->refresh_applied_id = 0;
    ctx->inotify_fd = -1;
    ctx->inotify_wd = -1;
    ctx->uevent_fd = -1;
    ctx->socperf_rx.fd = -1;
    ctx->walt_rtg_enabled = true;
    ctx->walt_rtg_fd = -1;
    ctx->game_bridge_perf_mode_val = 1U;
    ctx->max_temp_mc = TEMP_INVALID_MC;
    ctx->max_skin_mc = TEMP_INVALID_MC;
    ctx->quiet_temp_mc = TEMP_INVALID_MC;
    ctx->pcb_temp_mc = TEMP_INVALID_MC;
    ctx->batt_temp_mc = TEMP_INVALID_MC;
    ctx->die_temp_mc = TEMP_INVALID_MC;
    ctx->gpu_die_temp_mc = TEMP_INVALID_MC;
    ctx->npu_die_temp_mc = TEMP_INVALID_MC;
    ctx->conn_temp_mc = TEMP_INVALID_MC;
    ctx->flash_temp_mc = TEMP_INVALID_MC;
    ctx->aux_board_temp_mc = TEMP_INVALID_MC;
    ctx->eff_skin_mc = TEMP_INVALID_MC;
    ctx->pred_skin_mc = TEMP_INVALID_MC;
    ctx->thermd_skin_temp_mc = TEMP_INVALID_MC;
    build_path(ctx, ctx->perf_mode_path, sizeof(ctx->perf_mode_path), DEFAULT_PERF_MODE_PATH);
    build_path(ctx, ctx->refresh_mode_path, sizeof(ctx->refresh_mode_path), DEFAULT_REFRESH_MODE_PATH);
    build_path(ctx, ctx->wifi_ps_conf_path, sizeof(ctx->wifi_ps_conf_path), DEFAULT_WIFI_PS_CONF_PATH);
    build_path(ctx, ctx->thermd_ceiling_path, sizeof(ctx->thermd_ceiling_path), DEFAULT_THERM_CEILING_PATH);
    build_path(ctx, ctx->thermal_aware_optin_path, sizeof(ctx->thermal_aware_optin_path), DEFAULT_THERMAL_AWARE_OPTIN_PATH);
    build_path(ctx, ctx->fas_dvfs_conf_path, sizeof(ctx->fas_dvfs_conf_path), DEFAULT_FAS_DVFS_CONF_PATH);
    build_path(ctx, ctx->game_bridge_path, sizeof(ctx->game_bridge_path), DEFAULT_GAME_BRIDGE_PATH);
    build_path(ctx, ctx->ft_mmap_path, sizeof(ctx->ft_mmap_path), DEFAULT_FRAME_TELEM_PATH);
    {
        const char *env_optin = getenv(DIJUN_THERMAL_AWARE_OPTIN_ENV);
        bool optin_en = false;
        if (env_optin && parse_optin_bool_token(env_optin, &optin_en)) {
            ctx->thermal_aware_optin_env_default = optin_en;
            ctx->thermal_aware_opt_in = optin_en;
        }
    }
    dijun_mali_prfcnt_init(&ctx->mali_prfcnt);
    dijun_mali_prfcnt_cfg_default(&ctx->mali_prfcnt_cfg);
    (void)dijun_fas_dvfs_init(&ctx->fas_dvfs);
    {
        const char *env_fas = getenv(DIJUN_FAS_DVFS_ENV_KEY);
        bool env_en = false;
        if (env_fas && dijun_fas_dvfs_parse_env_value(env_fas, &env_en)) {
            ctx->fas_dvfs_env_default = env_en;
            dijun_fas_dvfs_set_enabled(&ctx->fas_dvfs, env_en);
        }
    }
    ctx->screen_on = true;
    ctx->dsi_disabled = false;
    ctx->aod_doze_active = false;
    ctx->ztt_budget_pct = ZTT_BUDGET_MAX_PCT;
    ctx->disp_bl_cap_pct = 100;
    ctx->disp_hz_cap = 0;
    ctx->boot_guard_max_ms = DEFAULT_BOOT_GUARD_MAX_MS;
    ctx->wifi_ps_enabled = true;
    ctx->wifi_iface_up = false;
    ctx->wifi_ps_state = WIFI_PS_UNKNOWN;
    ctx->wifi_ps_debounce_ms = DEFAULT_WIFI_PS_DEBOUNCE_MS;
    ctx->wifi_ps_retry_cooldown_ms = DEFAULT_WIFI_PS_RETRY_MS;
    ctx->wifi_ps_consec_fails = 0U;
    ctx->wifi_ps_last_fail_target = -1;
    ctx->wifi_tp_window_ms = DEFAULT_WIFI_TP_WINDOW_MS;
    ctx->wifi_tp_max_bps = DEFAULT_WIFI_TP_MAX_BPS;
    snprintf(ctx->wifi_ifname, sizeof(ctx->wifi_ifname), "%s", DEFAULT_WIFI_IFNAME);
    snprintf(ctx->mt6639_ctl_path, sizeof(ctx->mt6639_ctl_path), "%s", DEFAULT_MT6639_CTL_PATH);
    ctx->idle_maint_enabled = true;
    ctx->idle_maint_prev_screen_on = true;
    snprintf(ctx->idle_maint_param_sock, sizeof(ctx->idle_maint_param_sock),
             "%s", DEFAULT_PARAMSERVICE_SOCK);
    for (size_t i = 0; i < MAX_INPUT_FDS; i++) {
        ctx->input_fds[i] = -1;
    }

    discover_cpu_clusters(ctx);
    discover_devfreq_nodes(ctx);
    discover_walt_and_xres_knobs(ctx);
    discover_mpam_nodes(ctx);
    discover_display_and_thermal(ctx);
    init_cgroups(ctx);
    refresh_input_fds(ctx);
    init_perf_mode_watch(ctx);
    init_uevent_socket(ctx);
    if (!ctx->socperf_rx_disabled) {
        bool allow_self = (ctx->sys_root[0] != '\0');
        if (socperf_sock_opt && socperf_sock_opt[0] != '\0' &&
            strlen(socperf_sock_opt) < sizeof(ctx->socperf_sock_name)) {
            snprintf(ctx->socperf_sock_name, sizeof(ctx->socperf_sock_name), "%s", socperf_sock_opt);
        } else if (allow_self) {
            static uint32_t s_test_sock_seq = 0U;
            uint32_t seq = __sync_add_and_fetch(&s_test_sock_seq, 1U);
            snprintf(ctx->socperf_sock_name, sizeof(ctx->socperf_sock_name),
                     "dijun_sp_t_%u_%u", (unsigned)getpid(), (unsigned)seq);
        } else {
            snprintf(ctx->socperf_sock_name, sizeof(ctx->socperf_sock_name),
                     "%s", DIJUN_SOCPERF_SOCK_NAME);
        }
        (void)dijun_socperf_rx_open(&ctx->socperf_rx, ctx->socperf_sock_name, allow_self);
    }
    (void)reload_perf_mode_if_needed(ctx, true);
    (void)reload_thermd_ceiling_if_needed(ctx, true);
    (void)reload_thermal_aware_optin_if_needed(ctx, true);
    (void)reload_fas_dvfs_conf_if_needed(ctx, true);
    prewarm_xring_heaps_64k(ctx);
    cleanup_boot_500ma_limit_once(ctx);
    return 0;
}

int dijun_perf_daemon_init(perf_ctx_t *ctx, const char *sys_root_opt)
{
    return dijun_perf_daemon_init_ex(ctx, sys_root_opt, NULL, false);
}

void dijun_perf_daemon_destroy(perf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->walt_rtg_bound_tid > 0) {
        (void)apply_walt_rtg_unbind_tid(ctx, ctx->walt_rtg_bound_tid, ctx->walt_rtg_bound_grp);
        ctx->walt_rtg_bound_tid = 0;
        ctx->walt_rtg_bound_grp = 0;
    }
    release_walt_rtg_group_fd(ctx);
    close_input_fds(ctx);
    unmap_frame_telemetry_ro(ctx);
    if (ctx->inotify_fd >= 0) {
        close(ctx->inotify_fd);
        ctx->inotify_fd = -1;
        ctx->inotify_wd = -1;
    }
    if (ctx->uevent_fd >= 0) {
        close(ctx->uevent_fd);
        ctx->uevent_fd = -1;
    }
    dijun_socperf_rx_close(&ctx->socperf_rx);
    dijun_mali_prfcnt_destroy(&ctx->mali_prfcnt);
    dijun_fas_dvfs_destroy(&ctx->fas_dvfs);
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

static __attribute__((unused)) void dijun_perf_daemon_set_thermal_aware_opt_in(perf_ctx_t *ctx, bool enabled)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->thermal_aware_optin_api_override = true;
    ctx->thermal_aware_opt_in = enabled;
    pthread_mutex_unlock(&ctx->lock);
}

static __attribute__((unused)) void dijun_perf_daemon_set_fas_dvfs_enabled(perf_ctx_t *ctx, bool enabled)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->fas_dvfs_api_override = true;
    dijun_fas_dvfs_set_enabled(&ctx->fas_dvfs, enabled);
    if (!enabled) {
        dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
        memset(&ctx->last_prfcnt_sample, 0, sizeof(ctx->last_prfcnt_sample));
        ctx->fas_dvfs_decision_valid = false;
        invalidate_freq_write_caches(ctx);
    }
    pthread_mutex_unlock(&ctx->lock);
}

static __attribute__((unused)) void dijun_perf_daemon_set_mali_prfcnt_ops(
    perf_ctx_t *ctx, const dijun_mali_prfcnt_ops_t *ops)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    dijun_mali_prfcnt_close(&ctx->mali_prfcnt);
    if (ops != NULL) {
        ctx->mali_prfcnt_ops_storage = *ops;
        ctx->mali_prfcnt_has_custom_ops = true;
    } else {
        memset(&ctx->mali_prfcnt_ops_storage, 0, sizeof(ctx->mali_prfcnt_ops_storage));
        ctx->mali_prfcnt_has_custom_ops = false;
    }
    ctx->mali_prfcnt_last_open_try_ms = 0ULL;
    pthread_mutex_unlock(&ctx->lock);
}

static __attribute__((unused)) void dijun_perf_daemon_get_fas_dvfs_telemetry(
    perf_ctx_t *ctx, dijun_fas_dvfs_telemetry_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!ctx) {
        return;
    }
    dijun_fas_dvfs_get_telemetry(&ctx->fas_dvfs, out);
}

/* Fast-path evdev drain when already inside an active INTERACTION boost window:
 * extends boost_until_ms without re-reading thermal zones, /proc, or re-applying sysfs. */
static __attribute__((unused)) bool dijun_perf_daemon_handle_touch_fastpath(
    perf_ctx_t *ctx, uint64_t now_ms, uint64_t *out_boost_until_ms)
{
    if (!ctx) {
        return false;
    }
    pthread_mutex_lock(&ctx->lock);
    bool handled = false;
    if (ctx->state == PERF_STATE_INTERACTION &&
        ctx->screen_on && !ctx->aod_doze_active &&
        !ctx->pending_inotify_dirty && !ctx->devfreq_uevent_pending &&
        now_ms < ctx->boost_until_ms) {
        bool touched = drain_touch_events(ctx);
        if (touched) {
            ctx->last_touch_ms = now_ms;
            ctx->boost_until_ms = now_ms + ctx->boost_hold_ms;
            ctx->touch_fastpath_coalesced++;
        }
        handled = true;
    }
    if (out_boost_until_ms) {
        *out_boost_until_ms = ctx->boost_until_ms;
    }
    pthread_mutex_unlock(&ctx->lock);
    return handled;
}

/* Drain ready evdev fds for main():
 *  - Inside active INTERACTION boost window: extends boost_until_ms silently (handled=true);
 *  - Outside boost (e.g. IDLE): drops pure non-touch noise (EV_SYN/EV_MSC/EV_SW) silently
 *    (handled=true, got_touch=false) and only wakes full step on real EV_ABS/EV_KEY/EV_REL! */
static __attribute__((unused)) bool dijun_perf_daemon_handle_input_ready(
    perf_ctx_t *ctx, uint64_t now_ms, uint64_t *out_boost_until_ms, bool *out_got_touch)
{
    if (out_got_touch) {
        *out_got_touch = false;
    }
    if (!ctx) {
        return false;
    }
    pthread_mutex_lock(&ctx->lock);
    bool touched = drain_touch_events(ctx);
    bool handled = false;
    if (ctx->state == PERF_STATE_INTERACTION &&
        ctx->screen_on && !ctx->aod_doze_active &&
        !ctx->pending_inotify_dirty && !ctx->devfreq_uevent_pending &&
        now_ms < ctx->boost_until_ms) {
        if (touched) {
            ctx->last_touch_ms = now_ms;
            ctx->boost_until_ms = now_ms + ctx->boost_hold_ms;
            ctx->touch_fastpath_coalesced++;
        }
        handled = true;
    } else if (!touched) {
        /* Pure non-touch input noise (EV_SYN/EV_MSC/EV_SW) in IDLE/THERMAL_GUARD -> no full step */
        handled = true;
    } else if (out_got_touch) {
        *out_got_touch = true;
    }
    if (out_boost_until_ms) {
        *out_boost_until_ms = ctx->boost_until_ms;
    }
    pthread_mutex_unlock(&ctx->lock);
    return handled;
}

perf_state_t dijun_perf_daemon_step(perf_ctx_t *ctx, uint64_t now_ms, bool synthetic_touch)
{
    pthread_mutex_lock(&ctx->lock);

    /* Sample display & AOD state FIRST so spurious screen-off input never triggers touch boost! */
    bool prev_screen_active = ctx->screen_on && !ctx->aod_doze_active;
    sample_display_power_state(ctx);
    if (!prev_screen_active && ctx->screen_on && !ctx->aod_doze_active) {
        ctx->last_screen_wake_ms = now_ms;
    }
    sample_boot_guard_state(ctx, now_ms);
    bool raw_touch = synthetic_touch || drain_touch_events(ctx);
    bool was_boosted = (ctx->state == PERF_STATE_INTERACTION &&
                        ctx->boost_until_ms > now_ms);
    if (raw_touch) {
        if (ctx->screen_on && !ctx->aod_doze_active) {
            ctx->last_touch_ms = now_ms;
            ctx->boost_until_ms = now_ms + ctx->boost_hold_ms;
            if (!was_boosted) {
                ctx->touch_bursts++;
            } else {
                ctx->touch_fastpath_coalesced++;
            }
            ctx->standby_consec_spurious_inputs = 0;
        } else {
            /* Drain completed (no poll spin) but strictly suppress false standby wakeups */
            ctx->standby_spurious_input_drops++;
            if (ctx->standby_consec_spurious_inputs < 100U) {
                ctx->standby_consec_spurious_inputs++;
            }
        }
    } else if (ctx->screen_on && !ctx->aod_doze_active) {
        ctx->standby_consec_spurious_inputs = 0;
    }

    bool mode_changed = false;
    bool therm_ceil_changed = false;
    bool fast_boost_frame = (raw_touch && was_boosted &&
                             ctx->screen_on && !ctx->aod_doze_active &&
                             !ctx->devfreq_uevent_pending);
    if (fast_boost_frame && ctx->inotify_fd >= 0 && !ctx->pending_inotify_dirty) {
        (void)drain_perf_mode_inotify(ctx);
    }
    bool need_conf_check = !fast_boost_frame || ctx->pending_inotify_dirty ||
                           ctx->last_conf_check_ms == 0ULL || now_ms < ctx->last_conf_check_ms ||
                           (now_ms - ctx->last_conf_check_ms) >= CONF_BOOST_RECHECK_MS;
    if (need_conf_check) {
        ctx->last_conf_check_ms = now_ms;
        ctx->pending_inotify_dirty = false;
        mode_changed = reload_perf_mode_if_needed(ctx, false);
        therm_ceil_changed = reload_thermd_ceiling_ex(ctx, false, now_ms);
        if (reload_thermal_aware_optin_if_needed(ctx, false)) {
            mode_changed = true;
        }
        if (reload_fas_dvfs_conf_if_needed(ctx, false)) {
            mode_changed = true;
        }
        if (reload_game_bridge_if_needed(ctx, now_ms, false)) {
            mode_changed = true;
        }
    }
    sync_game_render_walt_rtg(ctx);

    /* On screen-on active usage, s2idle is impossible: refresh telemetry at 10s cadence only. */
    bool sampled_s2idle_this_step = false;
    if (!ctx->screen_on || ctx->aod_doze_active ||
        ctx->last_s2idle_sample_ms == 0ULL || now_ms < ctx->last_s2idle_sample_ms ||
        (now_ms - ctx->last_s2idle_sample_ms) >= S2IDLE_ACTIVE_INTERVAL_MS) {
        ctx->last_s2idle_sample_ms = now_ms;
        sample_s2idle_eligibility(ctx);
        sampled_s2idle_this_step = true;
    } else {
        ctx->s2idle_ready = false;
    }

    /* Local HUKS-independent foreground active GPU / heavy-render workload detector
     * (0 Hz in STANDBY/AOD_DOZE/POWERSAVE; evaluated before thermal wall so skin threshold adapts immediately). */
    bool local_gpu_changed = sample_local_heavy_gpu(ctx, now_ms);

    /* Strictly independent thermal polling throttle:
     *   - Screen-off s2idle_ready STANDBY: skip unless mode_changed
     *   - Screen-off STANDBY (USB online / wake held): >= 60000ms
     *   - Active AOD_DOZE: >= 10000ms
     *   - Screen-on active (IDLE / INTERACTION / THERMAL_GUARD): >= 1000ms (zero per-touch reads!) */
    therm_level_t prev_therm = ctx->therm;
    if (!mode_changed && !local_gpu_changed && ctx->s2idle_ready && ctx->state == PERF_STATE_STANDBY) {
        ctx->standby_therm_skips++;
    } else {
        uint64_t therm_iv = ACTIVE_THERM_INTERVAL_MS;
        if (!ctx->screen_on && ctx->state == PERF_STATE_STANDBY) {
            therm_iv = STANDBY_THERM_INTERVAL_MS;
        } else if (ctx->aod_doze_active && ctx->state == PERF_STATE_AOD_DOZE) {
            therm_iv = AOD_THERM_INTERVAL_MS;
        }
        if (mode_changed || local_gpu_changed || ctx->last_therm_sample_ms == 0ULL ||
            now_ms < ctx->last_therm_sample_ms ||
            (now_ms - ctx->last_therm_sample_ms) >= therm_iv) {
            ctx->last_therm_sample_ms = now_ms;
            sample_thermal(ctx, now_ms);
        }
    }
    bool therm_changed = (ctx->therm != prev_therm) ||
                         (ctx->profile_applied_once && ctx->therm != ctx->last_applied_therm);

    /* Strictly 0 Hz /proc scan during screen-off STANDBY and AP-DOZE AOD!
     * During screen-on, fast-verify cached PIDs every 5s and full-scan only on exit or >=45s. */
    if (ctx->screen_on && !ctx->aod_doze_active) {
        maintain_cached_processes(ctx, now_ms);
        if (fast_boost_frame) {
            /* Touch boost already keeps INTERACTION alive; skip per-frame /proc/<pid>/stat reads */
        } else if (ctx->last_render_sample_ms == 0ULL || now_ms < ctx->last_render_sample_ms ||
                   (now_ms - ctx->last_render_sample_ms) >= RENDER_SAMPLE_INTERVAL_MS) {
            ctx->last_render_sample_ms = now_ms;
            ctx->frame_busy = sample_render_busy(ctx);
            if (ctx->frame_busy) {
                ctx->last_render_busy_ms = now_ms;
                ctx->render_bursts++;
            }
        }
    } else {
        ctx->frame_busy = false;
        ctx->last_render_busy_ms = 0;
        ctx->last_touch_ms = 0;
        ctx->boost_until_ms = 0;
    }

    if (ctx->screen_on && !ctx->aod_doze_active &&
        (now_ms < ctx->last_input_rescan_ms || (now_ms - ctx->last_input_rescan_ms) >= 30000ULL)) {
        ctx->last_input_rescan_ms = now_ms;
        if (count_active_input_fds(ctx) == 0U) {
            refresh_input_fds(ctx);
        }
    }

    bool touch_active = (ctx->last_touch_ms > 0 &&
                         now_ms >= ctx->last_touch_ms &&
                         (now_ms - ctx->last_touch_ms) <= ctx->boost_hold_ms);
    bool fas_changed = sample_and_update_pure_p_fas(ctx, now_ms);
    bool render_active = ctx->frame_busy || ctx->fas_stream_active ||
                         (ctx->last_render_busy_ms > 0 &&
                          now_ms >= ctx->last_render_busy_ms &&
                          (now_ms - ctx->last_render_busy_ms) <= ctx->render_hold_ms);

    /* R8-r10 Stage 3A: Drain & arbitrate SocPerf semantic hints under screen/thermal/power gates */
    bool socperf_changed = false;
    if (!ctx->screen_on || ctx->aod_doze_active) {
        ctx->socperf_was_screen_off = true;
        if (dijun_socperf_rx_clear_active(&ctx->socperf_rx)) {
            socperf_changed = true;
        }
        if (ctx->socperf_target_valid && ctx->socperf_target.active) {
            socperf_changed = true;
        }
        memset(&ctx->socperf_target, 0, sizeof(ctx->socperf_target));
        ctx->socperf_target_valid = false;
    } else {
        bool resumed_from_screen_off = ctx->socperf_was_screen_off;
        if (resumed_from_screen_off) {
            /* Flush stale datagrams queued during screen-off BEFORE draining/arbitrating! */
            if (ctx->socperf_rx.fd >= 0) {
                (void)dijun_socperf_rx_flush_socket(&ctx->socperf_rx);
            }
            ctx->socperf_was_screen_off = false;
        }
        bool drained_changed = false;
        if (!resumed_from_screen_off && ctx->socperf_rx.fd >= 0) {
            (void)dijun_socperf_rx_drain(&ctx->socperf_rx, now_ms,
                                         DIJUN_SP_RX_MAX_DRAIN_PKTS, &drained_changed);
        }
        dijun_socperf_arb_target_t new_sp;
        bool arb_changed = dijun_socperf_rx_arbitrate(&ctx->socperf_rx, now_ms,
                                                      (int)ctx->therm,
                                                      (int)effective_perf_mode(ctx),
                                                      ctx->screen_on,
                                                      ctx->aod_doze_active,
                                                      &new_sp);
        bool effect_changed = !ctx->socperf_target_valid ||
                              !dijun_socperf_arb_effect_equal(&ctx->socperf_target, &new_sp);
        ctx->socperf_target = new_sp;
        ctx->socperf_target_valid = true;
        if (arb_changed || effect_changed) {
            socperf_changed = true;
        }
        (void)drained_changed;
    }
    bool socperf_active = (ctx->socperf_target_valid &&
                           ctx->socperf_target.active &&
                           ctx->socperf_target.keep_interaction);

    /*
     * Priority: BRI==0 STANDBY > AOD_DOZE > thermal guard > interaction > idle.
     * Opt4 decoupling: when user-space dijun_xring_thermd (DTPC-v1) is online, yield
     * moderate skin-temp throttling (THERM_WARN) to thermd's smooth 2s ceiling and
     * only engage emergency PERF_STATE_THERMAL_GUARD on THERM_CRIT / THERM_EMERG.
     */
    bool ztt_active_game = (ctx->game_bridge_active ||
                            ctx->perf_mode == PERF_MODE_PERFORMANCE ||
                            ctx->perf_mode == PERF_MODE_MONSTER);
    bool engage_therm_guard = ctx->cooler_clip_active
                              ? (ctx->therm >= THERM_EMERG)
                              : (ztt_active_game
                                 ? (ctx->therm >= THERM_EMERG)
                                 : (ctx->thermd_online
                                    ? (ctx->therm >= THERM_CRIT)
                                    : (ctx->therm >= THERM_WARN)));
    perf_state_t next = PERF_STATE_IDLE;
    if (ctx->boot_guard_active) {
        if (!ctx->screen_on || ctx->aod_doze_active) {
            ctx->boot_guard_blocks++;
        }
        /* R3.5 Track A (#6): Hold smooth high-performance profile during cold-boot /
         * bootanimation until bootevent.boot.completed==true or 90s ceiling expires.
         * Never drop to STANDBY/AOD_DOZE or oscillate INTERACTION<->IDLE; only emergency
         * thermal (THERM_EMERG >= 96C) can engage hardware-safety THERMAL_GUARD. */
        if (ctx->therm >= THERM_EMERG) {
            next = PERF_STATE_THERMAL_GUARD;
        } else {
            next = PERF_STATE_INTERACTION;
        }
    } else if (!ctx->screen_on) {
        next = PERF_STATE_STANDBY;
    } else if (ctx->aod_doze_active) {
        next = PERF_STATE_AOD_DOZE;
    } else if (engage_therm_guard) {
        next = PERF_STATE_THERMAL_GUARD;
    } else if (touch_active || render_active || socperf_active || ctx->local_heavy_gpu_active) {
        next = PERF_STATE_INTERACTION;
    } else {
        next = PERF_STATE_IDLE;
    }

    bool fas_dvfs_changed = step_fas_prfcnt_dvfs(ctx, now_ms, next);
    if (fas_dvfs_changed) {
        fas_changed = true;
    }

    bool knob_newly_ready = false;
    if (next != PERF_STATE_STANDBY && next != PERF_STATE_AOD_DOZE &&
        (!ctx->walt_ready || !ctx->xres_ready || !ctx->mpam_ready) &&
        ctx->knob_reprobe_attempts < 12U &&
        (ctx->last_knob_reprobe_ms == 0ULL || now_ms < ctx->last_knob_reprobe_ms ||
         (now_ms - ctx->last_knob_reprobe_ms) >= 5000ULL)) {
        bool prev_walt = ctx->walt_ready;
        bool prev_xres = ctx->xres_ready;
        bool prev_mpam = ctx->mpam_ready;
        ctx->last_knob_reprobe_ms = now_ms;
        ctx->knob_reprobe_attempts++;
        discover_walt_and_xres_knobs(ctx);
        if (!ctx->mpam_ready) {
            discover_mpam_nodes(ctx);
        }
        if ((!prev_walt && ctx->walt_ready) || (!prev_xres && ctx->xres_ready) ||
            (!prev_mpam && ctx->mpam_ready)) {
            knob_newly_ready = true;
            log_msg(ctx, "late-probe walt=%d xres=%d mpam=%d attempt=%u",
                    ctx->walt_ready ? 1 : 0, ctx->xres_ready ? 1 : 0,
                    ctx->mpam_ready ? 1 : 0, ctx->knob_reprobe_attempts);
        }
    }

    /* Bug-Hunt #13 / Stage 4A P2: Incremental late-probe for hotloaded l3_devfreq (and GPU/DDR) */
    bool devfreq_added = false;
    if ((!ctx->devfreq_l3_present || !ctx->devfreq_gpu_present || !ctx->devfreq_ddr_present) &&
        (ctx->devfreq_uevent_pending ||
         (!ctx->s2idle_ready && ctx->devfreq_reprobe_attempts < 24U &&
          (ctx->last_devfreq_reprobe_ms == 0ULL || now_ms < ctx->last_devfreq_reprobe_ms ||
           (now_ms - ctx->last_devfreq_reprobe_ms) >= 5000ULL)))) {
        ctx->devfreq_uevent_pending = false;
        ctx->last_devfreq_reprobe_ms = now_ms;
        if (ctx->devfreq_reprobe_attempts < 24U) {
            ctx->devfreq_reprobe_attempts++;
        }
        if (probe_missing_devfreq_nodes(ctx)) {
            devfreq_added = true;
            log_msg(ctx, "late-probe devfreq updated: count=%zu gpu=%d ddr=%d l3=%d attempt=%u",
                    ctx->devfreq_count,
                    ctx->devfreq_gpu_present ? 1 : 0,
                    ctx->devfreq_ddr_present ? 1 : 0,
                    ctx->devfreq_l3_present ? 1 : 0,
                    ctx->devfreq_reprobe_attempts);
        }
    } else {
        ctx->devfreq_uevent_pending = false;
    }

    bool ztt_changed = ctx->ztt_ceil_dirty;
    ctx->ztt_ceil_dirty = false;
    bool state_changed = (next != ctx->state);
    bool woke_from_sleep = ((ctx->state == PERF_STATE_STANDBY || ctx->state == PERF_STATE_AOD_DOZE) &&
                            next != PERF_STATE_STANDBY && next != PERF_STATE_AOD_DOZE);
    if (woke_from_sleep) {
        /* Unconditionally force GPU/DDR/CPU max_freq restore on screen wake from STANDBY/AOD_DOZE */
        ctx->therm_ramp_pending = false;
        invalidate_freq_write_caches(ctx);
    }
    bool ramp_interval_elapsed = (ctx->last_therm_ramp_ms == 0ULL || now_ms < ctx->last_therm_ramp_ms ||
                                  (now_ms - ctx->last_therm_ramp_ms) >= THERM_RAMP_INTERVAL_MS);
    bool ramp_tick_due = ctx->therm_ramp_pending && ramp_interval_elapsed;
    bool therm_guard_edge = (next == PERF_STATE_THERMAL_GUARD) != (ctx->state == PERF_STATE_THERMAL_GUARD);
    if (!ctx->profile_applied_once || state_changed || mode_changed || local_gpu_changed ||
        therm_ceil_changed || devfreq_added || therm_changed || knob_newly_ready ||
        fas_changed || ztt_changed || socperf_changed || ramp_tick_due) {
        ctx->therm_ramp_step_allowed = (therm_changed || therm_guard_edge || ramp_interval_elapsed);
        ctx->therm_ramp_stepped_now = false;
        apply_perf_profile(ctx, next);
        if (ctx->therm_ramp_stepped_now) {
            ctx->last_therm_ramp_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
        }
        ctx->therm_ramp_step_allowed = false;
        ctx->therm_ramp_stepped_now = false;
        ctx->profile_applied_once = true;
        ctx->last_applied_therm = ctx->therm;
    }
    bool refresh_applied_now = false;
    bool wifi_ps_changed = false;
    bool idle_maint_changed = false;
    im_ipc_plan_t im_plan;
    memset(&im_plan, 0, sizeof(im_plan));
    if (!fast_boost_frame || state_changed || mode_changed || need_conf_check) {
        refresh_applied_now = sync_refresh_mode_if_needed(ctx, now_ms);
        wifi_ps_changed = sync_wifi_power_save(ctx, now_ms);
        idle_maint_changed = sync_idle_maint_prepare(ctx, now_ms, &im_plan);
    } else if (ctx->idle_maint_active || ctx->idle_maint_ipc_inflight ||
               !ctx->idle_maint_prev_screen_on ||
               (ctx->idle_maint_cancel_recheck_until_ms > 0ULL &&
                now_ms <= ctx->idle_maint_cancel_recheck_until_ms)) {
        idle_maint_changed = sync_idle_maint_prepare(ctx, now_ms, &im_plan);
    }
    bool prev_s2idle = ctx->s2idle_ready;
    if (wifi_ps_changed || state_changed ||
        (!sampled_s2idle_this_step && (!ctx->screen_on || ctx->aod_doze_active))) {
        sample_s2idle_eligibility(ctx);
    }
    bool s2idle_changed = (ctx->s2idle_ready != prev_s2idle);
    bool changed = state_changed || mode_changed || therm_ceil_changed || refresh_applied_now ||
                   wifi_ps_changed || idle_maint_changed || s2idle_changed || devfreq_added || socperf_changed;

    if (state_changed) {
        perf_state_t prev = ctx->state;
        ctx->state = next;
        ctx->transitions++;
        log_msg(ctx, "transition %s -> %s (mode=%s screen=%d aod=%d boot_guard=%d busy=%d temp_mc=%d vip_tids=%u writes=%" PRIu64 " dedup=%" PRIu64 ")",
                perf_state_name(prev), perf_state_name(next), perf_mode_name(ctx->perf_mode),
                ctx->screen_on ? 1 : 0, ctx->aod_doze_active ? 1 : 0,
                ctx->boot_guard_active ? 1 : 0, ctx->frame_busy ? 1 : 0,
                ctx->max_temp_mc, ctx->bound_vip_tids, ctx->sysfs_writes, ctx->sysfs_dedup_hits);
    }

    /* Contract C (R4P10 P0-07): Stamp monotonic progress heartbeat AFTER completing a real loop */
    ctx->perf_hb_mono_ms = now_ms;
    ctx->perf_hb_ttl_ms = (next == PERF_STATE_STANDBY || next == PERF_STATE_AOD_DOZE)
                              ? DIJUN_R4P10_PERF_HB_TTL_STANDBY_MAX_MS
                              : DIJUN_R4P10_PERF_HB_TTL_SCREEN_ON_MS;
    if (state_changed || mode_changed) {
        export_thermal_scene_v2(ctx, now_ms);
    }
    if (im_plan.op == IM_IPC_NONE) {
        maybe_write_status(ctx, now_ms, changed);
        pthread_mutex_unlock(&ctx->lock);
        return next;
    }

    /* Release ctx->lock before paramservice IPC so screen-on fast-path is never stalled by init. */
    pthread_mutex_unlock(&ctx->lock);
    int im_rc = exec_idle_maint_ipc_unlocked(&im_plan);
    im_ipc_plan_t im_followup;
    memset(&im_followup, 0, sizeof(im_followup));
    pthread_mutex_lock(&ctx->lock);
    bool im_commit_changed = sync_idle_maint_commit(ctx, &im_plan, im_rc, &im_followup);
    if (im_followup.op != IM_IPC_NONE) {
        pthread_mutex_unlock(&ctx->lock);
        int fr_rc = exec_idle_maint_ipc_unlocked(&im_followup);
        pthread_mutex_lock(&ctx->lock);
        (void)sync_idle_maint_commit(ctx, &im_followup, fr_rc, NULL);
    }
    maybe_write_status(ctx, now_ms, changed || im_commit_changed);
    pthread_mutex_unlock(&ctx->lock);
    return next;
}

int dijun_perf_daemon_compute_poll_timeout_ms(const perf_ctx_t *ctx, perf_state_t st)
{
    if (!ctx) {
        return DEFAULT_POLL_IDLE_MS;
    }
    if (st == PERF_STATE_STANDBY) {
        if (ctx->wifi_ps_enabled && ctx->wifi_iface_up && ctx->dsi_disabled &&
            ctx->wifi_ps_state != WIFI_PS_ON &&
            ctx->screen_off_since_ms != 0ULL &&
            ctx->last_wifi_ps_attempt_ms == 0ULL) {
            return (ctx->poll_standby_ms > WIFI_PS_DEBOUNCE_POLL_MS)
                       ? WIFI_PS_DEBOUNCE_POLL_MS
                       : ctx->poll_standby_ms;
        }
        /* Keep -1 zero-wakeup deep sleep strictly when NO external power (usb/ac/wireless) is online
         * and no post-wake / gate-drop recheck window is armed. When any external power is online
         * and idle maintenance is pending this sleep, return a bounded finite timeout. */
        if (ctx->idle_maint_cancel_recheck_until_ms > 0ULL) {
            uint64_t now_ref = ctx->perf_hb_mono_ms;
            if (now_ref == 0ULL || now_ref >= ctx->idle_maint_cancel_recheck_until_ms) {
                return 500;
            }
            uint64_t rem = ctx->idle_maint_cancel_recheck_until_ms - now_ref;
            if (rem < 200ULL) rem = 200ULL;
            if (rem > 1000ULL) rem = 1000ULL;
            return (int)rem;
        }
        if (ctx->ext_power_online && ctx->idle_maint_enabled &&
            !ctx->idle_maint_triggered_this_sleep &&
            ctx->idle_maint_screen_off_since_ms > 0ULL) {
            int max_wait = (ctx->poll_standby_ms > 0) ? ctx->poll_standby_ms : DEFAULT_POLL_STANDBY_MS;
            uint64_t now_ref = ctx->perf_hb_mono_ms;
            if (now_ref >= ctx->idle_maint_screen_off_since_ms) {
                uint64_t elapsed = now_ref - ctx->idle_maint_screen_off_since_ms;
                if (elapsed < IDLE_MAINT_DWELL_MS) {
                    uint64_t rem = IDLE_MAINT_DWELL_MS - elapsed;
                    if (rem < 1000ULL) rem = 1000ULL;
                    if (rem < (uint64_t)max_wait) {
                        return (int)rem;
                    }
                } else if (max_wait > 5000) {
                    return 5000;
                }
            }
            return max_wait;
        }
        if (ctx->s2idle_ready) {
            /* Never wait infinitely on live root without a working uevent_fd (otherwise screen
             * wakeups are permanently lost until a .conf file changes). Synthetic sys_root tests
             * intentionally skip netlink opening and keep -1. */
            if (ctx->sys_root[0] == '\0' && ctx->uevent_fd < 0) {
                return ctx->poll_standby_ms;
            }
            return -1;
        }
        return ctx->poll_standby_ms;
    }
    if (st == PERF_STATE_AOD_DOZE) {
        return ctx->poll_aod_ms;
    }
    if (st == PERF_STATE_INTERACTION) {
        int base_ms = (ctx->fas_stream_active || ctx->fas_dvfs_decision_valid)
                          ? FAS_POLL_ACTIVE_MS
                          : ctx->poll_active_ms;
        if (ctx->socperf_target_valid && ctx->socperf_target.active &&
            ctx->socperf_target.next_expire_ms > 0ULL && ctx->perf_hb_mono_ms > 0ULL) {
            if (ctx->socperf_target.next_expire_ms <= ctx->perf_hb_mono_ms) {
                return 40;
            }
            uint64_t rem = ctx->socperf_target.next_expire_ms - ctx->perf_hb_mono_ms;
            if (rem < 40ULL) rem = 40ULL;
            if (rem < (uint64_t)base_ms) {
                base_ms = (int)rem;
            }
        }
        return base_ms;
    }
    return DEFAULT_POLL_IDLE_MS;
}

#ifndef DIJUN_PERF_DAEMON_TEST
static uint64_t proc_cpu_ns(void)
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void write_daemon_metrics_file(const perf_ctx_t *ctx, uint64_t cpu_delta_ns, uint64_t wall_delta_ms)
{
    if (!ctx || ctx->metrics_out_path[0] == '\0') {
        return;
    }
    ensure_parent_dir(ctx->metrics_out_path);
    char buf[768];
    double cpu_ms = (double)cpu_delta_ns / 1000000.0;
    int len = snprintf(
        buf, sizeof(buf),
        "daemon=dijun_xring_perf_daemon\n"
        "version=%s\n"
        "loop_iterations=%" PRIu64 "\n"
        "cpu_time_ms=%.3f\n"
        "wall_time_ms=%" PRIu64 "\n"
        "state=%s\n"
        "sysfs_writes=%" PRIu64 "\n"
        "sysfs_dedup_hits=%" PRIu64 "\n"
        "inotify_ignored_events=%" PRIu64 "\n"
        "uevent_wakeups=%" PRIu64 "\n"
        "devfreq_l3=%d\n",
        PERF_DAEMON_VERSION,
        ctx->loop_iterations,
        cpu_ms,
        wall_delta_ms,
        perf_state_name(ctx->state),
        ctx->sysfs_writes,
        ctx->sysfs_dedup_hits,
        ctx->inotify_ignored_events,
        ctx->uevent_wakeups,
        ctx->devfreq_l3_present ? 1 : 0);
    if (len > 0) {
        int fd = open(ctx->metrics_out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            ssize_t wr = write(fd, buf, (size_t)len);
            (void)wr;
            close(fd);
        }
    }
}

static void sync_epoll_del_if_stale(int epfd, int *cur_fd, int want_fd)
{
    if (epfd < 0 || !cur_fd) {
        return;
    }
    if (*cur_fd >= 0 && *cur_fd != want_fd) {
        (void)epoll_ctl(epfd, EPOLL_CTL_DEL, *cur_fd, NULL);
        *cur_fd = -1;
    }
}

static void sync_epoll_fd(int epfd, int *cur_fd, int want_fd, uint32_t tag)
{
    if (epfd < 0 || !cur_fd) {
        return;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u32 = tag;

    if (*cur_fd == want_fd) {
        if (want_fd < 0) {
            return;
        }
        /* Verify fd is still registered (protects against close+reopen reusing same fd num). */
        if (epoll_ctl(epfd, EPOLL_CTL_MOD, want_fd, &ev) == 0) {
            return;
        }
        if (errno == ENOENT) {
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, want_fd, &ev) == 0) {
                return;
            }
        }
        *cur_fd = -1;
        return;
    }
    if (*cur_fd >= 0) {
        (void)epoll_ctl(epfd, EPOLL_CTL_DEL, *cur_fd, NULL);
        *cur_fd = -1;
    }
    if (want_fd >= 0) {
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, want_fd, &ev) == 0 ||
            (errno == EEXIST && epoll_ctl(epfd, EPOLL_CTL_MOD, want_fd, &ev) == 0)) {
            *cur_fd = want_fd;
        }
    }
}

int main(int argc, char **argv)
{
    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    if (!ctx) {
        return 1;
    }

    const char *custom_root = NULL;
    const char *custom_log = NULL;
    const char *custom_status = NULL;
    const char *custom_mt6639_ctl = NULL;
    const char *custom_wifi_ifname = NULL;
    const char *custom_socperf_sock = NULL;
    const char *custom_metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool once = false;
    bool dry_run = false;
    bool verbose = false;
    bool no_wifi_ps = false;
    bool no_socperf_rx = false;
    int cli_fas_dvfs = -1;
    uint64_t boost_ms = DEFAULT_BOOST_HOLD_MS;
    uint64_t wifi_ps_debounce_ms = DEFAULT_WIFI_PS_DEBOUNCE_MS;
    uint64_t boot_guard_ms = DEFAULT_BOOT_GUARD_MAX_MS;
    int poll_ms = DEFAULT_POLL_ACTIVE_MS;
    int aod_ms = DEFAULT_POLL_AOD_MS;
    int standby_ms = DEFAULT_POLL_STANDBY_MS;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sys-root") == 0 && i + 1 < argc) {
            custom_root = argv[++i];
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            custom_log = argv[++i];
        } else if (strcmp(argv[i], "--status") == 0 && i + 1 < argc) {
            custom_status = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            custom_metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--boost-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v >= 40UL && v <= 5000UL) boost_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--boot-guard-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v <= 180000UL) boot_guard_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--wifi-ps-debounce-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v >= 50UL && v <= 60000UL) wifi_ps_debounce_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--mt6639-ctl") == 0 && i + 1 < argc) {
            custom_mt6639_ctl = argv[++i];
        } else if (strcmp(argv[i], "--wifi-ifname") == 0 && i + 1 < argc) {
            custom_wifi_ifname = argv[++i];
        } else if (strcmp(argv[i], "--no-wifi-ps") == 0) {
            no_wifi_ps = true;
        } else if (strcmp(argv[i], "--socperf-sock") == 0 && i + 1 < argc) {
            custom_socperf_sock = argv[++i];
        } else if (strcmp(argv[i], "--no-socperf-rx") == 0) {
            no_socperf_rx = true;
        } else if (strcmp(argv[i], "--fas-dvfs") == 0) {
            cli_fas_dvfs = 1;
        } else if (strcmp(argv[i], "--no-fas-dvfs") == 0) {
            cli_fas_dvfs = 0;
        } else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v >= 40 && v <= 5000) poll_ms = v;
        } else if (strcmp(argv[i], "--aod-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v >= 500 && v <= 30000) aod_ms = v;
        } else if (strcmp(argv[i], "--standby-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            /* W43 Addon #4: Honor standby sleep up to 120s for low-wakeup screen-off! */
            if (v >= 50 && v <= 120000) {
                standby_ms = v;
            } else if (v > 120000) {
                standby_ms = 120000;
            }
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--once") == 0) {
            once = true;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    dijun_perf_daemon_init_ex(ctx, custom_root, custom_socperf_sock, no_socperf_rx);
    ctx->dry_run = dry_run;
    ctx->verbose = verbose;
    ctx->boost_hold_ms = boost_ms;
    ctx->boot_guard_max_ms = boot_guard_ms;
    ctx->poll_active_ms = poll_ms;
    ctx->poll_aod_ms = aod_ms;
    ctx->poll_standby_ms = standby_ms;
    if (no_wifi_ps) {
        ctx->wifi_ps_enabled = false;
    }
    if (cli_fas_dvfs >= 0) {
        ctx->fas_dvfs_env_default = (cli_fas_dvfs != 0);
        dijun_perf_daemon_set_fas_dvfs_enabled(ctx, cli_fas_dvfs != 0);
    }
    if (wifi_ps_debounce_ms != DEFAULT_WIFI_PS_DEBOUNCE_MS) {
        ctx->wifi_ps_debounce_ms = wifi_ps_debounce_ms;
    }
    if (custom_mt6639_ctl && custom_mt6639_ctl[0] == '/' &&
        is_safe_wifi_token(custom_mt6639_ctl, sizeof(ctx->mt6639_ctl_path))) {
        snprintf(ctx->mt6639_ctl_path, sizeof(ctx->mt6639_ctl_path), "%s", custom_mt6639_ctl);
    }
    if (custom_wifi_ifname && is_safe_wifi_ifname(custom_wifi_ifname, sizeof(ctx->wifi_ifname))) {
        snprintf(ctx->wifi_ifname, sizeof(ctx->wifi_ifname), "%s", custom_wifi_ifname);
    }
    if (custom_log && custom_log[0]) {
        snprintf(ctx->log_path, sizeof(ctx->log_path), "%s", custom_log);
    }
    if (custom_status && custom_status[0]) {
        snprintf(ctx->status_path, sizeof(ctx->status_path), "%s", custom_status);
    }
    if (custom_metrics_out && custom_metrics_out[0]) {
        snprintf(ctx->metrics_out_path, sizeof(ctx->metrics_out_path), "%s", custom_metrics_out);
    }

    log_msg(ctx, "vdi-style identity: dijun_xring_perf_daemon %s (%s) started (clusters=%zu devfreq=%zu gpu=%d ddr=%d l3=%d walt=%d xres=%d gpu_pol=%d standby_ms=%d boot_guard_ms=%" PRIu64 " wifi_ps=%d deb_ms=%" PRIu64 " uevent_fd=%d)",
            PERF_DAEMON_VERSION, PERF_DAEMON_BUILD_TAG, ctx->present_clusters, ctx->devfreq_count,
            ctx->devfreq_gpu_present ? 1 : 0, ctx->devfreq_ddr_present ? 1 : 0,
            ctx->devfreq_l3_present ? 1 : 0,
            ctx->walt_ready ? 1 : 0, ctx->xres_ready ? 1 : 0,
            ctx->gpu_dyn_policy.present ? 1 : 0, ctx->poll_standby_ms,
            ctx->boot_guard_max_ms,
            ctx->wifi_ps_enabled ? 1 : 0, ctx->wifi_ps_debounce_ms,
            ctx->uevent_fd);

    uint64_t t0_cpu_ns = proc_cpu_ns();
    uint64_t t0_wall_ms = monotonic_ms();
    ctx->last_uevent_try_ms = t0_wall_ms;
    ctx->last_socperf_reopen_ms = t0_wall_ms;
    bool pending_touch = false;

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    int ep_input_fd[MAX_INPUT_FDS];
    for (size_t i = 0; i < MAX_INPUT_FDS; i++) {
        ep_input_fd[i] = -1;
    }
    int ep_inotify_fd = -1;
    int ep_uevent_fd = -1;
    int ep_socperf_fd = -1;

    /* Epoll tags: 0..MAX_INPUT_FDS-1 = input slot, 1000=inotify, 1001=uevent, 1002=socperf_rx */
    enum {
        EP_TAG_INOTIFY = 1000U,
        EP_TAG_UEVENT  = 1001U,
        EP_TAG_SOCPERF = 1002U,
    };

    while (!g_stop) {
        ctx->loop_iterations++;
        uint64_t now = monotonic_ms();
        bool step_touch = pending_touch;
        pending_touch = false;
        perf_state_t st = dijun_perf_daemon_step(ctx, now, step_touch);
        if (once) {
            break;
        }

        uint64_t wait_start_ms = monotonic_ms();
        if (ctx->uevent_fd < 0 &&
            (wait_start_ms < ctx->last_uevent_try_ms ||
             (wait_start_ms - ctx->last_uevent_try_ms) >= PERF_UEVENT_REOPEN_BACKOFF_MS)) {
            ctx->last_uevent_try_ms = wait_start_ms;
            init_uevent_socket(ctx);
        }
        if (!ctx->socperf_rx_disabled && ctx->socperf_rx.fd < 0 &&
            ctx->socperf_sock_name[0] != '\0' &&
            (wait_start_ms < ctx->last_socperf_reopen_ms ||
             (wait_start_ms - ctx->last_socperf_reopen_ms) >= PERF_UEVENT_REOPEN_BACKOFF_MS)) {
            ctx->last_socperf_reopen_ms = wait_start_ms;
            pthread_mutex_lock(&ctx->lock);
            (void)dijun_socperf_rx_open(&ctx->socperf_rx, ctx->socperf_sock_name,
                                        ctx->sys_root[0] != '\0');
            pthread_mutex_unlock(&ctx->lock);
        }

        int timeout_ms = dijun_perf_daemon_compute_poll_timeout_ms(ctx, st);
        /* Bug-Hunt #13 + Stage 3A: never monitor touch or SocPerf UDS in screen-off STANDBY / AOD_DOZE;
         * zero scan, zero wakeup during screen-off. Stale SocPerf packets are flushed in step()
         * BEFORE draining on screen-on resume. */
        bool allow_inputs = (st != PERF_STATE_STANDBY && st != PERF_STATE_AOD_DOZE);
        bool allow_socperf = allow_inputs && (ctx->socperf_rx.fd >= 0);

        uint64_t deadline_ms = (timeout_ms >= 0) ? (wait_start_ms + (uint64_t)timeout_ms) : UINT64_MAX;
        uint64_t touch_rearm_ms = 0ULL;
        uint64_t uev_wake_ms = 0ULL;
        if (allow_inputs && st == PERF_STATE_INTERACTION && ctx->boost_hold_ms >= 40ULL) {
            uint64_t coal_ms = ctx->boost_hold_ms / 2ULL;
            if (coal_ms > TOUCH_POLL_COALESCE_MAX_MS) {
                coal_ms = TOUCH_POLL_COALESCE_MAX_MS;
            }
            if (wait_start_ms + coal_ms < ctx->boost_until_ms) {
                touch_rearm_ms = wait_start_ms + coal_ms;
            }
        }
        bool counted_inf_wait = false;

        while (!g_stop) {
            int rem_ms = -1;
            uint64_t cur_ms = monotonic_ms();
            if (uev_wake_ms > 0ULL && cur_ms >= uev_wake_ms) {
                break;
            }
            if (touch_rearm_ms > 0ULL && cur_ms >= touch_rearm_ms) {
                /* Quietly batch-drain queued 240-480Hz evdev frames & extend boost_until_ms */
                uint64_t b_until = 0ULL;
                (void)dijun_perf_daemon_handle_touch_fastpath(ctx, cur_ms, &b_until);
                touch_rearm_ms = 0ULL;
                if (st == PERF_STATE_INTERACTION && ctx->boost_hold_ms >= 40ULL) {
                    uint64_t coal_ms = ctx->boost_hold_ms / 2ULL;
                    if (coal_ms > TOUCH_POLL_COALESCE_MAX_MS) {
                        coal_ms = TOUCH_POLL_COALESCE_MAX_MS;
                    }
                    if (cur_ms + coal_ms < b_until) {
                        touch_rearm_ms = cur_ms + coal_ms;
                    }
                }
            }
            uint64_t eff_deadline = deadline_ms;
            if (uev_wake_ms > 0ULL && uev_wake_ms < eff_deadline) {
                eff_deadline = uev_wake_ms;
            }
            if (eff_deadline != UINT64_MAX) {
                if (cur_ms >= eff_deadline) {
                    break;
                }
                uint64_t rem64 = eff_deadline - cur_ms;
                if (touch_rearm_ms > cur_ms && (touch_rearm_ms - cur_ms) < rem64) {
                    rem64 = touch_rearm_ms - cur_ms;
                }
                rem_ms = (rem64 > (uint64_t)INT_MAX) ? INT_MAX : (int)rem64;
            }
            bool poll_inputs = allow_inputs && (touch_rearm_ms == 0ULL);

            bool wake_step = false;
            bool input_ready = false;
            uint32_t inotify_ev = 0U;
            uint32_t uevent_ev = 0U;
            uint32_t socperf_ev = 0U;

            if (epfd >= 0) {
                int want_input[MAX_INPUT_FDS];
                for (size_t i = 0; i < MAX_INPUT_FDS; i++) {
                    want_input[i] = (poll_inputs && i < ctx->input_fd_count) ? ctx->input_fds[i] : -1;
                }
                int want_inotify = ctx->inotify_fd;
                int want_uevent = ctx->uevent_fd;
                int want_socperf = (allow_socperf && ctx->socperf_rx.fd >= 0) ? ctx->socperf_rx.fd : -1;

                /* Pass 1: DEL all stale fds before any ADD/MOD (prevents cross-slot fd-reuse deletion). */
                for (size_t i = 0; i < MAX_INPUT_FDS; i++) {
                    sync_epoll_del_if_stale(epfd, &ep_input_fd[i], want_input[i]);
                }
                sync_epoll_del_if_stale(epfd, &ep_inotify_fd, want_inotify);
                sync_epoll_del_if_stale(epfd, &ep_uevent_fd, want_uevent);
                sync_epoll_del_if_stale(epfd, &ep_socperf_fd, want_socperf);

                /* Pass 2: ADD/MOD all active fds. */
                size_t reg_count = 0U;
                for (size_t i = 0; i < MAX_INPUT_FDS; i++) {
                    sync_epoll_fd(epfd, &ep_input_fd[i], want_input[i], (uint32_t)i);
                    if (ep_input_fd[i] >= 0) {
                        reg_count++;
                    }
                }
                sync_epoll_fd(epfd, &ep_inotify_fd, want_inotify, EP_TAG_INOTIFY);
                if (ep_inotify_fd >= 0) reg_count++;
                sync_epoll_fd(epfd, &ep_uevent_fd, want_uevent, EP_TAG_UEVENT);
                if (ep_uevent_fd >= 0) reg_count++;
                sync_epoll_fd(epfd, &ep_socperf_fd, want_socperf, EP_TAG_SOCPERF);
                if (ep_socperf_fd >= 0) reg_count++;

                if (reg_count == 0U) {
                    int safe_ms = (rem_ms < 0) ? 15000 : rem_ms;
                    struct timespec req = {
                        .tv_sec = safe_ms / 1000,
                        .tv_nsec = (long)(safe_ms % 1000) * 1000000L,
                    };
                    (void)nanosleep(&req, NULL);
                    if (touch_rearm_ms > 0ULL && monotonic_ms() < deadline_ms) {
                        continue;
                    }
                    break;
                }

                if (rem_ms < 0 && !counted_inf_wait) {
                    pthread_mutex_lock(&ctx->lock);
                    ctx->s2idle_poll_infinite_waits++;
                    pthread_mutex_unlock(&ctx->lock);
                    counted_inf_wait = true;
                }

                struct epoll_event evs[MAX_INPUT_FDS + 3];
                int nr = epoll_wait(epfd, evs, (int)(sizeof(evs) / sizeof(evs[0])), rem_ms);
                if (nr < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                if (nr == 0) {
                    if (touch_rearm_ms > 0ULL && monotonic_ms() < deadline_ms) {
                        continue;
                    }
                    break;
                }

                for (int k = 0; k < nr; k++) {
                    uint32_t tag = evs[k].data.u32;
                    uint32_t evm = evs[k].events;
                    if (tag < MAX_INPUT_FDS) {
                        if (evm & (EPOLLERR | EPOLLHUP)) {
                            sync_epoll_fd(epfd, &ep_input_fd[tag], -1, tag);
                            if (ctx->input_fds[tag] >= 0) {
                                close(ctx->input_fds[tag]);
                                ctx->input_fds[tag] = -1;
                            }
                        } else if (evm & EPOLLIN) {
                            input_ready = true;
                        }
                    } else if (tag == EP_TAG_INOTIFY) {
                        inotify_ev = evm;
                    } else if (tag == EP_TAG_UEVENT) {
                        uevent_ev = evm;
                    } else if (tag == EP_TAG_SOCPERF) {
                        socperf_ev = evm;
                    }
                }
            } else {
                /* Safe fallback to poll() if epoll_create1() ever failed */
                struct pollfd pfds[MAX_INPUT_FDS + 3];
                int pfd_tag[MAX_INPUT_FDS + 3];
                nfds_t nfds = 0;
                if (poll_inputs) {
                    for (size_t i = 0; i < ctx->input_fd_count && i < MAX_INPUT_FDS; i++) {
                        if (ctx->input_fds[i] >= 0) {
                            pfd_tag[nfds] = (int)i;
                            pfds[nfds].fd = ctx->input_fds[i];
                            pfds[nfds].events = POLLIN;
                            pfds[nfds].revents = 0;
                            nfds++;
                        }
                    }
                }
                if (ctx->inotify_fd >= 0) {
                    pfd_tag[nfds] = (int)EP_TAG_INOTIFY;
                    pfds[nfds].fd = ctx->inotify_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }
                if (ctx->uevent_fd >= 0) {
                    pfd_tag[nfds] = (int)EP_TAG_UEVENT;
                    pfds[nfds].fd = ctx->uevent_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }
                if (allow_socperf && ctx->socperf_rx.fd >= 0) {
                    pfd_tag[nfds] = (int)EP_TAG_SOCPERF;
                    pfds[nfds].fd = ctx->socperf_rx.fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }
                if (nfds == 0) {
                    int safe_ms = (rem_ms < 0) ? 15000 : rem_ms;
                    struct timespec req = {
                        .tv_sec = safe_ms / 1000,
                        .tv_nsec = (long)(safe_ms % 1000) * 1000000L,
                    };
                    (void)nanosleep(&req, NULL);
                    if (touch_rearm_ms > 0ULL && monotonic_ms() < deadline_ms) {
                        continue;
                    }
                    break;
                }
                if (rem_ms < 0 && !counted_inf_wait) {
                    pthread_mutex_lock(&ctx->lock);
                    ctx->s2idle_poll_infinite_waits++;
                    pthread_mutex_unlock(&ctx->lock);
                    counted_inf_wait = true;
                }
                int pr = poll(pfds, nfds, rem_ms);
                if (pr < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                if (pr == 0) {
                    if (touch_rearm_ms > 0ULL && monotonic_ms() < deadline_ms) {
                        continue;
                    }
                    break;
                }
                for (nfds_t k = 0; k < nfds; k++) {
                    uint32_t evm = 0U;
                    if (pfds[k].revents & POLLIN) evm |= EPOLLIN;
                    if (pfds[k].revents & (POLLERR | POLLNVAL)) evm |= EPOLLERR;
                    if (pfds[k].revents & POLLHUP) evm |= EPOLLHUP;
                    if (pfd_tag[k] < (int)MAX_INPUT_FDS) {
                        if (evm & (EPOLLERR | EPOLLHUP)) {
                            if (ctx->input_fds[pfd_tag[k]] >= 0) {
                                close(ctx->input_fds[pfd_tag[k]]);
                                ctx->input_fds[pfd_tag[k]] = -1;
                            }
                        } else if (evm & EPOLLIN) {
                            input_ready = true;
                        }
                    } else if (pfd_tag[k] == (int)EP_TAG_INOTIFY) {
                        inotify_ev = evm;
                    } else if (pfd_tag[k] == (int)EP_TAG_UEVENT) {
                        uevent_ev = evm;
                    } else if (pfd_tag[k] == (int)EP_TAG_SOCPERF) {
                        socperf_ev = evm;
                    }
                }
            }

            if (socperf_ev != 0U) {
                if (socperf_ev & EPOLLIN) {
                    bool sp_ch = false;
                    uint64_t snow = monotonic_ms();
                    pthread_mutex_lock(&ctx->lock);
                    uint32_t cnt = dijun_socperf_rx_drain(&ctx->socperf_rx, snow,
                                                          DIJUN_SP_RX_MAX_DRAIN_PKTS, &sp_ch);
                    if (cnt > 0U) {
                        ctx->socperf_epoll_wakeups++;
                    }
                    pthread_mutex_unlock(&ctx->lock);
                    if (sp_ch) {
                        wake_step = true;
                    }
                } else if (socperf_ev & (EPOLLERR | EPOLLHUP)) {
                    sync_epoll_fd(epfd, &ep_socperf_fd, -1, EP_TAG_SOCPERF);
                    pthread_mutex_lock(&ctx->lock);
                    dijun_socperf_rx_close(&ctx->socperf_rx);
                    pthread_mutex_unlock(&ctx->lock);
                    ctx->last_socperf_reopen_ms = monotonic_ms();
                }
            }

            if (input_ready) {
                uint64_t tnow = monotonic_ms();
                uint64_t b_until = 0ULL;
                bool got_touch = false;
                if (dijun_perf_daemon_handle_input_ready(ctx, tnow, &b_until, &got_touch)) {
                    if (st == PERF_STATE_INTERACTION && ctx->boost_hold_ms >= 40ULL) {
                        uint64_t coal_ms = ctx->boost_hold_ms / 2ULL;
                        if (coal_ms > TOUCH_POLL_COALESCE_MAX_MS) {
                            coal_ms = TOUCH_POLL_COALESCE_MAX_MS;
                        }
                        if (tnow + coal_ms < b_until) {
                            touch_rearm_ms = tnow + coal_ms;
                        }
                    }
                } else {
                    if (got_touch) {
                        pending_touch = true;
                    }
                    wake_step = true;
                }
            }
            if (inotify_ev != 0U) {
                if (inotify_ev & EPOLLIN) {
                    if (drain_perf_mode_inotify(ctx)) {
                        wake_step = true;
                    }
                    if (ctx->inotify_fd < 0) {
                        ep_inotify_fd = -1;
                    }
                }
                if ((inotify_ev & (EPOLLERR | EPOLLHUP)) && ctx->inotify_fd >= 0) {
                    sync_epoll_fd(epfd, &ep_inotify_fd, -1, EP_TAG_INOTIFY);
                    close(ctx->inotify_fd);
                    ctx->inotify_fd = -1;
                    ctx->inotify_wd = -1;
                }
            }
            if (uevent_ev != 0U) {
                if (uevent_ev & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
                    bool devfreq_ev = false;
                    bool fatal_err = false;
                    bool drained_any = false;
                    int uk = drain_uevent_socket(ctx, st, &devfreq_ev, &fatal_err, &drained_any);
                    if (devfreq_ev) {
                        ctx->devfreq_uevent_pending = true;
                    }
                    if (fatal_err || ((uevent_ev & (EPOLLERR | EPOLLHUP)) && !drained_any)) {
                        sync_epoll_fd(epfd, &ep_uevent_fd, -1, EP_TAG_UEVENT);
                        if (ctx->uevent_fd >= 0) {
                            close(ctx->uevent_fd);
                            ctx->uevent_fd = -1;
                        }
                        ctx->last_uevent_try_ms = monotonic_ms();
                        uk = PERF_UEV_COALESCE_PWR;
                    }
                    if (uk == PERF_UEV_IMMEDIATE) {
                        ctx->uevent_wakeups++;
                        wake_step = true;
                    } else if (uk == PERF_UEV_COALESCE_BL || uk == PERF_UEV_COALESCE_PWR) {
                        ctx->uevent_wakeups++;
                        uint64_t unow = monotonic_ms();
                        uint64_t delay = (uk == PERF_UEV_COALESCE_BL)
                                             ? PERF_UEVENT_BL_COALESCE_MS
                                             : PERF_UEVENT_PWR_COALESCE_MS;
                        uint64_t target_w = wait_start_ms + delay;
                        if (target_w <= unow) {
                            wake_step = true;
                        } else if (uev_wake_ms == 0ULL || target_w < uev_wake_ms) {
                            uev_wake_ms = target_w;
                        }
                    }
                }
            }
            if (wake_step) {
                break;
            }
        }
    }

    if (epfd >= 0) {
        close(epfd);
        epfd = -1;
    }

    uint64_t t1_cpu_ns = proc_cpu_ns();
    uint64_t t1_wall_ms = monotonic_ms();
    write_daemon_metrics_file(ctx,
                              (t1_cpu_ns >= t0_cpu_ns) ? (t1_cpu_ns - t0_cpu_ns) : 0ULL,
                              (t1_wall_ms >= t0_wall_ms) ? (t1_wall_ms - t0_wall_ms) : 0ULL);

    log_msg(ctx, "dijun_xring_perf_daemon %s stopping cleanly (loops=%" PRIu64 " transitions=%" PRIu64 " dedup=%" PRIu64 " ino_ign=%" PRIu64 ")",
            PERF_DAEMON_VERSION, ctx->loop_iterations, ctx->transitions,
            ctx->sysfs_dedup_hits, ctx->inotify_ignored_events);
    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    return 0;
}
#endif
