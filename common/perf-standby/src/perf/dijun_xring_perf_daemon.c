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
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/input.h>
#include <linux/netlink.h>

#define PERF_DAEMON_VERSION      "2.8.0-w49f-t1"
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
#define MAX_THERMAL_ZONES        24
#define MAX_TRACKED_PROCS        64
#define MAX_CGROUP_BIND_CACHE    128
#define MAX_WALT_KNOBS           8
#define MAX_XRES_KNOBS           3

#define DEFAULT_BOOST_HOLD_MS    1000ULL
#define DEFAULT_RENDER_HOLD_MS   1500ULL
#define DEFAULT_POLL_ACTIVE_MS   150
#define DEFAULT_POLL_IDLE_MS     400
#define DEFAULT_POLL_AOD_MS      5000
#define DEFAULT_POLL_STANDBY_MS  15000
#define PROC_RESCAN_INTERVAL_MS  2500ULL
#define STATUS_HEARTBEAT_MS      10000ULL
#define STANDBY_HEARTBEAT_MS     300000ULL
#define STANDBY_THERM_INTERVAL_MS 60000ULL
#define AOD_MAX_BRIGHTNESS_HW    327LL
#define RENDER_BUSY_JIFFY_DELTA  4ULL

/* Scene-Aware Dual Skin Thermal Wall:
 *   - Daily / Video / Social (POWERSAVE / BALANCE): skin <= 40.5 C (40500 mC)
 *   - Heavy 3D Gaming (PERFORMANCE): skin <= 44.5 C (44500 mC) + auto-bypass signal
 *   - Geek Monster Override (MONSTER): skin <= 47.0 C (47000 mC), emerg ceiling 50.0 C */
#define TEMP_SKIN_DAILY_WARN_MC  39000
#define TEMP_SKIN_DAILY_CRIT_MC  40500
#define TEMP_SKIN_GAME_WARN_MC   42500
#define TEMP_SKIN_GAME_CRIT_MC   44500
#define TEMP_SKIN_MONSTER_WARN_MC 45500
#define TEMP_SKIN_MONSTER_CRIT_MC 47000
#define TEMP_SKIN_WARN_MC        TEMP_SKIN_DAILY_WARN_MC
#define TEMP_SKIN_CRIT_MC        TEMP_SKIN_DAILY_CRIT_MC
#define TEMP_SKIN_EMERG_MC       50000
#define DEFAULT_THERMAL_SCENE_PATH "/data/vendor/dijun/thermal_scene.state"
#define TEMP_BATT_WARN_MC        45000
#define TEMP_BATT_CRIT_MC        48000
#define TEMP_BATT_EMERG_MC       52000
#define TEMP_JUNC_WARN_MC        88000
#define TEMP_JUNC_CRIT_MC        93000
#define TEMP_JUNC_EMERG_MC       96000
#define TEMP_HYST_MC             3000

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

    /* Opt4 DTPC-v1 thermd decoupling + 64KB heaps prewarm + boot 500mA cleanup */
    char thermd_ceiling_path[PATH_MAX];
    bool thermd_online;
    uint64_t thermd_cpu_ceiling_khz[MAX_CLUSTERS];
    uint64_t thermd_gpu_ceiling_hz;
    uint64_t thermd_ddr_ceiling_hz;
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

    char backlight_actual_path[PATH_MAX];
    char backlight_target_path[PATH_MAX];
    char drm_enabled_path[PATH_MAX];
    char mi_doze_bl_path[PATH_MAX];
    char aod_conf_path[PATH_MAX];
    char smart_aod_conf_path[PATH_MAX];
    char aod_gesture_conf_path[PATH_MAX];
    char aod_legacy_path[PATH_MAX];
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
    bool audio_active;
    bool wakelock_held;
    bool s2idle_ready;
    uint64_t s2idle_entries;
    uint64_t s2idle_poll_infinite_waits;
    uint64_t standby_therm_skips;

    /* W46-P1 + W49B-T5: 400ms screen-off debounce + 3s < 64KB/s throughput gate -> MT6639 PowerSave */
    bool wifi_ps_enabled;
    wifi_ps_state_t wifi_ps_state;
    uint64_t wifi_ps_debounce_ms;
    uint64_t wifi_ps_retry_cooldown_ms;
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
    uint64_t last_render_busy_ms;
    uint64_t last_proc_scan_ms;
    uint64_t last_therm_sample_ms;
    uint64_t proc_scan_count;
    uint64_t last_input_rescan_ms;
    uint64_t last_status_write_ms;

    uint64_t prev_render_jiffies;
    pid_t cached_rs_pid;
    pid_t cached_composer_pid;
    pid_t cached_sceneboard_pid;
    pid_t cached_focus_app_pid;
    uint32_t bound_vip_tids;
    uint32_t bound_bg_pids;

    proc_track_t proc_tracks[MAX_TRACKED_PROCS];
    size_t proc_track_count;

    cgroup_bind_entry_t cg_cache[MAX_CGROUP_BIND_CACHE];
    size_t cg_cache_count;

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
    char last_thermal_scene_body[192];
    char metrics_out_path[PATH_MAX];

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
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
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
        {0, "little_a520",   "0 1",     334230ULL,  1795200ULL},
        {2, "mid_lo_a725",   "2 3",     417790ULL,  1891200ULL},
        {4, "mid_hi_a725",   "4 5 6 7", 691200ULL,  3398400ULL},
        {8, "prime_x925",    "8 9",     1891200ULL, 3897600ULL},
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

        snprintf(p, sizeof(p), "%s/cpuinfo_min_freq", c->dir_path);
        if (!read_u64_file(p, &c->cpuinfo_min_khz)) {
            c->cpuinfo_min_khz = (c->opp_count > 0) ? c->opp_khz[0] : k_specs[i].fallback_min_khz;
        }
        snprintf(p, sizeof(p), "%s/cpuinfo_max_freq", c->dir_path);
        if (!read_u64_file(p, &c->cpuinfo_max_khz)) {
            c->cpuinfo_max_khz = (c->opp_count > 0) ? c->opp_khz[c->opp_count - 1] : k_specs[i].fallback_max_khz;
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

        if (df->opp_count > 0) {
            df->hw_min_hz = df->opp_hz[0];
            df->hw_max_hz = df->opp_hz[df->opp_count - 1];
        } else {
            (void)read_u64_file(min_p, &df->hw_min_hz);
            (void)read_u64_file(max_p, &df->hw_max_hz);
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
    for (size_t i = 0; k_drm_en[i]; i++) {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), k_drm_en[i]);
        if (access(p, R_OK) == 0) {
            snprintf(ctx->drm_enabled_path, sizeof(ctx->drm_enabled_path), "%s", p);
            break;
        }
    }
    {
        char p[PATH_MAX];
        build_path(ctx, p, sizeof(p), "/sys/class/mi_display/disp-DSI-0/doze_brightness");
        if (access(p, R_OK) == 0) {
            snprintf(ctx->mi_doze_bl_path, sizeof(ctx->mi_doze_bl_path), "%s", p);
        }
        build_path(ctx, ctx->aod_conf_path, sizeof(ctx->aod_conf_path), DEFAULT_AOD_CONF_PATH);
        build_path(ctx, ctx->smart_aod_conf_path, sizeof(ctx->smart_aod_conf_path), DEFAULT_SMART_AOD_CONF_PATH);
        build_path(ctx, ctx->aod_gesture_conf_path, sizeof(ctx->aod_gesture_conf_path), DEFAULT_AOD_GESTURE_CONF_PATH);
        build_path(ctx, ctx->aod_legacy_path, sizeof(ctx->aod_legacy_path), LEGACY_AOD_ENABLE_PATH);
        build_path(ctx, ctx->usb_online_path, sizeof(ctx->usb_online_path), DEFAULT_USB_ONLINE_PATH);
        build_path(ctx, ctx->wakelock_path, sizeof(ctx->wakelock_path), DEFAULT_WAKELOCK_PATH);
        build_path(ctx, ctx->anco_audio_state_path, sizeof(ctx->anco_audio_state_path), DEFAULT_ANCO_AUDIO_STATE_PATH);
    }

    ctx->sensor_count = 0;
    for (int z = 0; z < 40 && ctx->sensor_count < MAX_THERMAL_ZONES; z++) {
        char rel_t[128], rel_v[128], p_t[PATH_MAX], p_v[PATH_MAX], tbuf[64];
        snprintf(rel_t, sizeof(rel_t), "/sys/class/thermal/thermal_zone%d/type", z);
        snprintf(rel_v, sizeof(rel_v), "/sys/class/thermal/thermal_zone%d/temp", z);
        build_path(ctx, p_t, sizeof(p_t), rel_t);
        build_path(ctx, p_v, sizeof(p_v), rel_v);
        if (read_text_file(p_t, tbuf, sizeof(tbuf)) <= 0 || access(p_v, R_OK) != 0) {
            continue;
        }
        /* Skip constant virtual thermal aggregators (e.g. shell-thermal fixed at 25000 mC) */
        if (strcmp(tbuf, "shell-thermal") == 0 || contains_icase(tbuf, "virtual")) {
            continue;
        }
        therm_domain_t dom = THERM_DOM_JUNCTION;
        int w_mc = 0, c_mc = 0, e_mc = 0;
        bool match = false;
        if (contains_icase(tbuf, "quiet") || contains_icase(tbuf, "board") ||
            contains_icase(tbuf, "xo_therm") || contains_icase(tbuf, "skin")) {
            dom = THERM_DOM_SKIN;
            w_mc = TEMP_SKIN_WARN_MC;
            c_mc = TEMP_SKIN_CRIT_MC;
            e_mc = TEMP_SKIN_EMERG_MC;
            match = true;
        } else if (contains_icase(tbuf, "battery") || strcmp(tbuf, "bms") == 0) {
            dom = THERM_DOM_BATTERY;
            w_mc = TEMP_BATT_WARN_MC;
            c_mc = TEMP_BATT_CRIT_MC;
            e_mc = TEMP_BATT_EMERG_MC;
            match = true;
        } else if (contains_icase(tbuf, "cpu") || contains_icase(tbuf, "cls") ||
                   contains_icase(tbuf, "x925") || contains_icase(tbuf, "a725") ||
                   contains_icase(tbuf, "gpu") || contains_icase(tbuf, "soc") ||
                   contains_icase(tbuf, "npu") || contains_icase(tbuf, "ddr")) {
            dom = THERM_DOM_JUNCTION;
            w_mc = TEMP_JUNC_WARN_MC;
            c_mc = TEMP_JUNC_CRIT_MC;
            e_mc = TEMP_JUNC_EMERG_MC;
            match = true;
        }
        if (match) {
            thermal_sensor_t *s = &ctx->sensors[ctx->sensor_count++];
            s->zone_id = z;
            s->domain = dom;
            s->warn_mc = w_mc;
            s->crit_mc = c_mc;
            s->emerg_mc = e_mc;
            snprintf(s->type, sizeof(s->type), "%s", tbuf);
            snprintf(s->temp_path, sizeof(s->temp_path), "%s", p_v);
            s->relevant = true;
        }
    }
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
        if (strncmp(de->d_name, "event", 5) != 0) {
            continue;
        }
        char devp[PATH_MAX];
        snprintf(devp, sizeof(devp), "%s/%s", in_dir, de->d_name);
        int fd = open(devp, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            /* Bug-Hunt #13: NEVER place regular files into poll(POLLIN) (always immediately ready)! */
            if (fstat(fd, &st) == 0 && (S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode))) {
                ctx->input_fds[ctx->input_fd_count++] = fd;
            } else {
                close(fd);
            }
        }
    }
    closedir(d);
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
        for (;;) {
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
                if (ev[k].type == EV_ABS || ev[k].type == EV_KEY || ev[k].type == EV_REL) {
                    touched = true;
                }
            }
        }
    }
    return touched;
}

static bool is_aod_opt_in_enabled(const perf_ctx_t *ctx)
{
    char buf[256] = {0};
    /* Smart AOD hard-off lock takes highest precedence over any opt-in file */
    if (ctx->smart_aod_conf_path[0] && read_text_file(ctx->smart_aod_conf_path, buf, sizeof(buf)) > 0) {
        if (strstr(buf, "force_aod_off=1") != NULL || strstr(buf, "aod_enabled=0") != NULL ||
            strstr(buf, "AOD=OFF") != NULL) {
            return false;
        }
    }
    if (ctx->aod_gesture_conf_path[0] && read_text_file(ctx->aod_gesture_conf_path, buf, sizeof(buf)) > 0) {
        if (strstr(buf, "force_aod_off=1") != NULL || strstr(buf, "aod_enabled=0") != NULL) {
            return false;
        }
    }
    if (ctx->aod_conf_path[0] && read_text_file(ctx->aod_conf_path, buf, sizeof(buf)) > 0) {
        if (strstr(buf, "enable=1") != NULL) {
            return true;
        }
        return false;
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
    char buf[128] = {0};
    if (ctx->anco_audio_state_path[0] &&
        read_text_file(ctx->anco_audio_state_path, buf, sizeof(buf)) > 0) {
        if (buf[0] == '1' || strstr(buf, "active=1") != NULL || strstr(buf, "RUNNING") != NULL) {
            return true;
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

static void sample_s2idle_eligibility(perf_ctx_t *ctx)
{
    ctx->usb_online = sample_usb_online(ctx);
    ctx->audio_active = sample_audio_active(ctx);
    ctx->wakelock_held = sample_blocking_wakelock(ctx);

    bool wifi_settled = (!ctx->wifi_ps_enabled) || (ctx->wifi_ps_state == WIFI_PS_ON);
    bool eligible = (!ctx->screen_on && ctx->dsi_disabled && !ctx->aod_doze_active &&
                     !ctx->usb_online && !ctx->audio_active && !ctx->wakelock_held &&
                     wifi_settled);
    if (eligible && !ctx->s2idle_ready) {
        ctx->s2idle_entries++;
    }
    ctx->s2idle_ready = eligible;
}

static void sample_display_power_state(perf_ctx_t *ctx)
{
    int64_t bri = -1;
    bool drm_enabled = false;
    bool drm_known = false;

    if (ctx->backlight_actual_path[0] && read_i64_file(ctx->backlight_actual_path, &bri)) {
        /* got actual_brightness */
    } else if (ctx->backlight_target_path[0] && read_i64_file(ctx->backlight_target_path, &bri)) {
        /* got target brightness */
    }
    if (ctx->drm_enabled_path[0]) {
        char s[32];
        if (read_text_file(ctx->drm_enabled_path, s, sizeof(s)) > 0) {
            drm_known = true;
            drm_enabled = (strcmp(s, "enabled") == 0);
        }
    }

    bool screen_on = false;
    if (drm_known && !drm_enabled) {
        screen_on = false;
    } else if (bri > 0) {
        screen_on = true;
    } else if (bri == 0) {
        screen_on = false;
    } else if (drm_known) {
        screen_on = drm_enabled;
    } else {
        screen_on = true;
    }

    /* Detect AP-DOZE / AOD low-luminance state (strictly read-only; zero card0 opens) */
    bool aod_active = false;
    if (screen_on && bri > 0 && bri <= AOD_MAX_BRIGHTNESS_HW && (!drm_known || drm_enabled)) {
        int64_t mi_doze = 0;
        if (ctx->mi_doze_bl_path[0] && read_i64_file(ctx->mi_doze_bl_path, &mi_doze) &&
            (mi_doze == 1 || mi_doze == 2)) {
            aod_active = true;
        } else if (is_aod_opt_in_enabled(ctx)) {
            aod_active = true;
        }
    }
    ctx->screen_on = screen_on;
    ctx->dsi_disabled = (drm_known && !drm_enabled) || (!drm_known && bri == 0);
    ctx->aod_doze_active = aod_active;
}

static void sample_thermal(perf_ctx_t *ctx)
{
    int max_mc = 25000;
    int max_skin = 25000;
    therm_level_t prev = ctx->therm;
    therm_level_t next_lvl = THERM_NORMAL;

    for (size_t i = 0; i < ctx->sensor_count; i++) {
        const thermal_sensor_t *s = &ctx->sensors[i];
        int64_t raw = 0;
        if (!s->relevant || !read_i64_file(s->temp_path, &raw)) {
            continue;
        }
        int mc = (raw > 0 && raw < 200) ? (int)(raw * 1000) : (int)raw;
        if (mc <= 5000 || mc >= 130000) {
            continue;
        }
        if (mc > max_mc) {
            max_mc = mc;
        }
        if ((s->domain == THERM_DOM_SKIN || s->domain == THERM_DOM_BATTERY) && mc > max_skin) {
            max_skin = mc;
        }

        int eff_warn = s->warn_mc;
        int eff_crit = s->crit_mc;
        if (s->domain == THERM_DOM_SKIN) {
            if (ctx->perf_mode == PERF_MODE_MONSTER) {
                eff_warn = TEMP_SKIN_MONSTER_WARN_MC;
                eff_crit = TEMP_SKIN_MONSTER_CRIT_MC;
            } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE) {
                eff_warn = TEMP_SKIN_GAME_WARN_MC;
                eff_crit = TEMP_SKIN_GAME_CRIT_MC;
            } else {
                eff_warn = TEMP_SKIN_DAILY_WARN_MC;
                eff_crit = TEMP_SKIN_DAILY_CRIT_MC;
            }
        }
        therm_level_t slvl = THERM_NORMAL;
        if (mc >= s->emerg_mc ||
            (prev == THERM_EMERG && mc >= s->emerg_mc - TEMP_HYST_MC)) {
            slvl = THERM_EMERG;
        } else if (mc >= eff_crit ||
                   (prev >= THERM_CRIT && mc >= eff_crit - TEMP_HYST_MC)) {
            slvl = THERM_CRIT;
        } else if (mc >= eff_warn ||
                   (prev >= THERM_WARN && mc >= eff_warn - TEMP_HYST_MC)) {
            slvl = THERM_WARN;
        }
        if (slvl > next_lvl) {
            next_lvl = slvl;
        }
    }
    ctx->max_temp_mc = max_mc;
    ctx->max_skin_mc = max_skin;
    ctx->therm = next_lvl;

    /* Export scene thermal wall & auto-bypass hint for dijun_pd_jeita_guard (deduplicated!) */
    if (!ctx->dry_run) {
        char spath[PATH_MAX], sbody[192];
        build_path(ctx, spath, sizeof(spath), DEFAULT_THERMAL_SCENE_PATH);
        const bool is_game = (ctx->perf_mode == PERF_MODE_PERFORMANCE || ctx->perf_mode == PERF_MODE_MONSTER);
        const int wall_mc = (ctx->perf_mode == PERF_MODE_MONSTER)
                                ? TEMP_SKIN_MONSTER_CRIT_MC
                                : (is_game ? TEMP_SKIN_GAME_CRIT_MC : TEMP_SKIN_DAILY_CRIT_MC);
        const int req_bypass = (is_game && max_skin >= 38000) ? 1 : 0;
        int slen = snprintf(sbody, sizeof(sbody),
                            "scene=%s\nskin_wall_mc=%d\nmax_skin_mc=%d\nrequest_bypass=%d\n",
                            is_game ? "3d_game" : "daily_media", wall_mc, max_skin, req_bypass);
        if (slen > 0 && (size_t)slen < sizeof(sbody) &&
            strcmp(ctx->last_thermal_scene_body, sbody) != 0) {
            int sfd = open(spath, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            if (sfd >= 0) {
                if (pwrite(sfd, sbody, (size_t)slen, 0) == (ssize_t)slen) {
                    (void)ftruncate(sfd, (off_t)slen);
                    snprintf(ctx->last_thermal_scene_body, sizeof(ctx->last_thermal_scene_body), "%s", sbody);
                }
                close(sfd);
            }
        }
    }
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

static void scan_and_bind_processes(perf_ctx_t *ctx)
{
    ctx->proc_scan_count++;
    char proc_dir[PATH_MAX];
    build_path(ctx, proc_dir, sizeof(proc_dir), "/proc");
    DIR *d = opendir(proc_dir);
    if (!d) {
        return;
    }

    pid_t self_pid = getpid();
    pid_t best_app_pid = 0;
    uint64_t best_app_delta = 0;
    uint32_t vip_cnt = 0;
    uint32_t bg_cnt = 0;

    ctx->cached_rs_pid = 0;
    ctx->cached_composer_pid = 0;
    ctx->cached_sceneboard_pid = 0;

    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 2 || pid == self_pid) {
            continue;
        }

        char comm_p[PATH_MAX], cmd_p[PATH_MAX], comm[64] = {0}, cmdline[192] = {0};
        snprintf(comm_p, sizeof(comm_p), "%s/%s/comm", proc_dir, de->d_name);
        if (read_text_file(comm_p, comm, sizeof(comm)) <= 0) {
            continue;
        }
        snprintf(cmd_p, sizeof(cmd_p), "%s/%s/cmdline", proc_dir, de->d_name);
        int cfd = open(cmd_p, O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) {
            ssize_t r = read(cfd, cmdline, sizeof(cmdline) - 1);
            close(cfd);
            if (r > 0) {
                for (ssize_t i = 0; i < r; i++) {
                    if (cmdline[i] == '\0') cmdline[i] = ' ';
                }
                cmdline[r] = '\0';
            }
        }

        if (strcmp(comm, "render_service") == 0 || contains_icase(cmdline, "render_service")) {
            ctx->cached_rs_pid = pid;
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            vip_cnt += bind_render_threads_to_vip(ctx, pid);
            continue;
        }
        if (strcmp(comm, "composer_host") == 0 || contains_icase(cmdline, "composer_host")) {
            ctx->cached_composer_pid = pid;
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            vip_cnt += bind_render_threads_to_vip(ctx, pid);
            continue;
        }
        if (contains_icase(comm, "sceneboard") || contains_icase(cmdline, "com.ohos.sceneboard")) {
            ctx->cached_sceneboard_pid = pid;
            write_cgroup_member(ctx, "top-app", false, (int)pid);
            vip_cnt += bind_render_threads_to_vip(ctx, pid);
            continue;
        }
        if (is_background_daemon_name(comm, cmdline)) {
            write_cgroup_member(ctx, "background", false, (int)pid);
            bg_cnt++;
            continue;
        }

        /* Detect active foreground OHOS application (UID >= 10000 or bundle cmdline) */
        uint32_t uid = 0;
        if (read_proc_uid(ctx, pid, &uid) && uid >= 10000U) {
            uint64_t jif = 0;
            if (read_proc_jiffies(ctx, pid, &jif)) {
                uint64_t delta = lookup_and_update_proc_ticks(ctx, pid, jif);
                if (delta >= best_app_delta && (delta > 0 || best_app_pid == 0)) {
                    best_app_delta = delta;
                    best_app_pid = pid;
                }
            }
        }
    }
    closedir(d);

    /* Pin self daemon into system-background (0-3) so perf daemon never steals X925 cycles */
    if (ctx->sys_root[0] == '\0') {
        write_cgroup_member(ctx, "system-background", false, (int)self_pid);
    }

    if (best_app_pid > 1) {
        ctx->cached_focus_app_pid = best_app_pid;
        write_cgroup_member(ctx, "top-app", false, (int)best_app_pid);
        vip_cnt += bind_render_threads_to_vip(ctx, best_app_pid);
    }
    prune_stale_cgroup_cache(ctx, ctx->proc_scan_count);
    ctx->bound_vip_tids = vip_cnt;
    ctx->bound_bg_pids = bg_cnt;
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
           strcmp(name, "aod.conf") == 0 ||
           strcmp(name, "smart_aod.conf") == 0 ||
           strcmp(name, "aod_gesture.conf") == 0 ||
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
    for (;;) {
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

static bool drain_uevent_socket(perf_ctx_t *ctx, bool *out_devfreq_ev)
{
    if (out_devfreq_ev) {
        *out_devfreq_ev = false;
    }
    if (!ctx || ctx->uevent_fd < 0) {
        return false;
    }
    bool relevant = false;
    char buf[4096];
    for (;;) {
        ssize_t n = recv(ctx->uevent_fd, buf, sizeof(buf) - 1, MSG_DONTWAIT);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\0') {
                buf[i] = '\n';
            }
        }
        buf[n] = '\0';
        if (strstr(buf, "SUBSYSTEM=devfreq") != NULL) {
            relevant = true;
            if (out_devfreq_ev) {
                *out_devfreq_ev = true;
            }
        } else if (strstr(buf, "SUBSYSTEM=backlight") != NULL ||
                   strstr(buf, "SUBSYSTEM=drm") != NULL ||
                   strstr(buf, "SUBSYSTEM=power_supply") != NULL ||
                   strstr(buf, "SUBSYSTEM=leds") != NULL ||
                   strstr(buf, "SUBSYSTEM=typec") != NULL ||
                   strstr(buf, "SUBSYSTEM=extcon") != NULL) {
            relevant = true;
        }
    }
    return relevant;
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

static int apply_hgm_mode_live_rs(int32_t mode_id, int32_t *out_readback, void *user)
{
    (void)user;
    void *lib = dlopen("librender_service_client.z.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        return -ENOENT;
    }
    void *(*get_inst)(void) = (void *(*)(void))dlsym(
        lib, "_ZN4OHOS5Rosen12RSInterfaces11GetInstanceEv");
    void (*set_mode)(void *, int32_t) = (void (*)(void *, int32_t))dlsym(
        lib, "_ZN4OHOS5Rosen12RSInterfaces18SetRefreshRateModeEi");
    int32_t (*get_mode)(void *) = (int32_t (*)(void *))dlsym(
        lib, "_ZN4OHOS5Rosen12RSInterfaces25GetCurrentRefreshRateModeEv");
    if (!get_inst || !set_mode || !get_mode) {
        dlclose(lib);
        return -ENOSYS;
    }
    void *client = get_inst();
    if (!client) {
        dlclose(lib);
        return -ENODEV;
    }
    set_mode(client, mode_id);
    int32_t after = get_mode(client);
    if (after != mode_id && mode_id == REFRESH_MODE_LOCK120) {
        set_mode(client, REFRESH_MODE_HIGH);
        after = get_mode(client);
    }
    if (out_readback) {
        *out_readback = after;
    }
    dlclose(lib);
    return (after == mode_id || (mode_id == REFRESH_MODE_LOCK120 && after == REFRESH_MODE_HIGH)) ? 0 : -EAGAIN;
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
        if (ctx->refresh_applied_id != (int32_t)parsed) {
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
        } else if (strcmp(k, "ifname") == 0 && is_safe_wifi_token(v, sizeof(new_if))) {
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

static bool sync_wifi_power_save(perf_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) {
        return false;
    }

    if (!ctx->wifi_ps_enabled) {
        ctx->screen_off_since_ms = 0;
        if (ctx->wifi_ps_state == WIFI_PS_ON) {
            if (ctx->last_wifi_ps_attempt_ms != 0 &&
                now_ms >= ctx->last_wifi_ps_attempt_ms &&
                (now_ms - ctx->last_wifi_ps_attempt_ms) < ctx->wifi_ps_retry_cooldown_ms) {
                return false;
            }
            int rc = invoke_wifi_ps_ctl(ctx, false);
            if (rc == 0) {
                ctx->wifi_ps_state = WIFI_PS_CAM_OFF;
                ctx->wifi_ps_off_calls++;
                ctx->last_wifi_ps_attempt_ms = 0;
                log_msg(ctx, "wifi_ps disabled by policy -> CAM_OFF restored (ifname=%s)", ctx->wifi_ifname);
                return true;
            }
            ctx->wifi_ps_fail_count++;
            ctx->last_wifi_ps_attempt_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
        }
        return false;
    }

    /* Screen-off debounce + W49B-T5 3s < 64 KB/s throughput guard */
    if (!ctx->screen_on && ctx->dsi_disabled) {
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
                int rc_wake = invoke_wifi_ps_ctl(ctx, false);
                if (rc_wake == 0) {
                    ctx->wifi_ps_state = WIFI_PS_CAM_OFF;
                    ctx->wifi_ps_off_calls++;
                    ctx->last_wifi_ps_attempt_ms = 0ULL;
                    log_msg(ctx, "wifi_ps active transfer %" PRIu64 " B/s >= %" PRIu64 " B/s -> CAM_OFF restored",
                            cur_bps, ctx->wifi_tp_max_bps);
                    return true;
                }
            }
            return false;
        }

        if (ctx->wifi_ps_state == WIFI_PS_ON) {
            return false;
        }
        if (ctx->last_wifi_ps_attempt_ms != 0ULL &&
            now_ms >= ctx->last_wifi_ps_attempt_ms &&
            (now_ms - ctx->last_wifi_ps_attempt_ms) < ctx->wifi_ps_retry_cooldown_ms) {
            return false;
        }
        int rc = invoke_wifi_ps_ctl(ctx, true);
        if (rc == 0) {
            ctx->wifi_ps_state = WIFI_PS_ON;
            ctx->wifi_ps_on_calls++;
            ctx->last_wifi_ps_attempt_ms = 0ULL;
            log_msg(ctx, "wifi_ps transition -> PS_ON (dsi_off_ms=%" PRIu64 " >= %" PRIu64 " tp_bps=%" PRIu64 " ifname=%s)",
                    elapsed, ctx->wifi_ps_debounce_ms, cur_bps, ctx->wifi_ifname);
            return true;
        }
        ctx->wifi_ps_fail_count++;
        ctx->last_wifi_ps_attempt_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
        log_msg(ctx, "wifi_ps PS_ON failed rc=%d (fail_count=%" PRIu64 ")", rc, ctx->wifi_ps_fail_count);
        return false;
    }

    record_wifi_tp_sample(ctx, now_ms, false);

    /* Screen-on active wake path: cancel pending debounce and restore CAM_OFF immediately */
    if (ctx->screen_on && !ctx->aod_doze_active) {
        if (ctx->screen_off_since_ms != 0ULL) {
            if (ctx->wifi_ps_state != WIFI_PS_ON) {
                ctx->wifi_ps_debounce_aborts++;
                log_msg(ctx, "wifi_ps screen-off debounce aborted before %" PRIu64 "ms (aborts=%" PRIu64 ")",
                        ctx->wifi_ps_debounce_ms, ctx->wifi_ps_debounce_aborts);
            }
            ctx->screen_off_since_ms = 0ULL;
        }
        if (ctx->wifi_ps_state != WIFI_PS_CAM_OFF) {
            if (ctx->last_wifi_ps_attempt_ms != 0ULL &&
                now_ms >= ctx->last_wifi_ps_attempt_ms &&
                (now_ms - ctx->last_wifi_ps_attempt_ms) < ctx->wifi_ps_retry_cooldown_ms) {
                return false;
            }
            int rc = invoke_wifi_ps_ctl(ctx, false);
            if (rc == 0) {
                ctx->wifi_ps_state = WIFI_PS_CAM_OFF;
                ctx->wifi_ps_off_calls++;
                ctx->last_wifi_ps_attempt_ms = 0ULL;
                log_msg(ctx, "wifi_ps transition -> CAM_OFF on screen wake (ifname=%s)", ctx->wifi_ifname);
                return true;
            }
            ctx->wifi_ps_fail_count++;
            ctx->last_wifi_ps_attempt_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
            log_msg(ctx, "wifi_ps CAM_OFF failed rc=%d (fail_count=%" PRIu64 ")", rc, ctx->wifi_ps_fail_count);
            return false;
        }
    } else {
        /* AOD_DOZE or non-DSI-disabled transition: disarm screen-off debounce timer */
        ctx->screen_off_since_ms = 0ULL;
    }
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

static bool reload_thermd_ceiling_if_needed(perf_ctx_t *ctx, bool force)
{
    if (!ctx || ctx->thermd_ceiling_path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (stat(ctx->thermd_ceiling_path, &st) != 0) {
        if (ctx->thermd_online) {
            ctx->thermd_online = false;
            for (size_t i = 0; i < MAX_CLUSTERS; i++) ctx->thermd_cpu_ceiling_khz[i] = 0;
            ctx->thermd_gpu_ceiling_hz = 0;
            ctx->thermd_ddr_ceiling_hz = 0;
            return true;
        }
        return false;
    }
    if (!force && ctx->thermd_online &&
        st.st_mtim.tv_sec == ctx->thermd_ceiling_mtime_sec &&
        st.st_mtim.tv_nsec == ctx->thermd_ceiling_mtime_nsec &&
        st.st_size == ctx->thermd_ceiling_size) {
        return false;
    }
    ctx->thermd_ceiling_mtime_sec = st.st_mtim.tv_sec;
    ctx->thermd_ceiling_mtime_nsec = st.st_mtim.tv_nsec;
    ctx->thermd_ceiling_size = st.st_size;

    char buf[1024] = {0};
    if (read_text_file(ctx->thermd_ceiling_path, buf, sizeof(buf)) <= 0) {
        ctx->thermd_online = false;
        return false;
    }

    bool alive = false;
    uint64_t c[MAX_CLUSTERS] = {0, 0, 0, 0};
    uint64_t gpu_c = 0, ddr_c = 0;
    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "thermd_alive") == 0) {
            alive = (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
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
        }
    }

    ctx->thermd_online = alive;
    for (size_t i = 0; i < MAX_CLUSTERS; i++) {
        ctx->thermd_cpu_ceiling_khz[i] = alive ? c[i] : 0ULL;
    }
    ctx->thermd_gpu_ceiling_hz = alive ? gpu_c : 0ULL;
    ctx->thermd_ddr_ceiling_hz = alive ? ddr_c : 0ULL;
    ctx->thermd_ceiling_reloads++;
    return true;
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

static void apply_cluster_bounds(perf_ctx_t *ctx, size_t idx, uint64_t req_min_khz, uint64_t req_max_khz)
{
    if (idx >= MAX_CLUSTERS || !ctx->clusters[idx].present) {
        return;
    }
    cpu_cluster_t *c = &ctx->clusters[idx];
    if (ctx->thermd_online && ctx->thermd_cpu_ceiling_khz[idx] > 0ULL &&
        ctx->thermd_cpu_ceiling_khz[idx] < req_max_khz) {
        req_max_khz = ctx->thermd_cpu_ceiling_khz[idx];
    }
    uint64_t tgt_min = snap_to_opp(c->opp_khz, c->opp_count, req_min_khz,
                                   c->cpuinfo_min_khz, c->cpuinfo_max_khz);
    uint64_t tgt_max = snap_to_opp(c->opp_khz, c->opp_count, req_max_khz,
                                   c->cpuinfo_min_khz, c->cpuinfo_max_khz);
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
    uint64_t tgt_min = pick_opp_percent(df->opp_hz, df->opp_count, min_pct,
                                        df->hw_min_hz, df->hw_max_hz);
    uint64_t tgt_max = pick_opp_percent(df->opp_hz, df->opp_count, max_pct,
                                        df->hw_min_hz, df->hw_max_hz);
    if (ctx->thermd_online) {
        uint64_t cap_hz = 0ULL;
        if (df->kind == DEVFREQ_KIND_GPU) cap_hz = ctx->thermd_gpu_ceiling_hz;
        else if (df->kind == DEVFREQ_KIND_DDR) cap_hz = ctx->thermd_ddr_ceiling_hz;
        if (cap_hz > 0ULL && cap_hz < tgt_max) {
            tgt_max = snap_to_opp(df->opp_hz, df->opp_count, cap_hz, df->hw_min_hz, df->hw_max_hz);
            if (tgt_max > cap_hz && df->opp_count > 0) {
                /* Floor-snap so effective max never exceeds thermd thermal ceiling */
                uint64_t best = df->opp_hz[0];
                for (size_t j = 0; j < df->opp_count; j++) {
                    if (df->opp_hz[j] <= cap_hz) best = df->opp_hz[j];
                }
                tgt_max = best;
            }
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
    const char *xres_vals[MAX_XRES_KNOBS];
    const char *gpu_pol = NULL;

    if (target == PERF_STATE_STANDBY || target == PERF_STATE_AOD_DOZE) {
        walt_vals[0] = "95 95 95"; /* sched_upmigrate */
        walt_vals[1] = "85 85 85"; /* sched_downmigrate */
        walt_vals[2] = "100";      /* sched_group_upmigrate */
        walt_vals[3] = "90";       /* sched_group_downmigrate */
        walt_vals[4] = "51";       /* sched_min_task_util_for_boost */
        walt_vals[5] = "40";       /* sched_min_task_util_for_colocation */
        walt_vals[6] = "0";        /* sched_boost_on_input */
        walt_vals[7] = "0";        /* input_boost_ms */
        xres_vals[0] = "95";       /* hispeed_load */
        xres_vals[1] = "10000";    /* min_sample_time */
        xres_vals[2] = "20000";    /* rate_limit_us */
        gpu_pol = "0:90:300000000:12,85:441600000:92:556800000:96";
    } else if (target == PERF_STATE_THERMAL_GUARD) {
        walt_vals[0] = "92 92 92";
        walt_vals[1] = "82 82 82";
        walt_vals[2] = "105";
        walt_vals[3] = "92";
        walt_vals[4] = "51";
        walt_vals[5] = "45";
        walt_vals[6] = "0";
        walt_vals[7] = "0";
        xres_vals[0] = "92";
        xres_vals[1] = "10000";
        xres_vals[2] = "10000";
        gpu_pol = "0:88:441600000:10,82:300000000:90:556800000:95";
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
            xres_vals[0] = "82";
            xres_vals[1] = "20000";
            xres_vals[2] = "5000";
            gpu_pol = "0:78:441600000:8,72:300000000:85:672000000:92";
        } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE || ctx->perf_mode == PERF_MODE_MONSTER) {
            walt_vals[0] = "65 65 65";
            walt_vals[1] = "55 55 55";
            walt_vals[2] = "75";
            walt_vals[3] = "60";
            walt_vals[4] = "10";
            walt_vals[5] = "10";
            walt_vals[6] = "1";
            walt_vals[7] = "220";
            xres_vals[0] = "60";
            xres_vals[1] = "40000";
            xres_vals[2] = "1500";
            gpu_pol = "0:55:806400000:4,50:672000000:68:1036800000:78";
        } else {
            /* Opt4 Anti-Fight Balanced policy: hispeed_load=78, free 52-208MHz vfreq floor */
            walt_vals[0] = "78 78 78";
            walt_vals[1] = "68 68 68";
            walt_vals[2] = "90";
            walt_vals[3] = "75";
            walt_vals[4] = "25";
            walt_vals[5] = "20";
            walt_vals[6] = "1";
            walt_vals[7] = "140";
            xres_vals[0] = "75";
            xres_vals[1] = "30000";
            xres_vals[2] = "2000";
            gpu_pol = "0:78:556800000:6,72:441600000:78:672000000:86";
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
            xres_vals[0] = "90";
            xres_vals[1] = "15000";
            xres_vals[2] = "8000";
            gpu_pol = "0:85:441600000:10,78:300000000:88:672000000:94";
        } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE || ctx->perf_mode == PERF_MODE_MONSTER) {
            walt_vals[0] = "72 72 72";
            walt_vals[1] = "62 62 62";
            walt_vals[2] = "82";
            walt_vals[3] = "68";
            walt_vals[4] = "18";
            walt_vals[5] = "15";
            walt_vals[6] = "1";
            walt_vals[7] = "160";
            xres_vals[0] = "72";
            xres_vals[1] = "25000";
            xres_vals[2] = "2000";
            gpu_pol = "0:68:672000000:6,62:556800000:78:921600000:86";
        } else {
            walt_vals[0] = "78 78 78";
            walt_vals[1] = "68 68 68";
            walt_vals[2] = "90";
            walt_vals[3] = "75";
            walt_vals[4] = "25";
            walt_vals[5] = "20";
            walt_vals[6] = "1";
            walt_vals[7] = "140";
            xres_vals[0] = "75";
            xres_vals[1] = "30000";
            xres_vals[2] = "2000";
            gpu_pol = "0:78:556800000:6,72:441600000:78:672000000:86";
        }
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
                if (write_cached_knob(ctx, &ctx->xres_knobs[c][k], xres_vals[k])) {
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
        /* Low-power 30Hz AP-DOZE / AOD envelope: smooth clock redraw on A520/A725, zero X925 ramp */
        apply_cluster_bounds(ctx, 0, c0_min, 1036800ULL);
        apply_cluster_bounds(ctx, 1, c2_min, 1200000ULL);
        apply_cluster_bounds(ctx, 2, c4_min, 1536000ULL);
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

    case PERF_STATE_IDLE:
        if (ctx->perf_mode == PERF_MODE_POWERSAVE) {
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
        } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE) {
            apply_cluster_bounds(ctx, 0, 835200ULL,  c0_max);
            apply_cluster_bounds(ctx, 1, 1017600ULL, c2_max);
            apply_cluster_bounds(ctx, 2, 1344000ULL, c4_max);
            apply_cluster_bounds(ctx, 3, 2044800ULL, c8_max);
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
        } else if (ctx->perf_mode == PERF_MODE_MONSTER) {
            apply_cluster_bounds(ctx, 0, 1411200ULL, c0_max);
            apply_cluster_bounds(ctx, 1, 1536000ULL, c2_max);
            apply_cluster_bounds(ctx, 2, 2678400ULL, c4_max);
            apply_cluster_bounds(ctx, 3, 2976000ULL, c8_max);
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
            /* Opt4 Anti-Fight idle: ALL floors at opp[0] (removes legacy DDR 15% floor & frees G925 52-208MHz vfreq) */
            apply_cluster_bounds(ctx, 0, c0_min, c0_max);
            apply_cluster_bounds(ctx, 1, c2_min, c2_max);
            apply_cluster_bounds(ctx, 2, c4_min, c4_max);
            apply_cluster_bounds(ctx, 3, c8_min, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, 100U);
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

    case PERF_STATE_INTERACTION:
        if (ctx->perf_mode == PERF_MODE_POWERSAVE) {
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
        } else if (ctx->perf_mode == PERF_MODE_PERFORMANCE) {
            apply_cluster_bounds(ctx, 0, 1411200ULL, c0_max);
            apply_cluster_bounds(ctx, 1, 1718400ULL, c2_max);
            apply_cluster_bounds(ctx, 2, 2678400ULL, c4_max);
            apply_cluster_bounds(ctx, 3, 2976000ULL, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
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
        } else if (ctx->perf_mode == PERF_MODE_MONSTER) {
            apply_cluster_bounds(ctx, 0, 1603200ULL, c0_max);
            apply_cluster_bounds(ctx, 1, 1718400ULL, c2_max);
            apply_cluster_bounds(ctx, 2, 2928000ULL, c4_max);
            apply_cluster_bounds(ctx, 3, 3148800ULL, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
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
             * Opt4 Anti-Fight Balanced interaction:
             *   - Removed brute-force X925 2.59GHz & GPU 672MHz touch floor locks;
             *   - Yield elastic ramp to kernel touch_boost (12ms/40ms) + WALT + VIP bridge;
             *   - Keep GPU floor at opp[0] to unlock Mali-G925 52-208MHz 4-level virtual core-off;
             *   - Keep DDR/L3 floor at opp[0] for hardware ddr_flux demand scaling.
             */
            apply_cluster_bounds(ctx, 0, c0_min, c0_max);
            apply_cluster_bounds(ctx, 1, c2_min, c2_max);
            apply_cluster_bounds(ctx, 2, c4_min, c4_max);
            apply_cluster_bounds(ctx, 3, c8_min, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, 100U);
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

    case PERF_STATE_THERMAL_GUARD:
    default: {
        bool emerg = (ctx->therm >= THERM_EMERG);
        bool crit  = (ctx->therm >= THERM_CRIT);
        apply_cluster_bounds(ctx, 0, c0_min, emerg ? 1411200ULL : c0_max);
        apply_cluster_bounds(ctx, 1, c2_min, emerg ? 1536000ULL : c2_max);
        apply_cluster_bounds(ctx, 2, c4_min, emerg ? 1900800ULL : (crit ? 2544000ULL : 2928000ULL));
        apply_cluster_bounds(ctx, 3, c8_min, emerg ? 2044800ULL : (crit ? 2592000ULL : 3148800ULL));
        for (size_t i = 0; i < ctx->devfreq_count; i++) {
            unsigned max_pct = emerg ? 35U : (crit ? 60U : 80U);
            apply_devfreq_pct(ctx, &ctx->devfreqs[i], 0U, max_pct);
        }
        write_cpuset_cpus_dedup(ctx, "vip",        emerg ? "0-7" : "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
        write_cpuset_cpus_dedup(ctx, "top-app",    emerg ? "0-7" : "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
        write_cpuset_cpus_dedup(ctx, "foreground", "0-5",                 ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
        write_cpuset_cpus_dedup(ctx, "background", "0-2",                 ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 0,  &ctx->last_top_uclamp_min);
        write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", emerg ? 55 : 80, &ctx->last_top_uclamp_max);
        write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 0,  &ctx->last_fg_uclamp_min);
        write_uclamp_dedup(ctx, "background", "cpu.uclamp.max", 20, &ctx->last_bg_uclamp_max);
        break;
    }
    }
    apply_walt_xres_gpu_policy(ctx, target);
}

static void write_status_snapshot_path(const perf_ctx_t *ctx, const char *target_path)
{
    if (!target_path || target_path[0] == '\0' || ctx->dry_run) {
        return;
    }
    ensure_parent_dir(target_path);
    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", target_path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return;
    }

    char body[3072];
    int len = snprintf(
        body, sizeof(body),
        "version=%s\n"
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
        "wifi_ps_state=%s\n"
        "wifi_ps_debounce_ms=%" PRIu64 "\n"
        "wifi_ps_on_calls=%" PRIu64 "\n"
        "wifi_ps_off_calls=%" PRIu64 "\n"
        "wifi_ps_debounce_aborts=%" PRIu64 "\n"
        "wifi_ps_fail_count=%" PRIu64 "\n"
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
        "audio_active=%d\n"
        "wakelock_held=%d\n"
        "s2idle_ready=%d\n"
        "s2idle_entries=%" PRIu64 "\n"
        "s2idle_poll_infinite_waits=%" PRIu64 "\n"
        "standby_therm_skips=%" PRIu64 "\n"
        "sysfs_writes=%" PRIu64 "\n"
        "sysfs_dedup_hits=%" PRIu64 "\n"
        "cgroup_dedup_hits=%" PRIu64 "\n"
        "ddr_gov_writes=%" PRIu64 "\n",
        PERF_DAEMON_VERSION,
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
        wifi_ps_state_name(ctx->wifi_ps_state),
        ctx->wifi_ps_debounce_ms,
        ctx->wifi_ps_on_calls,
        ctx->wifi_ps_off_calls,
        ctx->wifi_ps_debounce_aborts,
        ctx->wifi_ps_fail_count,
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
        ctx->audio_active ? 1 : 0,
        ctx->wakelock_held ? 1 : 0,
        ctx->s2idle_ready ? 1 : 0,
        ctx->s2idle_entries,
        ctx->s2idle_poll_infinite_waits,
        ctx->standby_therm_skips,
        ctx->sysfs_writes,
        ctx->sysfs_dedup_hits,
        ctx->cgroup_dedup_hits,
        ctx->ddr_gov_writes);
    if (len <= 0) {
        return;
    }
    if ((size_t)len >= sizeof(body)) {
        len = (int)(sizeof(body) - 1);
    }

    mode_t m = umask(0002);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
    umask(m);
    if (fd >= 0) {
        ssize_t wr = write(fd, body, (size_t)len);
        close(fd);
        if (wr == (ssize_t)len) {
            (void)rename(tmp_path, target_path);
        } else {
            (void)unlink(tmp_path);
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

int dijun_perf_daemon_init(perf_ctx_t *ctx, const char *sys_root_opt)
{
    if (!ctx) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);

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
    build_path(ctx, ctx->perf_mode_path, sizeof(ctx->perf_mode_path), DEFAULT_PERF_MODE_PATH);
    build_path(ctx, ctx->refresh_mode_path, sizeof(ctx->refresh_mode_path), DEFAULT_REFRESH_MODE_PATH);
    build_path(ctx, ctx->wifi_ps_conf_path, sizeof(ctx->wifi_ps_conf_path), DEFAULT_WIFI_PS_CONF_PATH);
    build_path(ctx, ctx->thermd_ceiling_path, sizeof(ctx->thermd_ceiling_path), DEFAULT_THERM_CEILING_PATH);
    ctx->screen_on = true;
    ctx->dsi_disabled = false;
    ctx->aod_doze_active = false;
    ctx->wifi_ps_enabled = true;
    ctx->wifi_ps_state = WIFI_PS_UNKNOWN;
    ctx->wifi_ps_debounce_ms = DEFAULT_WIFI_PS_DEBOUNCE_MS;
    ctx->wifi_ps_retry_cooldown_ms = DEFAULT_WIFI_PS_RETRY_MS;
    ctx->wifi_tp_window_ms = DEFAULT_WIFI_TP_WINDOW_MS;
    ctx->wifi_tp_max_bps = DEFAULT_WIFI_TP_MAX_BPS;
    snprintf(ctx->wifi_ifname, sizeof(ctx->wifi_ifname), "%s", DEFAULT_WIFI_IFNAME);
    snprintf(ctx->mt6639_ctl_path, sizeof(ctx->mt6639_ctl_path), "%s", DEFAULT_MT6639_CTL_PATH);
    for (size_t i = 0; i < MAX_INPUT_FDS; i++) {
        ctx->input_fds[i] = -1;
    }

    discover_cpu_clusters(ctx);
    discover_devfreq_nodes(ctx);
    discover_walt_and_xres_knobs(ctx);
    discover_display_and_thermal(ctx);
    init_cgroups(ctx);
    refresh_input_fds(ctx);
    init_perf_mode_watch(ctx);
    init_uevent_socket(ctx);
    (void)reload_perf_mode_if_needed(ctx, true);
    (void)reload_thermd_ceiling_if_needed(ctx, true);
    prewarm_xring_heaps_64k(ctx);
    cleanup_boot_500ma_limit_once(ctx);
    return 0;
}

void dijun_perf_daemon_destroy(perf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    close_input_fds(ctx);
    if (ctx->inotify_fd >= 0) {
        close(ctx->inotify_fd);
        ctx->inotify_fd = -1;
        ctx->inotify_wd = -1;
    }
    if (ctx->uevent_fd >= 0) {
        close(ctx->uevent_fd);
        ctx->uevent_fd = -1;
    }
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

perf_state_t dijun_perf_daemon_step(perf_ctx_t *ctx, uint64_t now_ms, bool synthetic_touch)
{
    pthread_mutex_lock(&ctx->lock);

    /* Sample display & AOD state FIRST so spurious screen-off input never triggers touch boost! */
    sample_display_power_state(ctx);
    bool raw_touch = synthetic_touch || drain_touch_events(ctx);
    if (raw_touch) {
        if (ctx->screen_on && !ctx->aod_doze_active) {
            ctx->last_touch_ms = now_ms;
            ctx->touch_bursts++;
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

    bool mode_changed = reload_perf_mode_if_needed(ctx, false);
    bool therm_ceil_changed = reload_thermd_ceiling_if_needed(ctx, false);

    /* unified: suspend 60s thermal polling in unplugged s2idle unless mode_changed */
    sample_s2idle_eligibility(ctx);
    bool steady_low_power = ((!ctx->screen_on && ctx->state == PERF_STATE_STANDBY) ||
                             (ctx->aod_doze_active && ctx->state == PERF_STATE_AOD_DOZE));
    if (!mode_changed && ctx->s2idle_ready && ctx->state == PERF_STATE_STANDBY) {
        ctx->standby_therm_skips++;
    } else if (mode_changed || !steady_low_power || ctx->last_therm_sample_ms == 0 ||
               (now_ms >= ctx->last_therm_sample_ms &&
                (now_ms - ctx->last_therm_sample_ms) >= STANDBY_THERM_INTERVAL_MS)) {
        ctx->last_therm_sample_ms = now_ms;
        sample_thermal(ctx);
    }

    /* Strictly 0 Hz /proc scan during screen-off STANDBY and AP-DOZE AOD! */
    if (ctx->screen_on && !ctx->aod_doze_active) {
        if (ctx->last_proc_scan_ms == 0 ||
            (now_ms - ctx->last_proc_scan_ms) >= PROC_RESCAN_INTERVAL_MS) {
            ctx->last_proc_scan_ms = now_ms;
            scan_and_bind_processes(ctx);
        }
        ctx->frame_busy = sample_render_busy(ctx);
        if (ctx->frame_busy) {
            ctx->last_render_busy_ms = now_ms;
            ctx->render_bursts++;
        }
    } else {
        ctx->frame_busy = false;
        ctx->last_render_busy_ms = 0;
        ctx->last_touch_ms = 0;
    }

    if (ctx->screen_on && !ctx->aod_doze_active && (now_ms - ctx->last_input_rescan_ms) >= 30000ULL) {
        ctx->last_input_rescan_ms = now_ms;
        if (ctx->input_fd_count == 0) {
            refresh_input_fds(ctx);
        }
    }

    bool touch_active = (ctx->last_touch_ms > 0 &&
                         now_ms >= ctx->last_touch_ms &&
                         (now_ms - ctx->last_touch_ms) <= ctx->boost_hold_ms);
    bool render_active = ctx->frame_busy ||
                         (ctx->last_render_busy_ms > 0 &&
                          now_ms >= ctx->last_render_busy_ms &&
                          (now_ms - ctx->last_render_busy_ms) <= ctx->render_hold_ms);

    /*
     * Priority: BRI==0 STANDBY > AOD_DOZE > thermal guard > interaction > idle.
     * Opt4 decoupling: when user-space dijun_xring_thermd (DTPC-v1) is online, yield
     * moderate skin-temp throttling (THERM_WARN) to thermd's smooth 2s ceiling and
     * only engage emergency PERF_STATE_THERMAL_GUARD on THERM_CRIT / THERM_EMERG.
     */
    bool engage_therm_guard = ctx->thermd_online
                              ? (ctx->therm >= THERM_CRIT)
                              : (ctx->therm >= THERM_WARN);
    perf_state_t next = PERF_STATE_IDLE;
    if (!ctx->screen_on) {
        next = PERF_STATE_STANDBY;
    } else if (ctx->aod_doze_active) {
        next = PERF_STATE_AOD_DOZE;
    } else if (engage_therm_guard) {
        next = PERF_STATE_THERMAL_GUARD;
    } else if (touch_active || render_active) {
        next = PERF_STATE_INTERACTION;
    } else {
        next = PERF_STATE_IDLE;
    }

    if (next != PERF_STATE_STANDBY && next != PERF_STATE_AOD_DOZE &&
        (!ctx->walt_ready || !ctx->xres_ready) &&
        ctx->knob_reprobe_attempts < 12U &&
        (ctx->last_knob_reprobe_ms == 0ULL || now_ms < ctx->last_knob_reprobe_ms ||
         (now_ms - ctx->last_knob_reprobe_ms) >= 5000ULL)) {
        bool prev_walt = ctx->walt_ready;
        bool prev_xres = ctx->xres_ready;
        ctx->last_knob_reprobe_ms = now_ms;
        ctx->knob_reprobe_attempts++;
        discover_walt_and_xres_knobs(ctx);
        if ((!prev_walt && ctx->walt_ready) || (!prev_xres && ctx->xres_ready)) {
            log_msg(ctx, "late-probe walt=%d xres=%d attempt=%u",
                    ctx->walt_ready ? 1 : 0, ctx->xres_ready ? 1 : 0,
                    ctx->knob_reprobe_attempts);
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

    bool state_changed = (next != ctx->state);
    apply_perf_profile(ctx, next);
    bool refresh_applied_now = sync_refresh_mode_if_needed(ctx, now_ms);
    bool wifi_ps_changed = sync_wifi_power_save(ctx, now_ms);
    bool prev_s2idle = ctx->s2idle_ready;
    sample_s2idle_eligibility(ctx);
    bool s2idle_changed = (ctx->s2idle_ready != prev_s2idle);
    bool changed = state_changed || mode_changed || therm_ceil_changed || refresh_applied_now ||
                   wifi_ps_changed || s2idle_changed || devfreq_added;

    if (state_changed) {
        perf_state_t prev = ctx->state;
        ctx->state = next;
        ctx->transitions++;
        log_msg(ctx, "transition %s -> %s (mode=%s screen=%d aod=%d busy=%d temp_mc=%d vip_tids=%u writes=%" PRIu64 " dedup=%" PRIu64 ")",
                perf_state_name(prev), perf_state_name(next), perf_mode_name(ctx->perf_mode),
                ctx->screen_on ? 1 : 0, ctx->aod_doze_active ? 1 : 0, ctx->frame_busy ? 1 : 0,
                ctx->max_temp_mc, ctx->bound_vip_tids, ctx->sysfs_writes, ctx->sysfs_dedup_hits);
    }

    maybe_write_status(ctx, now_ms, changed);
    pthread_mutex_unlock(&ctx->lock);
    return next;
}

int dijun_perf_daemon_compute_poll_timeout_ms(const perf_ctx_t *ctx, perf_state_t st)
{
    if (!ctx) {
        return DEFAULT_POLL_IDLE_MS;
    }
    if (st == PERF_STATE_STANDBY) {
        if (ctx->wifi_ps_enabled && ctx->dsi_disabled &&
            ctx->wifi_ps_state != WIFI_PS_ON &&
            ctx->screen_off_since_ms != 0ULL &&
            ctx->last_wifi_ps_attempt_ms == 0ULL) {
            return (ctx->poll_standby_ms > WIFI_PS_DEBOUNCE_POLL_MS)
                       ? WIFI_PS_DEBOUNCE_POLL_MS
                       : ctx->poll_standby_ms;
        }
        if (ctx->s2idle_ready) {
            return -1;
        }
        return ctx->poll_standby_ms;
    }
    if (st == PERF_STATE_AOD_DOZE) {
        return ctx->poll_aod_ms;
    }
    if (st == PERF_STATE_INTERACTION) {
        return ctx->poll_active_ms;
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
    const char *custom_metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool once = false;
    bool dry_run = false;
    bool verbose = false;
    bool no_wifi_ps = false;
    uint64_t boost_ms = DEFAULT_BOOST_HOLD_MS;
    uint64_t wifi_ps_debounce_ms = DEFAULT_WIFI_PS_DEBOUNCE_MS;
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
        } else if (strcmp(argv[i], "--wifi-ps-debounce-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v >= 50UL && v <= 60000UL) wifi_ps_debounce_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--mt6639-ctl") == 0 && i + 1 < argc) {
            custom_mt6639_ctl = argv[++i];
        } else if (strcmp(argv[i], "--wifi-ifname") == 0 && i + 1 < argc) {
            custom_wifi_ifname = argv[++i];
        } else if (strcmp(argv[i], "--no-wifi-ps") == 0) {
            no_wifi_ps = true;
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

    dijun_perf_daemon_init(ctx, custom_root);
    ctx->dry_run = dry_run;
    ctx->verbose = verbose;
    ctx->boost_hold_ms = boost_ms;
    ctx->poll_active_ms = poll_ms;
    ctx->poll_aod_ms = aod_ms;
    ctx->poll_standby_ms = standby_ms;
    if (no_wifi_ps) {
        ctx->wifi_ps_enabled = false;
    }
    if (wifi_ps_debounce_ms != DEFAULT_WIFI_PS_DEBOUNCE_MS) {
        ctx->wifi_ps_debounce_ms = wifi_ps_debounce_ms;
    }
    if (custom_mt6639_ctl && custom_mt6639_ctl[0] == '/' &&
        is_safe_wifi_token(custom_mt6639_ctl, sizeof(ctx->mt6639_ctl_path))) {
        snprintf(ctx->mt6639_ctl_path, sizeof(ctx->mt6639_ctl_path), "%s", custom_mt6639_ctl);
    }
    if (custom_wifi_ifname && is_safe_wifi_token(custom_wifi_ifname, sizeof(ctx->wifi_ifname))) {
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

    log_msg(ctx, "vdi-style identity: dijun_xring_perf_daemon %s started (clusters=%zu devfreq=%zu gpu=%d ddr=%d l3=%d walt=%d xres=%d gpu_pol=%d standby_ms=%d wifi_ps=%d deb_ms=%" PRIu64 " uevent_fd=%d)",
            PERF_DAEMON_VERSION, ctx->present_clusters, ctx->devfreq_count,
            ctx->devfreq_gpu_present ? 1 : 0, ctx->devfreq_ddr_present ? 1 : 0,
            ctx->devfreq_l3_present ? 1 : 0,
            ctx->walt_ready ? 1 : 0, ctx->xres_ready ? 1 : 0,
            ctx->gpu_dyn_policy.present ? 1 : 0, ctx->poll_standby_ms,
            ctx->wifi_ps_enabled ? 1 : 0, ctx->wifi_ps_debounce_ms,
            ctx->uevent_fd);

    uint64_t t0_cpu_ns = proc_cpu_ns();
    uint64_t t0_wall_ms = monotonic_ms();

    while (!g_stop) {
        ctx->loop_iterations++;
        uint64_t now = monotonic_ms();
        perf_state_t st = dijun_perf_daemon_step(ctx, now, false);
        if (once) {
            break;
        }

        int timeout_ms = dijun_perf_daemon_compute_poll_timeout_ms(ctx, st);
        /* Bug-Hunt #13: never poll touch input fds in screen-off STANDBY / AOD_DOZE;
         * display wakeups arrive via drm/backlight uevent or standby_ms fallback. */
        bool poll_inputs = (st != PERF_STATE_STANDBY && st != PERF_STATE_AOD_DOZE);

        uint64_t wait_start_ms = monotonic_ms();
        uint64_t deadline_ms = (timeout_ms >= 0) ? (wait_start_ms + (uint64_t)timeout_ms) : UINT64_MAX;
        bool counted_inf_wait = false;

        while (!g_stop) {
            int rem_ms = -1;
            if (timeout_ms >= 0) {
                uint64_t cur_ms = monotonic_ms();
                if (cur_ms >= deadline_ms) {
                    break;
                }
                rem_ms = (int)(deadline_ms - cur_ms);
            }

            struct pollfd pfds[MAX_INPUT_FDS + 2];
            int pfd_input_slot[MAX_INPUT_FDS + 2];
            nfds_t nfds = 0;
            int inotify_pfd_idx = -1;
            int uevent_pfd_idx = -1;

            if (poll_inputs) {
                for (size_t i = 0; i < ctx->input_fd_count; i++) {
                    if (ctx->input_fds[i] >= 0) {
                        pfd_input_slot[nfds] = (int)i;
                        pfds[nfds].fd = ctx->input_fds[i];
                        pfds[nfds].events = POLLIN;
                        pfds[nfds].revents = 0;
                        nfds++;
                    }
                }
            }
            if (ctx->inotify_fd >= 0) {
                inotify_pfd_idx = (int)nfds;
                pfd_input_slot[nfds] = -1;
                pfds[nfds].fd = ctx->inotify_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (ctx->uevent_fd >= 0) {
                uevent_pfd_idx = (int)nfds;
                pfd_input_slot[nfds] = -1;
                pfds[nfds].fd = ctx->uevent_fd;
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
                break;
            }

            if (rem_ms < 0 && !counted_inf_wait) {
                pthread_mutex_lock(&ctx->lock);
                ctx->s2idle_poll_infinite_waits++;
                pthread_mutex_unlock(&ctx->lock);
                counted_inf_wait = true;
            }

            int pr = poll(pfds, nfds, rem_ms);
            if (pr <= 0) {
                break;
            }

            bool wake_step = false;
            for (nfds_t k = 0; k < nfds; k++) {
                int slot = pfd_input_slot[k];
                if (slot >= 0) {
                    if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        if (ctx->input_fds[slot] >= 0) {
                            close(ctx->input_fds[slot]);
                            ctx->input_fds[slot] = -1;
                        }
                    } else if (pfds[k].revents & POLLIN) {
                        wake_step = true;
                    }
                }
            }
            if (inotify_pfd_idx >= 0) {
                short rev = pfds[inotify_pfd_idx].revents;
                if (rev & POLLIN) {
                    if (drain_perf_mode_inotify(ctx)) {
                        wake_step = true;
                    }
                }
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) && ctx->inotify_fd >= 0) {
                    close(ctx->inotify_fd);
                    ctx->inotify_fd = -1;
                    ctx->inotify_wd = -1;
                }
            }
            if (uevent_pfd_idx >= 0) {
                short rev = pfds[uevent_pfd_idx].revents;
                if (rev & POLLIN) {
                    bool devfreq_ev = false;
                    if (drain_uevent_socket(ctx, &devfreq_ev)) {
                        if (devfreq_ev) {
                            ctx->devfreq_uevent_pending = true;
                        }
                        ctx->uevent_wakeups++;
                        wake_step = true;
                    }
                }
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) && ctx->uevent_fd >= 0) {
                    close(ctx->uevent_fd);
                    ctx->uevent_fd = -1;
                }
            }
            if (wake_step) {
                break;
            }
        }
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
