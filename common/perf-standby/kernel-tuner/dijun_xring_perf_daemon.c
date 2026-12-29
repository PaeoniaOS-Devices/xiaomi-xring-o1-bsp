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
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <linux/input.h>

#define PERF_DAEMON_VERSION      "2.2.0-w43-addon"
#define DEFAULT_LOG_PATH         "/data/vendor/dijun/perf_daemon.log"
#define FALLBACK_LOG_PATH        "/data/local/tmp/dijun_xring_perf.log"
#define DEFAULT_STATUS_PATH      "/data/vendor/dijun/perf_daemon.status"
#define LEGACY_STATUS_PATH       "/data/local/tmp/dijun_xring_perf.status"
#define DEFAULT_PERF_MODE_PATH   "/data/vendor/dijun/perf_mode.conf"
#define DEFAULT_REFRESH_MODE_PATH "/data/vendor/dijun/refresh_mode.conf"
#define DEFAULT_AOD_CONF_PATH    "/data/vendor/dijun/aod.conf"
#define LEGACY_AOD_ENABLE_PATH   "/data/local/tmp/dijun_aod.enable"
#define REFRESH_RETRY_INTERVAL_MS 5000ULL

#define MAX_CLUSTERS             4
#define MAX_OPPS                 32
#define MAX_DEVFREQ_DEVS         6
#define MAX_INPUT_FDS            12
#define MAX_THERMAL_ZONES        24
#define MAX_TRACKED_PROCS        64
#define MAX_CGROUP_BIND_CACHE    128
#define MAX_PROC_EACCES_CACHE    128
#define PROC_EACCES_TTL_MS       600000ULL
#define MAX_WALT_KNOBS           8
#define MAX_XRES_KNOBS           3

#define DEFAULT_BOOST_HOLD_MS    320ULL
#define DEFAULT_RENDER_HOLD_MS   500ULL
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

#define TEMP_SKIN_WARN_MC        43000
#define TEMP_SKIN_CRIT_MC        46000
#define TEMP_SKIN_EMERG_MC       50000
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
    pid_t pid;
    uint64_t d_ino;         /* readdir("/proc") inode; avoids stat() getattr AVC */
    uint64_t last_seen_ms;  /* monotonic timestamp when EACCES was recorded */
    uint64_t last_scan_gen; /* proc_scan_count when seen in /proc scan */
} proc_eacces_entry_t;

typedef struct {
    char path[PATH_MAX];
    char last_val[96];
    bool present;
} cached_sysfs_knob_t;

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

    /* W43 Addon #4: WALT/EAS, cpufreq_xres, and gpufreq/dynamic/policy coordinated knobs */
    cached_sysfs_knob_t walt_knobs[MAX_WALT_KNOBS];
    bool walt_ready;
    cached_sysfs_knob_t xres_knobs[MAX_CLUSTERS][MAX_XRES_KNOBS];
    bool xres_ready;
    cached_sysfs_knob_t gpu_dyn_policy;

    thermal_sensor_t sensors[MAX_THERMAL_ZONES];
    size_t sensor_count;

    char backlight_actual_path[PATH_MAX];
    char backlight_target_path[PATH_MAX];
    char drm_enabled_path[PATH_MAX];
    char mi_doze_bl_path[PATH_MAX];
    char aod_conf_path[PATH_MAX];
    char aod_legacy_path[PATH_MAX];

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
    bool aod_doze_active;
    bool frame_busy;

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

    proc_eacces_entry_t proc_eacces_cache[MAX_PROC_EACCES_CACHE];
    size_t proc_eacces_count;
    uint64_t proc_eacces_hits;
    uint64_t proc_eacces_misses;
    uint64_t proc_eacces_evictions;
    uint64_t proc_eacces_full_skips;

    uint64_t transitions;
    uint64_t touch_bursts;
    uint64_t render_bursts;
    uint64_t sysfs_writes;
    uint64_t sysfs_dedup_hits;
    uint64_t cgroup_dedup_hits;
    uint64_t walt_writes;
    uint64_t xres_writes;
    uint64_t gpu_policy_writes;
    uint64_t standby_spurious_input_drops;
    uint32_t standby_consec_spurious_inputs;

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

static void discover_devfreq_nodes(perf_ctx_t *ctx)
{
    ctx->devfreq_count = 0;
    ctx->devfreq_gpu_present = false;
    ctx->devfreq_ddr_present = false;
    ctx->devfreq_l3_present = false;

    char root_dir[PATH_MAX];
    build_path(ctx, root_dir, sizeof(root_dir), "/sys/class/devfreq");
    DIR *d = opendir(root_dir);
    if (!d) {
        return;
    }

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

        log_msg(ctx, "devfreq %s (%s) min=%" PRIu64 " max=%" PRIu64 " opps=%zu",
                df->name, devfreq_kind_name(df->kind),
                df->hw_min_hz, df->hw_max_hz, df->opp_count);
        if (kind == DEVFREQ_KIND_GPU) {
            char pol_p[PATH_MAX];
            snprintf(pol_p, sizeof(pol_p), "%s/dynamic/policy", full);
            if (access(pol_p, F_OK) == 0) {
                snprintf(ctx->gpu_dyn_policy.path, sizeof(ctx->gpu_dyn_policy.path), "%s", pol_p);
                ctx->gpu_dyn_policy.present = true;
            }
        }
    }
    closedir(d);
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
        build_path(ctx, ctx->aod_legacy_path, sizeof(ctx->aod_legacy_path), LEGACY_AOD_ENABLE_PATH);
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
            ctx->input_fds[ctx->input_fd_count++] = fd;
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
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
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

    /* R4P10 P0-NIGHT-AOD-DOZE:
     * When /sys/class/mi_display/disp-DSI-0/doze_brightness is readable,
     * (mi_doze == 1 || mi_doze == 2) is the sole authoritative hardware truth;
     * mi_doze == 0 MUST NEVER fall through to is_aod_opt_in_enabled(ctx).
     * Even when unreadable, NEVER classify static aod.conf enable=1 + low brightness
     * as PERF_STATE_AOD_DOZE (prevents night lockscreen touch boost starvation). */
    bool aod_active = false;
    if (screen_on && bri > 0 && bri <= AOD_MAX_BRIGHTNESS_HW && (!drm_known || drm_enabled)) {
        int64_t mi_doze = 0;
        if (ctx->mi_doze_bl_path[0] && read_i64_file(ctx->mi_doze_bl_path, &mi_doze)) {
            aod_active = (mi_doze == 1 || mi_doze == 2);
        } else {
            aod_active = false;
        }
    }
    ctx->screen_on = screen_on;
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

        therm_level_t slvl = THERM_NORMAL;
        if (mc >= s->emerg_mc ||
            (prev == THERM_EMERG && mc >= s->emerg_mc - TEMP_HYST_MC)) {
            slvl = THERM_EMERG;
        } else if (mc >= s->crit_mc ||
                   (prev >= THERM_CRIT && mc >= s->crit_mc - TEMP_HYST_MC)) {
            slvl = THERM_CRIT;
        } else if (mc >= s->warn_mc ||
                   (prev >= THERM_WARN && mc >= s->warn_mc - TEMP_HYST_MC)) {
            slvl = THERM_WARN;
        }
        if (slvl > next_lvl) {
            next_lvl = slvl;
        }
    }
    ctx->max_temp_mc = max_mc;
    ctx->max_skin_mc = max_skin;
    ctx->therm = next_lvl;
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
        bool ino_match = (e->d_ino == d_ino);
        bool expired = (now_ms < e->last_seen_ms) ||
                       ((now_ms - e->last_seen_ms) >= PROC_EACCES_TTL_MS);
        if (!ino_match || expired) {
            /* PID reused (d_ino changed) or TTL elapsed: drop entry and retry */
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

static void proc_eacces_cache_record(perf_ctx_t *ctx, pid_t pid, uint64_t d_ino,
                                     uint64_t now_ms, uint64_t scan_gen)
{
    if (!ctx || pid <= 2) {
        return;
    }
    for (size_t i = 0; i < ctx->proc_eacces_count; i++) {
        if (ctx->proc_eacces_cache[i].pid == pid) {
            ctx->proc_eacces_cache[i].d_ino = d_ino;
            ctx->proc_eacces_cache[i].last_seen_ms = now_ms;
            ctx->proc_eacces_cache[i].last_scan_gen = scan_gen;
            return;
        }
    }
    if (ctx->proc_eacces_count < MAX_PROC_EACCES_CACHE) {
        proc_eacces_entry_t *e = &ctx->proc_eacces_cache[ctx->proc_eacces_count++];
        e->pid = pid;
        e->d_ino = d_ino;
        e->last_seen_ms = now_ms;
        e->last_scan_gen = scan_gen;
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
        bool is_expired = (now_ms < e->last_seen_ms) ||
                          ((now_ms - e->last_seen_ms) >= PROC_EACCES_TTL_MS);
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
    ctx->proc_eacces_evictions++;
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

static void scan_and_bind_processes_at(perf_ctx_t *ctx, uint64_t now_ms)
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

        uint64_t d_ino = (uint64_t)de->d_ino;
        if (proc_eacces_cache_hit(ctx, pid, d_ino, now_ms, ctx->proc_scan_count)) {
            continue;
        }

        char comm_p[PATH_MAX], cmd_p[PATH_MAX], comm[64] = {0}, cmdline[192] = {0};
        snprintf(comm_p, sizeof(comm_p), "%s/%s/comm", proc_dir, de->d_name);
        errno = 0;
        if (read_text_file(comm_p, comm, sizeof(comm)) <= 0) {
            if (errno == EACCES) {
                ctx->proc_eacces_misses++;
                proc_eacces_cache_record(ctx, pid, d_ino, now_ms, ctx->proc_scan_count);
            }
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
    prune_stale_proc_eacces_cache(ctx, ctx->proc_scan_count);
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

static void init_perf_mode_watch(perf_ctx_t *ctx)
{
    if (!ctx || ctx->perf_mode_path[0] == '\0') {
        return;
    }
    if (ctx->inotify_fd < 0) {
        ctx->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    }
    if (ctx->inotify_fd < 0 || ctx->inotify_wd >= 0) {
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
    if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        ctx->inotify_wd = inotify_add_watch(
            ctx->inotify_fd, dir,
            IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MODIFY | IN_DELETE);
    }
}

static bool drain_perf_mode_inotify(perf_ctx_t *ctx)
{
    if (!ctx || ctx->inotify_fd < 0) {
        return false;
    }
    bool dirty = false;
    char evbuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
        ssize_t n = read(ctx->inotify_fd, evbuf, sizeof(evbuf));
        if (n <= 0) {
            break;
        }
        dirty = true;
    }
    return dirty;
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

static bool reload_perf_mode_if_needed(perf_ctx_t *ctx, bool force)
{
    if (!ctx || ctx->perf_mode_path[0] == '\0') {
        return false;
    }
    if (ctx->inotify_wd < 0) {
        init_perf_mode_watch(ctx);
    }
    bool inotify_dirty = drain_perf_mode_inotify(ctx);
    bool refresh_changed = reload_refresh_mode_if_needed(ctx, force, inotify_dirty);

    struct stat st;
    if (stat(ctx->perf_mode_path, &st) != 0) {
        bool changed = refresh_changed;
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
        return refresh_changed;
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
    return refresh_changed;
}

/* ---------- 4. Coordinated 4-Cluster CPU + Devfreq + Cgroup Actuation ---------- */

static void apply_cluster_bounds(perf_ctx_t *ctx, size_t idx, uint64_t req_min_khz, uint64_t req_max_khz)
{
    if (idx >= MAX_CLUSTERS || !ctx->clusters[idx].present) {
        return;
    }
    cpu_cluster_t *c = &ctx->clusters[idx];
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
            walt_vals[0] = "75 75 75";
            walt_vals[1] = "65 65 65";
            walt_vals[2] = "85";
            walt_vals[3] = "70";
            walt_vals[4] = "20";
            walt_vals[5] = "15";
            walt_vals[6] = "1";
            walt_vals[7] = "160";
            xres_vals[0] = "70";
            xres_vals[1] = "35000";
            xres_vals[2] = "2000";
            gpu_pol = "0:65:672000000:6,60:556800000:75:921600000:85";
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
            walt_vals[0] = "85 85 85";
            walt_vals[1] = "75 75 75";
            walt_vals[2] = "100";
            walt_vals[3] = "85";
            walt_vals[4] = "35";
            walt_vals[5] = "30";
            walt_vals[6] = "1";
            walt_vals[7] = "120";
            xres_vals[0] = "85";
            xres_vals[1] = "20000";
            xres_vals[2] = "4000";
            gpu_pol = "0:78:556800000:8,72:441600000:86:806400000:92";
        }
    }

    if (ctx->walt_ready) {
        for (size_t i = 0; i < MAX_WALT_KNOBS; i++) {
            if (write_cached_knob(ctx, &ctx->walt_knobs[i], walt_vals[i])) {
                ctx->walt_writes++;
            }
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
            /* Daily low-power (<2.1W) idle: floors at opp[0], ceilings open on all 4 clusters (zero false thermal_throttled=1) */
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
            /* Coordinated 4-cluster + Mali-G925 GPU + DDR + L3 120Hz interaction boost */
            apply_cluster_bounds(ctx, 0, 1228800ULL, c0_max);
            apply_cluster_bounds(ctx, 1, 1536000ULL, c2_max);
            apply_cluster_bounds(ctx, 2, 2380800ULL, c4_max);
            apply_cluster_bounds(ctx, 3, 2592000ULL, c8_max);
            for (size_t i = 0; i < ctx->devfreq_count; i++) {
                unsigned min_pct = 50U;
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_GPU) min_pct = 53U; /* ~672 MHz on 16-OPP Mali-G925 */
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_DDR) min_pct = 45U; /* ~2131 MHz DDR5X */
                if (ctx->devfreqs[i].kind == DEVFREQ_KIND_L3)  min_pct = 55U; /* ~956 MHz L3 */
                apply_devfreq_pct(ctx, &ctx->devfreqs[i], min_pct, 100U);
            }
            write_cpuset_cpus_dedup(ctx, "vip",        "4-9", ctx->last_vip_cpus, sizeof(ctx->last_vip_cpus));
            write_cpuset_cpus_dedup(ctx, "top-app",    "0-9", ctx->last_top_cpus, sizeof(ctx->last_top_cpus));
            write_cpuset_cpus_dedup(ctx, "foreground", "0-7", ctx->last_fg_cpus,  sizeof(ctx->last_fg_cpus));
            write_cpuset_cpus_dedup(ctx, "background", "0-3", ctx->last_bg_cpus,  sizeof(ctx->last_bg_cpus));
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.min", 40,  &ctx->last_top_uclamp_min);
            write_uclamp_dedup(ctx, "top-app",    "cpu.uclamp.max", 100, &ctx->last_top_uclamp_max);
            write_uclamp_dedup(ctx, "foreground", "cpu.uclamp.min", 15,  &ctx->last_fg_uclamp_min);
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

    char body[2048];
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
        "aod_doze_active=%d\n"
        "frame_busy=%d\n"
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
        "xres_writes=%" PRIu64 "\n"
        "gpu_policy_writes=%" PRIu64 "\n"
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
        "sysfs_writes=%" PRIu64 "\n"
        "sysfs_dedup_hits=%" PRIu64 "\n"
        "cgroup_dedup_hits=%" PRIu64 "\n",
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
        ctx->aod_doze_active ? 1 : 0,
        ctx->frame_busy ? 1 : 0,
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
        ctx->xres_writes,
        ctx->gpu_policy_writes,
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
        ctx->sysfs_writes,
        ctx->sysfs_dedup_hits,
        ctx->cgroup_dedup_hits);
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
    build_path(ctx, ctx->perf_mode_path, sizeof(ctx->perf_mode_path), DEFAULT_PERF_MODE_PATH);
    build_path(ctx, ctx->refresh_mode_path, sizeof(ctx->refresh_mode_path), DEFAULT_REFRESH_MODE_PATH);
    ctx->screen_on = true;
    ctx->aod_doze_active = false;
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
    (void)reload_perf_mode_if_needed(ctx, true);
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

    /* Skip 40-zone thermal sysfs walk in steady deep STANDBY/AOD except on transition or >=60s */
    bool steady_low_power = ((!ctx->screen_on && ctx->state == PERF_STATE_STANDBY) ||
                             (ctx->aod_doze_active && ctx->state == PERF_STATE_AOD_DOZE));
    if (!steady_low_power || ctx->last_therm_sample_ms == 0 ||
        (now_ms >= ctx->last_therm_sample_ms &&
         (now_ms - ctx->last_therm_sample_ms) >= STANDBY_THERM_INTERVAL_MS)) {
        ctx->last_therm_sample_ms = now_ms;
        sample_thermal(ctx);
    }

    bool mode_changed = reload_perf_mode_if_needed(ctx, false);

    /* Strictly 0 Hz /proc scan during screen-off STANDBY and AP-DOZE AOD! */
    if (ctx->screen_on && !ctx->aod_doze_active) {
        if (ctx->last_proc_scan_ms == 0 ||
            (now_ms - ctx->last_proc_scan_ms) >= PROC_RESCAN_INTERVAL_MS) {
            ctx->last_proc_scan_ms = now_ms;
            scan_and_bind_processes_at(ctx, now_ms);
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

    /* Priority: BRI==0 STANDBY > AOD_DOZE > thermal guard > interaction > idle */
    perf_state_t next = PERF_STATE_IDLE;
    if (!ctx->screen_on) {
        next = PERF_STATE_STANDBY;
    } else if (ctx->aod_doze_active) {
        next = PERF_STATE_AOD_DOZE;
    } else if (ctx->therm >= THERM_WARN) {
        next = PERF_STATE_THERMAL_GUARD;
    } else if (touch_active || render_active) {
        next = PERF_STATE_INTERACTION;
    } else {
        next = PERF_STATE_IDLE;
    }

    bool state_changed = (next != ctx->state);
    apply_perf_profile(ctx, next);
    bool refresh_applied_now = sync_refresh_mode_if_needed(ctx, now_ms);
    bool changed = state_changed || mode_changed || refresh_applied_now;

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

#ifndef DIJUN_PERF_DAEMON_TEST
int main(int argc, char **argv)
{
    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    if (!ctx) {
        return 1;
    }

    const char *custom_root = NULL;
    const char *custom_log = NULL;
    const char *custom_status = NULL;
    bool once = false;
    bool dry_run = false;
    bool verbose = false;
    uint64_t boost_ms = DEFAULT_BOOST_HOLD_MS;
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
        } else if (strcmp(argv[i], "--boost-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v >= 40UL && v <= 5000UL) boost_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v >= 40 && v <= 5000) poll_ms = v;
        } else if (strcmp(argv[i], "--aod-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v >= 500 && v <= 30000) aod_ms = v;
        } else if (strcmp(argv[i], "--standby-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            /* W43 Addon #4: Honor standby sleep up to 60s for 5V/500mA low-wakeup screen-off! */
            if (v >= 50 && v <= 60000) {
                standby_ms = v;
            } else if (v > 60000) {
                standby_ms = 60000;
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
    if (custom_log && custom_log[0]) {
        snprintf(ctx->log_path, sizeof(ctx->log_path), "%s", custom_log);
    }
    if (custom_status && custom_status[0]) {
        snprintf(ctx->status_path, sizeof(ctx->status_path), "%s", custom_status);
    }

    log_msg(ctx, "vdi-style identity: dijun_xring_perf_daemon %s started (clusters=%zu devfreq=%zu gpu=%d ddr=%d l3=%d walt=%d xres=%d gpu_pol=%d standby_ms=%d)",
            PERF_DAEMON_VERSION, ctx->present_clusters, ctx->devfreq_count,
            ctx->devfreq_gpu_present ? 1 : 0, ctx->devfreq_ddr_present ? 1 : 0,
            ctx->devfreq_l3_present ? 1 : 0,
            ctx->walt_ready ? 1 : 0, ctx->xres_ready ? 1 : 0,
            ctx->gpu_dyn_policy.present ? 1 : 0, ctx->poll_standby_ms);

    while (!g_stop) {
        uint64_t now = monotonic_ms();
        perf_state_t st = dijun_perf_daemon_step(ctx, now, false);
        if (once) {
            break;
        }

        int timeout_ms = DEFAULT_POLL_IDLE_MS;
        bool poll_inputs = true;
        if (st == PERF_STATE_STANDBY) {
            timeout_ms = ctx->poll_standby_ms;
            /* If a noisy input node spams events while screen is OFF, stop polling input fds until wake */
            if (ctx->standby_consec_spurious_inputs >= 5U) {
                poll_inputs = false;
            }
        } else if (st == PERF_STATE_AOD_DOZE) {
            timeout_ms = ctx->poll_aod_ms;
            if (ctx->standby_consec_spurious_inputs >= 5U) {
                poll_inputs = false;
            }
        } else if (st == PERF_STATE_INTERACTION) {
            timeout_ms = ctx->poll_active_ms;
        }

        struct pollfd pfds[MAX_INPUT_FDS + 1];
        nfds_t nfds = 0;
        if (poll_inputs) {
            for (size_t i = 0; i < ctx->input_fd_count; i++) {
                if (ctx->input_fds[i] >= 0) {
                    pfds[nfds].fd = ctx->input_fds[i];
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }
            }
        }
        if (ctx->inotify_fd >= 0) {
            pfds[nfds].fd = ctx->inotify_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nfds > 0) {
            (void)poll(pfds, nfds, timeout_ms);
        } else {
            struct timespec req = {
                .tv_sec = timeout_ms / 1000,
                .tv_nsec = (long)(timeout_ms % 1000) * 1000000L,
            };
            (void)nanosleep(&req, NULL);
        }
    }

    log_msg(ctx, "dijun_xring_perf_daemon %s stopping cleanly (transitions=%" PRIu64 " dedup=%" PRIu64 ")",
            PERF_DAEMON_VERSION, ctx->transitions, ctx->sysfs_dedup_hits);
    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    return 0;
}
#endif
