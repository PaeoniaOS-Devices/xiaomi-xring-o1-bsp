/* SPDX-License-Identifier: Apache-2.0
 * dijun_recovery_main.c - PID 1 `/init` & Offline CLI Entrypoint for
 * PaeoniaOS Recovery (`1.0.0-paeoniaos`, Xiaomi 15S Pro / XRING O1).
 *
 * Unifies all Hardware & UX Closures:
 *   1. `120fps` (`8.33ms` step) PaeoniaOS Recovery `R-B1` Option C pure-C11 intro animation;
 *   2. Running Slot vs Next Boot Slot distinction + Dual-Slot bootability preflight +
 *      `ab_slot_bootable_ctrl` (`/dev/slot_bootable` + `bootlu_sel` + `BCAB`/`DJBC`, zero GPT write);
 *   3. `t=0s` `ttyGS0` Rescue Shell + 3-state `ffs.hdc` (`HDC Sideload`) + `512 MiB` `Fastbootd`;
 *   4. 17-Partition Natural Mount Manager (`MS_REMOUNT` RW/RO pill), File Manager, Terminal,
 *      ALS Auto-Brightness, `10%`-step `CS40L26A` Haptics, DT2W, 3-Tab Logs & 6-Digit Password!
 */
#define _GNU_SOURCE
#include "rec_boot_ctrl.h"
#include "rec_charger.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_file_mgr.h"
#include "rec_hdc_sideload.h"
#include "rec_intro_anim.h"
#include "rec_liblp.h"
#include "rec_ota_engine.h"
#include "rec_pin_auth.h"
#include "rec_screen_guard.h"
#include "rec_storage_box.h"
#include "rec_ui.h"
#include "xring_charger_adapter.h"
#include "xring_drm_fb.h"
#include "xring_input_haptics.h"
#include "xring_platform.h"
#include "xring_stage1_router.h"
#include "xring_log_export_glue.h"
#include "xring_usb_rescue.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#define REC_VERSION_STR          "1.0.0-paeoniaos"
#define REC_DEFAULT_TTF_PATH     "/res/HarmonyOS_Sans_SC_Sub.ttf"
#define REC_DEFAULT_PUB_DER      "/res/sovereign_ota_pub.der"
#define REC_LOG_FILE_PATH        "/tmp/recovery.log"
#define REC_HDC_STAGE_PKG        "/tmp/hdc_sideload_pkg.bin"
#define REC_HDC_STAGE_DATA_DIR   "/data/cache/recovery"
#define REC_HDC_STAGE_DATA_PKG   "/data/cache/recovery/hdc_sideload_pkg.bin"
#define REC_ZIP_STAGE_DATA_DIR   "/data/cache/recovery/rec_zip_stage"
#define REC_ZIP_STAGE_TMP_DIR    "/tmp/rec_zip_stage"
#define REC_DATA_MNT_DIR         "/data"
#define REC_OTG_MNT_DIR          "/mnt/otg"
#define REC_DIJUN_VENDOR_DIR     "/data/vendor/dijun"
#define REC_PIN_HASH_FILE        "/data/vendor/dijun/recovery_pin.hash"
#define REC_ARB_SEQ_FILE         "/data/vendor/dijun/ota_arb_seq"
#define REC_RUNTIME_CFG_CACHE    "/tmp/dijun_boot_cfg"
#define REC_RUNTIME_PIN_CACHE    "/tmp/dijun_boot_cfg/recovery_pin.hash"
#define REC_BK_PARENT_INTERNAL   "/data/media/0/PaeoniaOS/Backups"
#define REC_BK_PARENT_OTG        "/mnt/otg/PaeoniaOS/Backups"
#define REC_LOG_EXPORT_INTERNAL  "/data/media/0/PaeoniaOS/Logs"
#define REC_LOG_EXPORT_OTG       "/mnt/otg/PaeoniaOS/Logs"
#define REC_BUNDLE_INTERNAL      "/data/media/0/PaeoniaOS/RescueBundle"
#define REC_BUNDLE_OTG           "/mnt/otg/PaeoniaOS/RescueBundle"

typedef struct {
    xring_drm_ctx_t drm;
    xring_input_ctx_t input;
    xring_usb_ctrl_t usb;
    rec_fastbootd_ctx_t fastbootd;
    int fastbootd_inited;
    rec_hdc_sideload_t hdc_sl;
    rec_pin_state_t pin;
    rec_wifi_ctx_t wifi;
    rec_ui_ctx_t ui;
    int wdt_fd;
    int data_mounted;
    int otg_mounted;
    int running_slot_state; /* stage1_slot_t */
    char running_slot[12];
    char next_boot_slot[12];
    char hdc_stage_pkg[256];
    char zip_stage_dir[256];
} rec_runtime_t;

static uint64_t monotonic_ms(void) {
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t monotonic_ns(void) {
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void rec_logf(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    uint64_t ms = monotonic_ms();
    char line[600];
    int n = snprintf(line, sizeof(line), "[%llu.%03llus] %s\n",
                     (unsigned long long)(ms / 1000ULL),
                     (unsigned long long)(ms % 1000ULL), msg);
    if (n <= 0) return;

    int lfd = open(REC_LOG_FILE_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (lfd >= 0) {
        ssize_t wr = write(lfd, line, (size_t)n);
        (void)wr;
        close(lfd);
    }

    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kline[640];
        int kn = snprintf(kline, sizeof(kline), "<6>paeoniaos-recovery: %s", line);
        if (kn > 0) {
            ssize_t wr = write(kfd, kline, (size_t)kn);
            (void)wr;
        }
        close(kfd);
    }
}

static int mkdir_p_path(const char *path, mode_t mode) {
    if (!path || !path[0]) return -1;
    char tmp[512];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1U);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, mode);
            tmp[i] = '/';
        }
    }
    return (mkdir(tmp, mode) == 0 || errno == EEXIST) ? 0 : -1;
}

static void ui_present_bridge(int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                              const uint8_t *px_map, int is_last_part, void *user_ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)user_ctx;
    if (!rt) return;
    xring_drm_present_rect(&rt->drm, x1, y1, x2, y2, px_map, is_last_part);
}

static void ui_haptic_bridge(rec_ui_haptic_kind_t kind, void *user_ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)user_ctx;
    if (!rt) return;
    xring_haptic_preset_t preset = XRING_HAP_TAP_CRISP;
    if (kind == REC_HAPTIC_TOGGLE) preset = XRING_HAP_SWITCH_TOGGLE;
    else if (kind == REC_HAPTIC_UNLOCK) preset = XRING_HAP_UNLOCK_SUCCESS;
    xring_haptics_play_preset(&rt->input, preset);
}

static void task_progress_bridge(uint32_t pct, const char *line, void *user_ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)user_ctx;
    if (!rt) return;
    xring_pet_watchdog(&rt->wdt_fd, "/dev");
    rec_ui_update_task_progress(&rt->ui, /*running=*/1, /*failed=*/0, pct, line, line);
    rec_ui_tick(&rt->ui, 8U);
}

static void mount_early_filesystems(void) {
    umask(0022);
    static const char *const kMountDirs[] = {
        "/proc", "/sys", "/dev", "/tmp", "/run", "/config",
        "/data", "/metadata", "/mnt", "/mnt/otg", "/mnt/system",
        "/mnt/vendor", "/mnt/sys_prod", "/mnt/persist"
    };
    for (size_t i = 0; i < sizeof(kMountDirs) / sizeof(kMountDirs[0]); ++i) {
        (void)mkdir(kMountDirs[i], 0755);
        (void)chmod(kMountDirs[i], 0755);
    }

    (void)mount("proc",   "/proc", "proc",  MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("sysfs",  "/sys",  "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("tmpfs",  "/dev",  "tmpfs", MS_NOSUID, "size=32M,mode=0755");
    (void)mknod("/dev/kmsg", S_IFCHR | 0600U, makedev(1U, 11U));
    {
        int kfd = open("/dev/kmsg", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
        if (kfd >= 0) {
            static const char kColdEnter[] = "<6>PAEONIAOS_COLD_INIT_ENTER\n";
            ssize_t wr = write(kfd, kColdEnter, sizeof(kColdEnter) - 1U);
            (void)wr;
            close(kfd);
        }
    }
    (void)mount("tmpfs",  "/tmp",  "tmpfs", MS_NOSUID | MS_NODEV, "size=96M,mode=0755");
    (void)mkdir("/dev/pts", 0755);
    (void)chmod("/dev/pts", 0755);
    (void)mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "mode=0620,ptmxmode=0666");
    (void)mkdir("/sys/fs/pstore", 0755);
    (void)mount("pstore", "/sys/fs/pstore", "pstore", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("configfs", "/config", "configfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
}

static void refresh_mount_table_to_ui(rec_runtime_t *rt) {
    rec_mount_table_t tbl;
    if (rec_storage_parse_proc_mounts("/proc/mounts", &tbl) == 0) {
        rt->data_mounted = tbl.mounted[REC_MNT_ID_DATA];
        rt->otg_mounted  = tbl.mounted[REC_MNT_ID_USB_OTG];
        rec_ui_set_mounts(&rt->ui, &tbl);
    }
}

static uint64_t fs_avail_bytes(const char *dir_path) {
    struct statvfs sv;
    if (!dir_path || !dir_path[0] || statvfs(dir_path, &sv) != 0) return 0ULL;
    return (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
}

static int select_recovery_stage_paths(rec_runtime_t *rt, uint64_t min_data_bytes,
                                       char *pkg_out, size_t pkg_cap,
                                       char *zip_out, size_t zip_cap) {
    if (rt && rt->data_mounted && fs_avail_bytes(REC_DATA_MNT_DIR) >= min_data_bytes) {
        if (mkdir_p_path(REC_HDC_STAGE_DATA_DIR, 0755) == 0) {
            if (pkg_out && pkg_cap > 0U) snprintf(pkg_out, pkg_cap, "%s", REC_HDC_STAGE_DATA_PKG);
            if (zip_out && zip_cap > 0U) snprintf(zip_out, zip_cap, "%s", REC_ZIP_STAGE_DATA_DIR);
            return 0;
        }
    }
    uint64_t tmp_free = fs_avail_bytes("/tmp");
    if (tmp_free < 32ULL * 1024ULL * 1024ULL) {
        rec_logf("stage path rejected: /tmp free=%llu MiB < 32 MiB and /data unavailable",
                 (unsigned long long)(tmp_free / (1024ULL * 1024ULL)));
        return -1;
    }
    if (pkg_out && pkg_cap > 0U) snprintf(pkg_out, pkg_cap, "%s", REC_HDC_STAGE_PKG);
    if (zip_out && zip_cap > 0U) snprintf(zip_out, zip_cap, "%s", REC_ZIP_STAGE_TMP_DIR);
    return 0;
}

static int try_mount_userdata_rw(rec_runtime_t *rt) {
    if (rt->data_mounted) return 0;
    if (access("/dev/block/by-name/userdata", R_OK) != 0) return -1;
    (void)mkdir(REC_DATA_MNT_DIR, 0755);
    if (mount("/dev/block/by-name/userdata", REC_DATA_MNT_DIR, "f2fs",
              MS_NOATIME, "background_gc=on,atgc") == 0 ||
        mount("/dev/block/by-name/userdata", REC_DATA_MNT_DIR, "f2fs",
              MS_NOATIME, "") == 0) {
        rt->data_mounted = 1;
        refresh_mount_table_to_ui(rt);
        rec_logf("mounted /dev/block/by-name/userdata -> /data (f2fs rw)");
        return 0;
    }
    return -1;
}

static void unmount_userdata_safe(rec_runtime_t *rt) {
    sync();
    if (umount2(REC_DATA_MNT_DIR, 0) != 0) {
        (void)umount2(REC_DATA_MNT_DIR, MNT_DETACH);
    }
    if (rt) {
        rt->data_mounted = 0;
        refresh_mount_table_to_ui(rt);
    }
}

static void sync_runtime_cfg_cache_from_mounted_data(void) {
    (void)mkdir_p_path(REC_RUNTIME_CFG_CACHE, 0755);
    static const struct {
        const char *name;
        mode_t mode;
    } kItems[] = {
        { "recovery_pin.hash",     0600U },
        { "sensor_als_prox.state", 0644U },
        { "selinux_phase.conf",    0644U },
        { "disable_enforcing",     0644U }
    };
    for (size_t i = 0; i < sizeof(kItems) / sizeof(kItems[0]); ++i) {
        char src[256], dst[256];
        snprintf(src, sizeof(src), "%s/%s", REC_DIJUN_VENDOR_DIR, kItems[i].name);
        snprintf(dst, sizeof(dst), "%s/%s", REC_RUNTIME_CFG_CACHE, kItems[i].name);
        int sfd = open(src, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) {
            (void)unlink(dst);
            continue;
        }
        char buf[2048];
        ssize_t r = read(sfd, buf, sizeof(buf));
        close(sfd);
        if (r >= 0) {
            int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, kItems[i].mode);
            if (dfd >= 0) {
                (void)chmod(dst, kItems[i].mode);
                if (r > 0) {
                    ssize_t wr = write(dfd, buf, (size_t)r);
                    (void)wr;
                }
                close(dfd);
            }
        }
    }
}

/* Transient MS_RDONLY boot config probe: mounts /data strictly RO, caches 6-digit PIN
 * hash & ALS/SELinux configs into tmpfs, then immediately unmounts /data (umount2 0)! */
static void probe_userdata_boot_configs_ro(rec_runtime_t *rt) {
    int probed_ok = 0;
    (void)xring_probe_userdata_configs_ro("/dev/block/by-name/userdata",
                                          REC_DATA_MNT_DIR,
                                          REC_RUNTIME_CFG_CACHE,
                                          NULL, NULL, NULL,
                                          &probed_ok);
    rt->data_mounted = 0;
    (void)rec_pin_load_state(REC_RUNTIME_PIN_CACHE, &rt->pin);
    refresh_mount_table_to_ui(rt);
    rec_logf("transient RO userdata config probe done (probed=%d, data_mounted=0, pin_cfg=%d)",
             probed_ok, rt->pin.configured);
}

static int path_is_under_mount(const char *path, const char *mnt) {
    if (!path || !mnt || path[0] != '/' || mnt[0] != '/') return 0;
    size_t mlen = strlen(mnt);
    while (mlen > 1U && mnt[mlen - 1U] == '/') mlen--;
    if (strncmp(path, mnt, mlen) != 0) return 0;
    return (path[mlen] == '\0' || path[mlen] == '/') ? 1 : 0;
}

static int proc_pid_uses_mount(long pid, const char *mount_point) {
    char pbuf[128], link_buf[512];
    snprintf(pbuf, sizeof(pbuf), "/proc/%ld/cwd", pid);
    ssize_t rl = readlink(pbuf, link_buf, sizeof(link_buf) - 1U);
    if (rl > 0) {
        link_buf[rl] = '\0';
        if (path_is_under_mount(link_buf, mount_point)) return 1;
    }

    snprintf(pbuf, sizeof(pbuf), "/proc/%ld/fd", pid);
    DIR *fd_dir = opendir(pbuf);
    if (fd_dir) {
        struct dirent *fe;
        while ((fe = readdir(fd_dir)) != NULL) {
            if (fe->d_name[0] == '.') continue;
            char fdp[192];
            int n = snprintf(fdp, sizeof(fdp), "/proc/%ld/fd/%s", pid, fe->d_name);
            if (n <= 0 || (size_t)n >= sizeof(fdp)) continue;
            rl = readlink(fdp, link_buf, sizeof(link_buf) - 1U);
            if (rl > 0) {
                link_buf[rl] = '\0';
                if (path_is_under_mount(link_buf, mount_point)) {
                    closedir(fd_dir);
                    return 1;
                }
            }
        }
        closedir(fd_dir);
    }

    snprintf(pbuf, sizeof(pbuf), "/proc/%ld/maps", pid);
    int mfd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (mfd >= 0) {
        char mbuf[4096];
        ssize_t mr = read(mfd, mbuf, sizeof(mbuf) - 1U);
        close(mfd);
        if (mr > 0) {
            mbuf[mr] = '\0';
            if (strstr(mbuf, mount_point) != NULL) return 1;
        }
    }
    return 0;
}

static void stop_processes_using_mount(const char *mount_point) {
    if (!mount_point || mount_point[0] != '/') return;
    pid_t self = getpid();
    DIR *d = opendir("/proc");
    if (!d) return;

    pid_t targets[64];
    size_t tcnt = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && tcnt < 64U) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char *endp = NULL;
        long v = strtol(de->d_name, &endp, 10);
        if (!endp || *endp != '\0' || v <= 1L || (pid_t)v == self) continue;
        if (proc_pid_uses_mount(v, mount_point)) {
            targets[tcnt++] = (pid_t)v;
        }
    }
    closedir(d);

    if (tcnt == 0U) return;
    for (size_t i = 0U; i < tcnt; ++i) {
        (void)kill(targets[i], SIGTERM);
    }
    struct timespec ts1 = { 0, 150 * 1000 * 1000L };
    (void)nanosleep(&ts1, NULL);
    for (size_t i = 0U; i < tcnt; ++i) {
        if (kill(targets[i], 0) == 0) {
            (void)kill(targets[i], SIGKILL);
        }
    }
    struct timespec ts2 = { 0, 50 * 1000 * 1000L };
    (void)nanosleep(&ts2, NULL);
}

static int is_mountpoint_still_mounted(const char *mount_point) {
    if (!mount_point || !mount_point[0]) return 0;
    int fd = open("/proc/mounts", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1; /* Fail closed if mount table unreadable */
    char buf[16384];
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return 0;
    buf[r] = '\0';
    const char *line = buf;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen > 0U && llen < 512U) {
            char row[512], dev[128] = {0}, dir[128] = {0};
            memcpy(row, line, llen);
            row[llen] = '\0';
            if (sscanf(row, "%127s %127s", dev, dir) == 2 &&
                strcmp(dir, mount_point) == 0) {
                return 1;
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    return 0;
}

static int unmount_mountpoint_strict(const char *mount_point) {
    if (!mount_point || mount_point[0] != '/') return -1;
    stop_processes_using_mount(mount_point);
    sync();
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (umount2(mount_point, 0) == 0 || errno == EINVAL || errno == ENOENT) {
            if (!is_mountpoint_still_mounted(mount_point)) {
                return 0;
            }
        }
        stop_processes_using_mount(mount_point);
        sync();
        struct timespec ts = { 0, 50 * 1000 * 1000L };
        (void)nanosleep(&ts, NULL);
    }
    return is_mountpoint_still_mounted(mount_point) ? -1 : 0;
}

static int unmount_logical_partitions_strict(rec_runtime_t *rt) {
    int rc = 0;
    for (int id = 0; id < (int)REC_MNT_ENTRY_COUNT; ++id) {
        const rec_mnt_spec_t *sp = rec_storage_get_mount_spec((rec_mnt_id_t)id);
        if (sp && sp->is_logical) {
            if (unmount_mountpoint_strict(sp->mount_point) != 0) {
                rec_logf("strict unmount failed on logical mount %s", sp->mount_point);
                rc = -1;
                break;
            }
        }
    }
    if (rt) refresh_mount_table_to_ui(rt);
    return rc;
}

static void unmount_all_recovery_mounts(rec_runtime_t *rt) {
    sync();
    unmount_userdata_safe(rt);
    if (rt && rt->otg_mounted) {
        (void)xring_otg_unmount_and_restore_peripheral(REC_OTG_MNT_DIR);
        rt->otg_mounted = 0;
    }
    for (int id = (int)REC_MNT_ENTRY_COUNT - 1; id >= 0; --id) {
        const rec_mnt_spec_t *sp = rec_storage_get_mount_spec((rec_mnt_id_t)id);
        if (sp && sp->mount_point[0]) {
            if (umount2(sp->mount_point, 0) != 0) {
                (void)umount2(sp->mount_point, MNT_DETACH);
            }
        }
    }
    sync();
}

static int is_running_slot_confirmed(const rec_runtime_t *rt) {
    if (!rt) return 0;
    if (rt->running_slot_state == (int)STAGE1_SLOT_A && strcmp(rt->running_slot, "A") == 0) return 1;
    if (rt->running_slot_state == (int)STAGE1_SLOT_B && strcmp(rt->running_slot, "B") == 0) return 1;
    return 0;
}

static int ensure_logical_mapper_ready_slot_ex(const rec_runtime_t *rt,
                                               uint32_t lp_slot,
                                               uint32_t sync_flags) {
    if (!rt) return -1;
    rec_lp_metadata_t lp;
    char lperr[80];
    if (rec_lp_parse_super("/dev/block/by-name/super", lp_slot, &lp, lperr, sizeof(lperr)) == 0) {
        uint32_t mapped = 0U;
        return rec_lp_sync_dm_linear_ex(&lp, "/dev/block/by-name/super",
                                        "/dev/mapper/control", "/dev",
                                        "/dev/block/mapper", NULL, NULL,
                                        sync_flags, &mapped);
    }
    return -2;
}

static int ensure_logical_mapper_ready_slot(const rec_runtime_t *rt, uint32_t lp_slot) {
    return ensure_logical_mapper_ready_slot_ex(rt, lp_slot, 0U);
}

static int ensure_logical_mapper_ready(const rec_runtime_t *rt) {
    if (!is_running_slot_confirmed(rt)) {
        rec_logf("BLOCKED: ensure_logical_mapper_ready refused on unconfirmed slot '%s'",
                 rt ? rt->running_slot : "NULL");
        return -1;
    }
    uint32_t lp_slot = (rt->running_slot_state == (int)STAGE1_SLOT_A) ? 0U : 1U;
    return ensure_logical_mapper_ready_slot(rt, lp_slot);
}

static int is_usb_pc_connected(const rec_runtime_t *rt) {
    char p[256], buf[64] = {0};
    const char *sr = (rt && rt->usb.sys_root[0]) ? rt->usb.sys_root : "/sys";
    snprintf(p, sizeof(p), "%s/class/udc/%s/state", sr, XRING_UDC_NAME);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return 0;
    return (strncmp(buf, "configured", 10U) == 0 ||
            strncmp(buf, "addressed", 9U) == 0 ||
            strncmp(buf, "default", 7U) == 0) ? 1 : 0;
}

static int set_partition_mounted(rec_runtime_t *rt, rec_mnt_id_t mid, int enable, int want_rw) {
    const rec_mnt_spec_t *sp = rec_storage_get_mount_spec(mid);
    if (!sp) return -1;

    if (!enable) {
        if (mid == REC_MNT_ID_USB_OTG) {
            if (rt->otg_mounted) {
                (void)xring_otg_unmount_and_restore_peripheral(REC_OTG_MNT_DIR);
                rt->otg_mounted = 0;
            }
        } else {
            sync();
            (void)umount2(sp->mount_point, 0);
            (void)umount2(sp->mount_point, MNT_DETACH);
            if (mid == REC_MNT_ID_DATA) rt->data_mounted = 0;
        }
        refresh_mount_table_to_ui(rt);
        return 0;
    }

    (void)mkdir_p_path(sp->mount_point, 0755);
    if (mid == REC_MNT_ID_USB_OTG) {
        char mdev[128] = {0};
        int rc = xring_otg_enable_and_mount(NULL, "/sys/class/block", "/dev",
                                            REC_OTG_MNT_DIR, mdev, sizeof(mdev));
        if (rc == 0) rt->otg_mounted = 1;
        refresh_mount_table_to_ui(rt);
        return rc;
    }

    if (mid == REC_MNT_ID_DATA && want_rw) {
        return try_mount_userdata_rw(rt);
    }

    if (sp->is_logical) {
        if (ensure_logical_mapper_ready(rt) != 0) {
            rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
            return -1;
        }
    }

    char dev_path[256];
    char part_actual[64];
    snprintf(part_actual, sizeof(part_actual), "%s", sp->part_dev);
    size_t plen = strlen(part_actual);
    if (plen > 2U && strcmp(part_actual + plen - 2U, "_b") == 0) {
        if (!is_running_slot_confirmed(rt)) {
            rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
            return -1;
        }
        if (rt->running_slot_state == (int)STAGE1_SLOT_A) {
            part_actual[plen - 1U] = 'a';
        }
    }
    snprintf(dev_path, sizeof(dev_path), "%s/%s",
             sp->is_logical ? "/dev/block/mapper" : "/dev/block/by-name", part_actual);

    unsigned long mflags = MS_NOATIME;
    if (sp->ro_only_erofs || !want_rw) {
        mflags |= MS_RDONLY;
    }
    int rc = mount(dev_path, sp->mount_point, sp->default_fs, mflags, "");
    if (rc != 0 && !sp->ro_only_erofs) {
        const char *alt_fs = (strcmp(sp->default_fs, "f2fs") == 0) ? "ext4" : "f2fs";
        if (mount(dev_path, sp->mount_point, alt_fs, mflags, "") == 0) {
            rc = 0;
        }
    }
    rec_logf("mount_part id=%d dev=%s mnt=%s fs=%s rw=%d rc=%d errno=%d",
             (int)mid, dev_path, sp->mount_point, sp->default_fs, want_rw, rc, rc == 0 ? 0 : errno);
    if (rc == 0 && mid == REC_MNT_ID_DATA) {
        rt->data_mounted = 1;
    }
    refresh_mount_table_to_ui(rt);
    return rc;
}

static int remount_partition_rw_toggle(rec_runtime_t *rt, rec_mnt_id_t mid, int want_rw) {
    const rec_mnt_spec_t *sp = rec_storage_get_mount_spec(mid);
    if (!sp || sp->ro_only_erofs) return -1;
    unsigned long flags = MS_REMOUNT | MS_NOATIME | (want_rw ? 0UL : MS_RDONLY);
    int rc = mount(NULL, sp->mount_point, NULL, flags, NULL);
    refresh_mount_table_to_ui(rt);
    return rc;
}

static void sync_telemetry_to_ui(rec_runtime_t *rt) {
    xring_telemetry_raw_t raw;
    (void)xring_poll_telemetry_readonly("/sys", "/proc/cmdline", "/proc/bootconfig", &raw);

    if (!rt->running_slot[0]) {
        rt->running_slot_state = raw.slot_state;
        snprintf(rt->running_slot, sizeof(rt->running_slot), "%s",
                 raw.active_slot[0] ? raw.active_slot : "UNKNOWN");
    }
    if (!rt->next_boot_slot[0]) {
        char bcab_s[4] = {0};
        if (is_running_slot_confirmed(rt) &&
            rec_bcab_read_active_slot("/dev/block/by-name/misc", bcab_s) == 0) {
            snprintf(rt->next_boot_slot, sizeof(rt->next_boot_slot), "%s",
                     (bcab_s[1] == 'a' || bcab_s[1] == 'A') ? "A" : "B");
        } else {
            snprintf(rt->next_boot_slot, sizeof(rt->next_boot_slot), "%s", rt->running_slot);
        }
    }

    if (!rt->ui.pin_gate_locked && access(XRING_PIN_UNLOCK_STAMP, F_OK) == 0) {
        rt->pin.unlocked = 1;
    }

    rec_ui_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.battery_valid    = raw.battery_valid;
    tel.battery_pct      = raw.battery_pct;
    tel.voltage_mv       = raw.voltage_valid ? raw.voltage_mv : 0;
    tel.power_mw         = raw.power_valid ? raw.power_mw : 0;
    tel.temp_valid       = (raw.batt_temp_valid || raw.soc_temp_valid) ? 1 : 0;
    tel.batt_temp_deci_c = raw.batt_temp_valid ? raw.batt_temp_deci_c : 0;
    tel.soc_temp_deci_c  = raw.soc_temp_valid ? raw.soc_temp_deci_c : 0;
    snprintf(tel.running_slot, sizeof(tel.running_slot), "%s", rt->running_slot);
    snprintf(tel.next_boot_slot, sizeof(tel.next_boot_slot), "%s", rt->next_boot_slot);
    snprintf(tel.active_slot, sizeof(tel.active_slot), "%s", rt->running_slot);
    tel.display_hz       = rt->drm.chosen_vrefresh > 0U ? rt->drm.chosen_vrefresh : 120U;
    tel.usb_mode         = (int)rt->usb.mode;
    tel.pin_configured   = rt->pin.configured;
    tel.pin_unlocked     = rt->pin.unlocked;
    tel.usb_shell_ready  = (rt->usb.mode == XRING_USB_MODE_RESCUE_ACM) &&
                           rec_pin_is_action_permitted(&rt->pin, REC_AUTH_DEBUG_SENSITIVE);
    tel.otg_mounted      = rt->otg_mounted;
    tel.selinux_mode     = rec_storage_get_selinux_mode(
                               rt->data_mounted ? REC_DIJUN_VENDOR_DIR : REC_RUNTIME_CFG_CACHE);

    if (rt->fastbootd_inited) {
        rt->fastbootd.battery_valid = raw.battery_valid;
        rt->fastbootd.battery_pct = raw.battery_pct;
    }

    rec_ui_update_telemetry(&rt->ui, &tel);
}

static int fb_battery_refresh_bridge(int *out_valid, int *out_pct, void *user_ctx) {
    (void)user_ctx;
    xring_telemetry_raw_t raw;
    if (xring_poll_telemetry_readonly("/sys", "/proc/cmdline", "/proc/bootconfig", &raw) != 0) {
        if (out_valid) *out_valid = 0;
        if (out_pct) *out_pct = 0;
        return -1;
    }
    if (out_valid) *out_valid = raw.battery_valid;
    if (out_pct) *out_pct = raw.battery_pct;
    return 0;
}

static int check_write_power_safe(rec_runtime_t *rt, char *err_buf, size_t err_cap) {
    sync_telemetry_to_ui(rt);
    xring_telemetry_raw_t raw;
    int prc = xring_check_write_power_safe_raw("/sys", "/proc/cmdline", "/proc/bootconfig", &raw);
    if (prc == -1) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     rec_tr(rt->ui.lang, REC_STR_MSG_POWER_UNKNOWN_BLOCK));
        }
        return -1;
    }
    if (prc == -2) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap,
                     rec_tr(rt->ui.lang, REC_STR_MSG_POWER_LOW_BLOCK_FMT),
                     15, raw.battery_pct);
        }
        return -2;
    }
    return 0;
}

/* True `120fps` (`8.33ms` step, `4.00s` total) PaeoniaOS Recovery R-B1 Option C Entrance Animation */
static void run_intro_animation_120fps(rec_runtime_t *rt) {
    if (!rt || !rt->drm.shadow_fb) return;

    /* Render clean Home UI into `shadow_fb` first as dissolution target */
    rec_ui_tick(&rt->ui, 16U);

    size_t fb_bytes = XRING_FB_SIZE_BYTES;
    uint32_t *home_ref = (uint32_t *)malloc(fb_bytes);
    if (!home_ref) {
        return;
    }
    memcpy(home_ref, rt->drm.shadow_fb, fb_bytes);

    rec_intro_pool_t *pool = rec_intro_pool_create(0U);
    xring_drm_clear_all_buffers(&rt->drm);

    int32_t shadow_y0 = 0, shadow_y1 = -1;
    int32_t buf_y0[2] = { 0, 0 };
    int32_t buf_y1[2] = { -1, -1 };

    uint64_t t0_ns = monotonic_ns();
    uint64_t last_wdt_ms = monotonic_ms();
    uint32_t frames = 0U;
    uint64_t render_sum_ns = 0ULL;
    uint64_t render_max_ns = 0ULL;
    uint64_t present_sum_ns = 0ULL;

    for (;;) {
        uint64_t now_ns = monotonic_ns();
        uint64_t elapsed_us = (now_ns - t0_ns) / 1000ULL;
        if (elapsed_us >= REC_INTRO_DURATION_US) break;

        uint64_t now_ms = monotonic_ms();
        if (now_ms - last_wdt_ms >= 400ULL) {
            xring_pet_watchdog(&rt->wdt_fd, "/dev");
            last_wdt_ms = now_ms;
        }

        int back = 1 - rt->drm.front_idx;
        int32_t cur_y0 = 0, cur_y1 = -1;

        uint64_t r0_ns = monotonic_ns();
        rec_intro_render_frame_mt_us(pool, rt->drm.shadow_fb, home_ref, elapsed_us,
                                     shadow_y0, shadow_y1, &cur_y0, &cur_y1);
        uint64_t r1_ns = monotonic_ns();

        /* Union previously lit band on `back` dumb buffer with current band so zero stale pixels remain */
        int32_t blit_y0 = (int32_t)XRING_FB_HEIGHT;
        int32_t blit_y1 = -1;
        if (buf_y0[back] <= buf_y1[back]) {
            blit_y0 = buf_y0[back];
            blit_y1 = buf_y1[back];
        }
        if (cur_y0 <= cur_y1) {
            if (cur_y0 < blit_y0) blit_y0 = cur_y0;
            if (cur_y1 > blit_y1) blit_y1 = cur_y1;
        }
        if (blit_y0 > blit_y1) {
            blit_y0 = 0;
            blit_y1 = -1;
        }

        shadow_y0 = cur_y0;
        shadow_y1 = cur_y1;
        buf_y0[back] = cur_y0;
        buf_y1[back] = cur_y1;

        uint64_t p0_ns = monotonic_ns();
        xring_drm_present_shadow_band(&rt->drm, blit_y0, blit_y1);
        uint64_t p1_ns = monotonic_ns();

        uint64_t r_ns = r1_ns - r0_ns;
        uint64_t p_ns = p1_ns - p0_ns;
        render_sum_ns += r_ns;
        if (r_ns > render_max_ns) render_max_ns = r_ns;
        present_sum_ns += p_ns;
        frames++;

        /* When synchronous KMS atomic commit already paced to hardware 120Hz VSYNC
         * (p_ns >= 4ms), do NOT nanosleep to avoid timer-slack VSYNC misses. */
        uint64_t frame_spent_ns = p1_ns - now_ns;
        if (p_ns < 4000000ULL && frame_spent_ns < (uint64_t)REC_INTRO_FRAME_NS) {
            struct timespec ts = { 0, (long)((uint64_t)REC_INTRO_FRAME_NS - frame_spent_ns) };
            nanosleep(&ts, NULL);
        }
    }

    /* Final settled Home frame + gentle ready micro-haptic */
    memcpy(rt->drm.shadow_fb, home_ref, fb_bytes);
    xring_drm_present_shadow_band(&rt->drm, 0, (int32_t)XRING_FB_HEIGHT - 1);
    rec_intro_pool_destroy(pool);
    free(home_ref);

    uint64_t total_ms = (monotonic_ns() - t0_ns) / 1000000ULL;
    double avg_fps = (total_ms > 0ULL) ? ((double)frames * 1000.0 / (double)total_ms) : 0.0;
    double r_avg_ms = (frames > 0U) ? ((double)render_sum_ns / ((double)frames * 1e6)) : 0.0;
    double r_max_ms = (double)render_max_ns / 1e6;
    double p_avg_ms = (frames > 0U) ? ((double)present_sum_ns / ((double)frames * 1e6)) : 0.0;
    rec_logf("intro_anim metrics frames=%u dur_ms=%llu avg_fps=%.1f render_avg=%.2fms render_max=%.2fms present_avg=%.2fms",
             frames, (unsigned long long)total_ms, avg_fps, r_avg_ms, r_max_ms, p_avg_ms);

    xring_haptics_play_preset(&rt->input, XRING_HAP_TAP_CRISP);
}

static int activate_fastbootd_mode(rec_runtime_t *rt) {
    if (!is_running_slot_confirmed(rt)) {
        rec_logf("BLOCKED: activate_fastbootd_mode refused on unconfirmed slot '%s'", rt->running_slot);
        rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
        return -1;
    }
    if (unmount_logical_partitions_strict(rt) != 0) {
        rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_TASK_FAILED));
        return -1;
    }
    int is_slot_a = (rt->running_slot_state == (int)STAGE1_SLOT_A) ? 1 : 0;
    uint32_t lp_slot = is_slot_a ? 0U : 1U;
    int freshly_inited = 0;
    if (!rt->fastbootd_inited) {
        if (rec_fastbootd_init(&rt->fastbootd, 0U,
                               "/dev/block/by-name",
                               "/dev/block/mapper",
                               "/dev/block/by-name/super") != 0) {
            rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_FB_POOL_FAIL));
            return -1;
        }
        rt->fastbootd.battery_refresh_cb = fb_battery_refresh_bridge;
        rt->fastbootd.battery_refresh_ctx = rt;
        rt->fastbootd_inited = 1;
        freshly_inited = 1;
    }
    snprintf(rt->fastbootd.current_slot, sizeof(rt->fastbootd.current_slot),
             "%s", is_slot_a ? "a" : "b");
    if (rt->fastbootd.has_lp_meta && rt->fastbootd.lp_slot_idx != lp_slot) {
        /* Running on slot _a: tear down slot 1 mappings auto-created by rec_fastbootd_init first */
        (void)rec_lp_teardown_dm_devices(&rt->fastbootd.lp_meta,
                                         "/dev/mapper/control",
                                         "/dev/block/mapper",
                                         NULL, NULL, NULL);
    }
    if (!freshly_inited || !rt->fastbootd.has_lp_meta || rt->fastbootd.lp_slot_idx != lp_slot) {
        (void)rec_fastbootd_attach_super(&rt->fastbootd, "/dev/block/by-name/super", lp_slot);
    }

    /* Populate live battery telemetry BEFORE bringing up ffs.fastboot so unknown/<15% gate is live at t=0 */
    sync_telemetry_to_ui(rt);
    (void)xring_usb_enter_fastboot_ffs(&rt->usb);
    uint64_t mib = (uint64_t)(rt->fastbootd.dl_cap / (1024ULL * 1024ULL));
    rec_ui_update_fastbootd_info(&rt->ui, mib, rt->fastbootd.flash_ok_count,
                                 rt->usb.last_fb_summary);
    rec_ui_show_view(&rt->ui, REC_VIEW_FASTBOOTD);
    sync_telemetry_to_ui(rt);
    return 0;
}

static int restore_prepare_cb(uint32_t target_mask, const char *src_backup_dir,
                              const char *by_name_dir, void *hook_ctx,
                              char *err_buf, size_t err_cap) {
    rec_runtime_t *rt = (rec_runtime_t *)hook_ctx;
    if (!rt) return -1;

    if (rec_storage_check_restore_source_conflict(src_backup_dir, by_name_dir,
                                                  target_mask, "/proc/mounts",
                                                  err_buf, err_cap) != 0) {
        return -1;
    }

    if ((target_mask & REC_BK_BIT_USERDATA) != 0U) {
        rec_logf("restore_prepare: stopping users and strictly unmounting /data before userdata restore");
        if (unmount_mountpoint_strict(REC_DATA_MNT_DIR) != 0) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rt->ui.lang, REC_STR_STG_RS_TARGET_BUSY_FMT),
                         "userdata");
            }
            return -2;
        }
        rt->data_mounted = 0;
        refresh_mount_table_to_ui(rt);
    }

    if ((target_mask & REC_BK_BIT_SUPER) != 0U) {
        rec_logf("restore_prepare: strictly unmounting logical mounts and tearing down dm-linear before super restore");
        if (unmount_logical_partitions_strict(rt) != 0) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rt->ui.lang, REC_STR_STG_RS_TARGET_BUSY_FMT),
                         "super");
            }
            return -3;
        }
        const rec_lp_metadata_t *meta_hint =
            (rt->fastbootd_inited && rt->fastbootd.has_lp_meta) ? &rt->fastbootd.lp_meta : NULL;
        rec_lp_metadata_t parsed_lp;
        if (!meta_hint && is_running_slot_confirmed(rt)) {
            uint32_t lp_slot = (rt->running_slot_state == (int)STAGE1_SLOT_A) ? 0U : 1U;
            char lperr[64];
            if (rec_lp_parse_super("/dev/block/by-name/super", lp_slot,
                                   &parsed_lp, lperr, sizeof(lperr)) == 0) {
                meta_hint = &parsed_lp;
            }
        }
        uint32_t removed = 0U;
        if (rec_lp_teardown_dm_devices(meta_hint, "/dev/mapper/control",
                                       "/dev/block/mapper", NULL, NULL, &removed) != 0) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rt->ui.lang, REC_STR_STG_RS_TARGET_BUSY_FMT),
                         "super");
            }
            return -4;
        }
        if (rt->fastbootd_inited) {
            rt->fastbootd.has_lp_meta = 0;
        }
    }

    sync();
    return 0;
}

static int restore_post_cb(uint32_t succeeded_mask, uint32_t failed_mask,
                           const char *by_name_dir, void *hook_ctx,
                           char *err_buf, size_t err_cap) {
    (void)failed_mask;
    (void)by_name_dir;
    rec_runtime_t *rt = (rec_runtime_t *)hook_ctx;
    if (!rt) return -1;

    sync();
    (void)rec_populate_block_by_name("/sys/class/block", "/dev", "/dev/block/by-name");
    int post_rc = 0;
    if ((succeeded_mask & REC_BK_BIT_SUPER) != 0U) {
        int remap_rc = ensure_logical_mapper_ready(rt);
        if (remap_rc != 0) {
            rec_logf("restore_post: CRITICAL super dm-linear remap FAILED (rc=%d)", remap_rc);
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s",
                         rec_tr(rt->ui.lang, REC_STR_MSG_SUPER_REMAP_FAIL));
            }
            post_rc = -5;
        }
    }
    if ((succeeded_mask & REC_BK_BIT_USERDATA) != 0U) {
        probe_userdata_boot_configs_ro(rt);
    }
    refresh_mount_table_to_ui(rt);
    return post_rc;
}

static void execute_confirmed_task(rec_runtime_t *rt) {
    uint64_t now = monotonic_ms();
    rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 1, now);
    rt->ui.task_log_text[0] = '\0';
    rec_ui_update_task_progress(&rt->ui, 1, 0, 5U, rec_tr(rt->ui.lang, REC_STR_MSG_TASK_PREPARING),
                                "[task] idle screen blanking inhibited during critical I/O");
    rec_ui_show_view(&rt->ui, REC_VIEW_TASK_PROGRESS);
    rec_ui_tick(&rt->ui, 8U);

    char err[224] = {0};
    int rc = -1;

    switch (rt->ui.pending_task_kind) {
        case REC_TASK_FLASH_IMG: {
            if (check_write_power_safe(rt, err, sizeof(err)) != 0) {
                rc = -20;
                break;
            }
            if (!is_running_slot_confirmed(rt)) {
                snprintf(err, sizeof(err), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                rc = -21;
                break;
            }
            if (strncmp(rt->ui.selected_flash_file, "/data/", 6) == 0) {
                (void)try_mount_userdata_rw(rt);
            }
            int is_super = !rec_storage_flash_target_is_slotted(rt->ui.selected_flash_target_idx);
            if (is_super) {
                if (unmount_logical_partitions_strict(rt) != 0 ||
                    rec_lp_teardown_dm_devices(NULL, "/dev/mapper/control",
                                               "/dev/block/mapper", NULL, NULL, NULL) != 0) {
                    snprintf(err, sizeof(err),
                             rec_tr(rt->ui.lang, REC_STR_STG_RS_TARGET_BUSY_FMT), "super");
                    rc = -22;
                    break;
                }
            } else {
                (void)ensure_logical_mapper_ready(rt);
            }
            char sha[65] = {0};
            uint64_t wr = 0ULL;
            rc = rec_storage_flash_image_slot_ex(
                rt->ui.selected_flash_file,
                rt->ui.selected_flash_target_idx,
                rt->ui.flash_slot_mode,
                rt->ui.flash_verify_enabled,
                "/dev/block/by-name", "/dev/block/mapper", "/dev/block/by-name/super",
                task_progress_bridge, rt, sha, &wr, err, sizeof(err));
            if (rc == 0 && is_super) {
                int remap_rc = ensure_logical_mapper_ready(rt);
                if (remap_rc != 0) {
                    rec_logf("flash_img super: post-flash dm-linear remap FAILED (rc=%d)", remap_rc);
                    snprintf(err, sizeof(err), "%s",
                             rec_tr(rt->ui.lang, REC_STR_MSG_SUPER_REMAP_FAIL));
                    rc = -23;
                }
            }
            if (rc == 0) {
                char ok_stage[128], ok_log[192];
                unsigned long long wr_mib = (unsigned long long)(wr / (1024ULL * 1024ULL));
                snprintf(ok_stage, sizeof(ok_stage), rec_tr(rt->ui.lang, REC_STR_MSG_FLASH_IMG_DONE_FMT), wr_mib);
                snprintf(ok_log, sizeof(ok_log), rec_tr(rt->ui.lang, REC_STR_MSG_FLASH_IMG_LOG_FMT), wr_mib, sha);
                rec_ui_update_task_progress(&rt->ui, 0, 0, 100U, ok_stage, ok_log);
            }
            break;
        }

        case REC_TASK_FLASH_ZIP: {
            if (check_write_power_safe(rt, err, sizeof(err)) != 0) {
                rc = -20;
                break;
            }
            if (!is_running_slot_confirmed(rt)) {
                snprintf(err, sizeof(err), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                rc = -21;
                break;
            }
            (void)ensure_logical_mapper_ready(rt);
            (void)try_mount_userdata_rw(rt);
            char zstage[256] = REC_ZIP_STAGE_TMP_DIR;
            if (select_recovery_stage_paths(rt, 128ULL * 1024ULL * 1024ULL,
                                            NULL, 0U, zstage, sizeof(zstage)) != 0) {
                snprintf(err, sizeof(err), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_ZIP_NO_SPACE));
                rc = -3;
                break;
            }
            task_progress_bridge(30U, rec_tr(rt->ui.lang, REC_STR_MSG_ZIP_INSTALLING), rt);
            rc = rec_storage_install_zip_package(
                rt->ui.selected_flash_file, REC_DEFAULT_PUB_DER,
                rt->ui.flash_verify_enabled, "/dev/block/by-name",
                zstage, err, sizeof(err));
            if (rc == 0) {
                (void)rec_bcb_clear("/dev/block/by-name/misc");
                rec_ui_update_task_progress(&rt->ui, 0, 0, 100U, err, err);
            }
            break;
        }

        case REC_TASK_BACKUP: {
            const char *parent_root = rt->ui.backup_use_otg ? REC_OTG_MNT_DIR : REC_DATA_MNT_DIR;
            const char *parent_dir  = rt->ui.backup_use_otg ? REC_BK_PARENT_OTG : REC_BK_PARENT_INTERNAL;
            int mrc = rt->ui.backup_use_otg
                          ? set_partition_mounted(rt, REC_MNT_ID_USB_OTG, 1, 1)
                          : try_mount_userdata_rw(rt);
            if (mrc != 0 ||
                rec_storage_verify_real_rw_mount(parent_root, "/proc/mounts",
                                                 NULL, 0U, err, sizeof(err)) != 0) {
                if (!err[0]) {
                    snprintf(err, sizeof(err), "%s",
                             rec_tr(rt->ui.lang, REC_STR_STG_BK_NOT_MOUNTED));
                }
                rec_logf("backup aborted: target mount %s not mounted rw (mrc=%d)", parent_root, mrc);
                rc = -2;
                break;
            }

            char base_name[64];
            snprintf(base_name, sizeof(base_name), "bk_%llu_%llu",
                     (unsigned long long)time(NULL),
                     (unsigned long long)(monotonic_ms() / 1000ULL));
            char dst_dir[320];
            if (rec_storage_pick_unique_backup_dir(parent_dir, base_name,
                                                   dst_dir, sizeof(dst_dir)) != 0) {
                snprintf(err, sizeof(err), "%s", rec_tr(rt->ui.lang, REC_STR_STG_BK_EXISTS));
                rc = -2;
                break;
            }
            uint32_t cnt = 0U;
            uint32_t eff_mask = rt->ui.backup_part_mask;
            if (!rt->ui.backup_use_otg) {
                eff_mask &= ~REC_BK_BIT_USERDATA; /* Never back up userdata onto /data itself */
            }
            rc = rec_storage_backup_selected_strict(
                "/dev/block/by-name", dst_dir,
                eff_mask, rt->ui.backup_verify_enabled,
                "/proc/mounts", 1,
                task_progress_bridge, rt, &cnt, err, sizeof(err));
            if (rc == 0) {
                char ok[224];
                snprintf(ok, sizeof(ok), rec_tr(rt->ui.lang, REC_STR_MSG_BACKUP_DONE_FMT), cnt, dst_dir);
                rec_logf("backup_done count=%u dir=%s", cnt, dst_dir);
                rec_ui_update_task_progress(&rt->ui, 0, 0, 100U, ok, ok);
            }
            break;
        }

        case REC_TASK_RESTORE: {
            if (check_write_power_safe(rt, err, sizeof(err)) != 0) {
                rc = -20;
                break;
            }
            if (!is_running_slot_confirmed(rt)) {
                snprintf(err, sizeof(err), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                rc = -21;
                break;
            }
            if (rt->ui.selected_backup_set_idx < rt->ui.backup_set_count) {
                const char *sdir = rt->ui.backup_sets[rt->ui.selected_backup_set_idx].dir_path;
                if (strncmp(sdir, "/data/", 6) == 0 &&
                    (rt->ui.restore_part_mask & REC_BK_BIT_USERDATA) == 0U) {
                    (void)try_mount_userdata_rw(rt);
                }
                rec_restore_report_t rep;
                memset(&rep, 0, sizeof(rep));
                rc = rec_storage_restore_selected_strict(
                    sdir, "/dev/block/by-name",
                    rt->ui.restore_part_mask, rt->ui.restore_verify_enabled,
                    "/proc/mounts",
                    restore_prepare_cb, restore_post_cb, rt,
                    task_progress_bridge, rt, &rep, err, sizeof(err));
                rec_logf("restore_done rc=%d ok=%u fail=%u unexec=%u prep_fail=%d dir=%s",
                         rc, rep.succeeded_count, rep.failed_count,
                         rep.unexecuted_count, rep.prep_failed, sdir);
                if (rc == 0 && rep.failed_count == 0U &&
                    rep.unexecuted_count == 0U && rep.succeeded_count > 0U) {
                    char ok[224];
                    snprintf(ok, sizeof(ok), rec_tr(rt->ui.lang, REC_STR_MSG_RESTORE_DONE_FMT),
                             rep.succeeded_count, sdir);
                    rec_ui_update_task_progress(&rt->ui, 0, 0, 100U, ok, ok);
                } else {
                    if (rc == 0) rc = -14;
                }
            }
            break;
        }

        default:
            break;
    }

    if (rc != 0) {
        rec_ui_update_task_progress(&rt->ui, 0, 1, rt->ui.task_pct,
                                    err[0] ? err : rec_tr(rt->ui.lang, REC_STR_MSG_TASK_FAILED), err);
    }
    rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
}

static void rt_pwr_teardown_wifi(void *ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)ctx;
    if (rt) rec_wifi_destroy(&rt->wifi);
}

static void rt_pwr_unmount_all(void *ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)ctx;
    if (rt) unmount_all_recovery_mounts(rt);
}

static void rt_pwr_shutdown_usb(void *ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)ctx;
    if (rt) xring_usb_ctrl_shutdown(&rt->usb);
}

static void rt_pwr_force_bri0(void *ctx) {
    rec_runtime_t *rt = (rec_runtime_t *)ctx;
    if (rt) (void)xring_drm_force_bri0(&rt->drm);
}

static int run_ui_power_transition(rec_runtime_t *rt, xring_pwr_cmd_t cmd,
                                   const char *slot_override) {
    if (!rt) return -1;
    char pwr_err[192] = {0};
    xring_recovery_power_ops_t pops;
    memset(&pops, 0, sizeof(pops));
    pops.misc_path = "/dev/block/by-name/misc";
    pops.slot_suffix = slot_override;
    pops.cmdline_path = "/proc/cmdline";
    pops.bootconfig_path = "/proc/bootconfig";
    pops.nonce = (uint32_t)monotonic_ms();
    pops.teardown_wifi_cb = rt_pwr_teardown_wifi;
    pops.unmount_all_cb = rt_pwr_unmount_all;
    pops.shutdown_usb_cb = rt_pwr_shutdown_usb;
    pops.force_bri0_cb = rt_pwr_force_bri0;
    pops.kcall_reboot_cb = NULL;
    pops.user_ctx = rt;

    int rc = xring_execute_recovery_power_transition(cmd, &pops, pwr_err, sizeof(pwr_err));
    if (rc != 0) {
        rec_logf("power transition cmd=%d ABORTED (misc BCB/DJBC rc=%d: %s); staying in Recovery UI",
                 (int)cmd, rc, pwr_err);
        rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_REBOOT_MISC_FAIL));
    }
    return rc;
}

static void fail_auto_ota_stay_in_ui(rec_runtime_t *rt, const char *diag) {
    const char *msg = (diag && diag[0]) ? diag : "AUTO_OTA failed; old active slot kept";
    rec_logf("%s", msg);
    /* Always clear BCB on failure so rebooting never traps the device in a Recovery loop */
    (void)rec_bcb_clear("/dev/block/by-name/misc");
    rec_ui_show_view(&rt->ui, REC_VIEW_TASK_PROGRESS);
    rec_ui_update_task_progress(&rt->ui, 0, 1, rt->ui.task_pct, msg, msg);
}

static void run_auto_ota_relay(rec_runtime_t *rt,
                               const char *pkg_path,
                               int djbc_already_consumed,
                               int consume_rc) {
    char ao_msg[256] = {0};
    if (!djbc_already_consumed) {
        snprintf(ao_msg, sizeof(ao_msg),
                 "AUTO_OTA aborted: failed atomic DJBC consume (rc=%d), old slot kept",
                 consume_rc);
        fail_auto_ota_stay_in_ui(rt, ao_msg);
        return;
    }
    if (!pkg_path || pkg_path[0] != '/') {
        fail_auto_ota_stay_in_ui(rt, "AUTO_OTA aborted: invalid package path, old slot kept");
        return;
    }
    if (check_write_power_safe(rt, ao_msg, sizeof(ao_msg)) != 0) {
        char pmsg[300];
        snprintf(pmsg, sizeof(pmsg), "AUTO_OTA blocked by live power gate (old slot kept): %s", ao_msg);
        fail_auto_ota_stay_in_ui(rt, pmsg);
        return;
    }
    if (!is_running_slot_confirmed(rt)) {
        fail_auto_ota_stay_in_ui(rt, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
        return;
    }

    (void)try_mount_userdata_rw(rt);

    /* Ensure UI displays progress view for both success and error feedback */
    rec_ui_show_view(&rt->ui, REC_VIEW_TASK_PROGRESS);
    rec_ui_update_task_progress(&rt->ui, 1, 0, 5U, "AUTO_OTA DSOT v2.2 preflight", pkg_path);

    const char *cur_suf = (rt->running_slot_state == (int)STAGE1_SLOT_A) ? "_a" : "_b";
    uint32_t act_lp_slot = (rt->running_slot_state == (int)STAGE1_SLOT_A) ? 0U : 1U;
    uint32_t tgt_lp_slot = 1U - act_lp_slot;

    /* P1-1: Preflight verify package FIRST to distinguish SUPER_RAW vs SUPER_LOGICAL
     * before tearing down or creating dm-linear mappings! */
    sota_policy_v22_t pre_pol;
    memset(&pre_pol, 0, sizeof(pre_pol));
    pre_pol.active_slot = (cur_suf[1] == 'a') ? OTA_SLOT_A : OTA_SLOT_B;
    pre_pol.enforce_inactive_slot = 1;
    pre_pol.require_v22 = 1;
    sota_verify_summary_t pre_sum;
    char pre_err[192] = {0};
    int pre_rc = sota_verify_package_v22(pkg_path, REC_DEFAULT_PUB_DER, &pre_pol,
                                         NULL, REC_LOG_FILE_PATH,
                                         NULL, NULL, &pre_sum,
                                         pre_err, sizeof(pre_err));
    if (pre_rc != 0) {
        char fmsg[280];
        snprintf(fmsg, sizeof(fmsg), "AUTO_OTA preflight failed (rc=%d): %s",
                 pre_rc, pre_err[0] ? pre_err : "rejected");
        fail_auto_ota_stay_in_ui(rt, fmsg);
        return;
    }

    int has_super_raw = ((pre_sum.target_role_mask & DSOT_ROLE_SUPER) != 0U) ? 1 : 0;
    int has_super_log = ((pre_sum.target_role_mask & DSOT_ROLE_SUPER_LOGICAL) != 0U) ? 1 : 0;
    for (uint32_t ti = 0U; ti < pre_sum.num_targets; ++ti) {
        if (pre_sum.targets[ti].kind == DSOT_KIND_SUPER_RAW) has_super_raw = 1;
        if (pre_sum.targets[ti].kind == DSOT_KIND_SUPER_LOGICAL) has_super_log = 1;
    }

    if (has_super_raw) {
        /* Tear down ALL dm-linear mappings occupying `/dev/block/by-name/super` so O_EXCL succeeds */
        if (unmount_logical_partitions_strict(rt) != 0 ||
            rec_lp_teardown_dm_devices(NULL, "/dev/mapper/control",
                                       "/dev/block/mapper", NULL, NULL, NULL) != 0) {
            fail_auto_ota_stay_in_ui(rt, "AUTO_OTA aborted: failed tearing down dm-linear on super");
            return;
        }
    } else if (has_super_log) {
        /* R2 P0-2: Preserve 0-extent placeholders while merging active + inactive slots so
         * COPY_BASE cross-slot deltas keep BOTH slots' non-zero dm-linear mappings alive! */
        (void)ensure_logical_mapper_ready_slot_ex(rt, act_lp_slot, REC_LP_SYNC_PRESERVE_ZERO);
        if (ensure_logical_mapper_ready_slot_ex(rt, tgt_lp_slot, REC_LP_SYNC_PRESERVE_ZERO) != 0) {
            fail_auto_ota_stay_in_ui(rt, "AUTO_OTA aborted: failed mapping inactive logical slot");
            return;
        }
    }

    rec_auto_ota_cfg_t ao_cfg;
    memset(&ao_cfg, 0, sizeof(ao_cfg));
    ao_cfg.misc_path = "/dev/block/by-name/misc";
    ao_cfg.slot_bootable_dev = "/dev/slot_bootable";
    ao_cfg.sys_root = "/sys";
    ao_cfg.pub_der_path = REC_DEFAULT_PUB_DER;
    ao_cfg.dest_root = "/"; /* P0-2: real device root (never "/dev/block/by-name") */
    ao_cfg.arb_state_path = REC_ARB_SEQ_FILE; /* P1-1: persist anti-rollback sequence */
    ao_cfg.audit_log_path = REC_LOG_FILE_PATH;
    ao_cfg.result_log_path = REC_AUTO_OTA_DEFAULT_RESULT_LOG;
    ao_cfg.active_slot_override = cur_suf;
    ao_cfg.force_inplace_block_mode = 1;
    ao_cfg.nonce = (uint32_t)monotonic_ms();
    ao_cfg.progress_cb = task_progress_bridge;
    ao_cfg.user_ctx = rt;

    rec_auto_ota_result_t ao_res;
    int ao_rc = rec_auto_ota_execute_pkg(pkg_path, 1, &ao_cfg, &ao_res);
    rec_logf("AUTO_OTA result rc=%d old=%s target=%s retry=%u reboot=%d diag=%s",
             ao_rc, ao_res.old_active_slot, ao_res.target_slot,
             (unsigned)ao_res.retry_count, ao_res.should_reboot, ao_res.diagnostic);
    if (ao_rc == 0 && ao_res.should_reboot && ao_res.slot_switched) {
        (void)rec_bcb_clear("/dev/block/by-name/misc");
        snprintf(rt->next_boot_slot, sizeof(rt->next_boot_slot), "%s",
                 ao_res.target_slot[1] == 'a' ? "A" : "B");
        rec_ui_update_task_progress(&rt->ui, 0, 0, 100U, ao_res.diagnostic, ao_res.diagnostic);
        (void)run_ui_power_transition(rt, XRING_PWR_CMD_REBOOT_SYSTEM, ao_res.target_slot);
    } else {
        if (has_super_raw) {
            (void)ensure_logical_mapper_ready(rt);
        }
        fail_auto_ota_stay_in_ui(rt, ao_res.diagnostic[0] ? ao_res.diagnostic : "AUTO_OTA failed");
    }
}

static void handle_ui_action(rec_runtime_t *rt, rec_ui_action_t act) {
    char status[240] = {0};
    switch (act) {
        case REC_ACT_REBOOT_SYSTEM:
            rec_logf("action: reboot system (verified BCB/DJBC clear before teardown)");
            (void)run_ui_power_transition(rt, XRING_PWR_CMD_REBOOT_SYSTEM, NULL);
            break;

        case REC_ACT_REBOOT_BOOTLOADER:
            rec_logf("action: reboot bootloader (verified BCB/DJBC clear, zero GPT write)");
            (void)run_ui_power_transition(rt, XRING_PWR_CMD_REBOOT_BOOTLOADER, NULL);
            break;

        case REC_ACT_REBOOT_RECOVERY: {
            rec_logf("action: reboot recovery via verified one-shot DJBC");
            const char *cur_suf = NULL;
            if (rt->running_slot_state == (int)STAGE1_SLOT_A) cur_suf = "_a";
            else if (rt->running_slot_state == (int)STAGE1_SLOT_B) cur_suf = "_b";
            (void)run_ui_power_transition(rt, XRING_PWR_CMD_REBOOT_RECOVERY, cur_suf);
            break;
        }

        case REC_ACT_POWER_OFF:
            rec_logf("action: true power off (RB_POWER_OFF, verified BCB/DJBC clear)");
            (void)run_ui_power_transition(rt, XRING_PWR_CMD_POWEROFF, NULL);
            break;

        /* === Dual-Slot Preflight & Safe Coordination === */
        case REC_ACT_OPEN_SLOT_SWITCH: {
            rec_slot_health_t ha, hb;
            (void)rec_boot_ctrl_inspect_slot("/dev/block/by-name", "/dev/block/by-name/super", 'a', &ha);
            (void)rec_boot_ctrl_inspect_slot("/dev/block/by-name", "/dev/block/by-name/super", 'b', &hb);
            rec_ui_set_slot_health(&rt->ui, &ha, &hb);
            rec_ui_show_view(&rt->ui, REC_VIEW_SLOT_SWITCH);
            break;
        }

        case REC_ACT_SLOT_STAGE_NEXT_ONLY: {
            if (!is_running_slot_confirmed(rt)) {
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                break;
            }
            if (check_write_power_safe(rt, status, sizeof(status)) != 0) {
                rec_logf("slot_stage_next blocked by live power gate: %s", status);
                rec_ui_set_status(&rt->ui, status);
                break;
            }
            const char *tgt_suf = (rt->running_slot_state == (int)STAGE1_SLOT_B) ? "_a" : "_b";
            if (rec_boot_ctrl_switch_slot_hw("/dev/block/by-name/misc", "/dev/slot_bootable",
                                             "/sys", tgt_suf, (uint32_t)monotonic_ms(),
                                             status, sizeof(status)) == 0) {
                snprintf(rt->next_boot_slot, sizeof(rt->next_boot_slot), "%s",
                         tgt_suf[1] == 'a' ? "A" : "B");
                sync_telemetry_to_ui(rt);
                rec_ui_show_view(&rt->ui, REC_VIEW_SLOT_SWITCH);
            } else {
                rec_logf("slot_stage_next failed: %s", status);
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_SWITCH_FAIL));
            }
            break;
        }

        case REC_ACT_SLOT_UNDO_NEXT: {
            if (!is_running_slot_confirmed(rt)) {
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                break;
            }
            if (check_write_power_safe(rt, status, sizeof(status)) != 0) {
                rec_logf("slot_undo_next blocked by live power gate: %s", status);
                rec_ui_set_status(&rt->ui, status);
                break;
            }
            const char *orig_suf = (rt->running_slot_state == (int)STAGE1_SLOT_A) ? "_a" : "_b";
            if (rec_boot_ctrl_switch_slot_hw("/dev/block/by-name/misc", "/dev/slot_bootable",
                                             "/sys", orig_suf, (uint32_t)monotonic_ms(),
                                             status, sizeof(status)) == 0) {
                snprintf(rt->next_boot_slot, sizeof(rt->next_boot_slot), "%s", rt->running_slot);
                sync_telemetry_to_ui(rt);
                rec_ui_show_view(&rt->ui, REC_VIEW_SLOT_SWITCH);
            } else {
                rec_logf("slot_undo_next failed: %s", status);
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_SWITCH_FAIL));
            }
            break;
        }

        case REC_ACT_SLOT_SWITCH_AND_REBOOT_REC: {
            if (!is_running_slot_confirmed(rt)) {
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                break;
            }
            if (check_write_power_safe(rt, status, sizeof(status)) != 0) {
                rec_logf("slot_switch_reboot blocked by live power gate: %s", status);
                rec_ui_set_status(&rt->ui, status);
                break;
            }
            const char *tgt_suf = (rt->running_slot_state == (int)STAGE1_SLOT_B) ? "_a" : "_b";
            if (rec_boot_ctrl_switch_slot_hw("/dev/block/by-name/misc", "/dev/slot_bootable",
                                             "/sys", tgt_suf, (uint32_t)monotonic_ms(),
                                             status, sizeof(status)) == 0) {
                (void)run_ui_power_transition(rt, XRING_PWR_CMD_REBOOT_RECOVERY, tgt_suf);
            } else {
                rec_logf("slot_switch_reboot failed: %s", status);
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_SWITCH_FAIL));
            }
            break;
        }

        /* === Native HDC Sideload & Fastbootd === */
        case REC_ACT_OPEN_HDC_SIDELOAD:
            if (select_recovery_stage_paths(rt, 256ULL * 1024ULL * 1024ULL,
                                            rt->hdc_stage_pkg, sizeof(rt->hdc_stage_pkg),
                                            rt->zip_stage_dir, sizeof(rt->zip_stage_dir)) != 0) {
                snprintf(rt->hdc_stage_pkg, sizeof(rt->hdc_stage_pkg), "%s", REC_HDC_STAGE_PKG);
                snprintf(rt->zip_stage_dir, sizeof(rt->zip_stage_dir), "%s", REC_ZIP_STAGE_TMP_DIR);
            }
            (void)xring_usb_enter_hdc_sideload(&rt->usb, &rt->hdc_sl,
                                               rt->hdc_stage_pkg, rt->ui.hdc_verify_enabled);
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 1, monotonic_ms());
            rec_ui_update_hdc_state(&rt->ui, 0, 0U, NULL, rt->hdc_sl.log_buf);
            rec_ui_show_view(&rt->ui, REC_VIEW_HDC_SIDELOAD);
            sync_telemetry_to_ui(rt);
            break;

        case REC_ACT_STOP_SIDELOAD:
            (void)xring_usb_exit_hdc_to_rescue(&rt->usb, &rt->hdc_sl, 1);
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
            rec_ui_update_hdc_state(&rt->ui, 0, 0U, NULL, rt->hdc_sl.log_buf);
            rec_ui_show_view(&rt->ui, REC_VIEW_HOME);
            sync_telemetry_to_ui(rt);
            break;

        case REC_ACT_PICK_PKG_INTERNAL:
            (void)try_mount_userdata_rw(rt);
            rt->ui.fm_enforce_mounts = 1;
            rt->ui.file_mgr.pick_mode = REC_FM_PICK_UPDATE_PKG;
            (void)rec_fm_switch_root(&rt->ui.file_mgr, REC_FM_ROOT_INTERNAL);
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_PICK_PKG_OTG:
            (void)set_partition_mounted(rt, REC_MNT_ID_USB_OTG, 1, 1);
            rt->ui.fm_enforce_mounts = 1;
            rt->ui.file_mgr.pick_mode = REC_FM_PICK_UPDATE_PKG;
            (void)rec_fm_switch_root(&rt->ui.file_mgr, REC_FM_ROOT_OTG);
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_ENTER_FASTBOOTD:
            (void)activate_fastbootd_mode(rt);
            break;

        case REC_ACT_EXIT_FASTBOOTD:
            (void)xring_usb_exit_fastboot_to_rescue(&rt->usb, 1);
            rec_ui_show_view(&rt->ui, REC_VIEW_HOME);
            sync_telemetry_to_ui(rt);
            break;

        /* === 17-Partition Mount Manager === */
        case REC_ACT_OPEN_MOUNT:
            refresh_mount_table_to_ui(rt);
            rec_ui_show_view(&rt->ui, REC_VIEW_MOUNT);
            break;

        case REC_ACT_TOGGLE_MOUNT_ITEM:
            (void)set_partition_mounted(rt, rt->ui.pending_mount_id,
                                        rt->ui.pending_mount_enable,
                                        rt->ui.pending_mount_rw);
            break;

        case REC_ACT_REMOUNT_TOGGLE_RW:
            (void)remount_partition_rw_toggle(rt, rt->ui.pending_mount_id,
                                              rt->ui.pending_mount_rw);
            break;

        case REC_ACT_MOUNT_COMMON:
            (void)set_partition_mounted(rt, REC_MNT_ID_SYSTEM, 1, 0);
            (void)set_partition_mounted(rt, REC_MNT_ID_VENDOR, 1, 0);
            (void)set_partition_mounted(rt, REC_MNT_ID_SYS_PROD, 1, 0);
            (void)set_partition_mounted(rt, REC_MNT_ID_DATA, 1, 1);
            if (!rt->otg_mounted && !is_usb_pc_connected(rt)) {
                (void)set_partition_mounted(rt, REC_MNT_ID_USB_OTG, 1, 1);
            }
            break;

        case REC_ACT_UNMOUNT_ALL:
            for (int id = (int)REC_MNT_ENTRY_COUNT - 1; id >= 0; --id) {
                (void)set_partition_mounted(rt, (rec_mnt_id_t)id, 0, 0);
            }
            break;

        /* === File Manager === */
        case REC_ACT_OPEN_FILE_MGR:
            if (rt->ui.file_mgr.active_root == REC_FM_ROOT_INTERNAL) {
                (void)try_mount_userdata_rw(rt);
            }
            refresh_mount_table_to_ui(rt);
            rt->ui.fm_enforce_mounts = 1;
            rt->ui.file_mgr.pick_mode = REC_FM_PICK_NONE;
            rt->ui.status_banner[0] = '\0';
            (void)rec_fm_refresh(&rt->ui.file_mgr);
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_FM_MOUNT_REQUIRED:
            if (set_partition_mounted(rt, rt->ui.pending_mount_id, 1, rt->ui.pending_mount_rw) == 0) {
                rt->ui.status_banner[0] = '\0';
                (void)rec_fm_refresh(&rt->ui.file_mgr);
            } else {
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_MOUNT_FAILED));
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_FM_PASTE:
            if (rec_fm_paste_clipboard(&rt->ui.file_mgr) == 0) {
                rt->ui.status_banner[0] = '\0';
            } else {
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_PASTE_FAILED));
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_FM_RENAME_COMMIT:
            if (rt->ui.file_mgr.selected_idx >= 0 &&
                (uint32_t)rt->ui.file_mgr.selected_idx < rt->ui.file_mgr.entry_count) {
                (void)rec_fm_rename_in_dir(
                    rt->ui.file_mgr.entries[rt->ui.file_mgr.selected_idx].full_path,
                    rt->ui.fm_rename_buf, NULL, 0U);
                (void)rec_fm_refresh(&rt->ui.file_mgr);
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_FM_CHMOD_COMMIT:
            if (rt->ui.file_mgr.selected_idx >= 0 &&
                (uint32_t)rt->ui.file_mgr.selected_idx < rt->ui.file_mgr.entry_count) {
                (void)rec_fm_chmod_entry(
                    rt->ui.file_mgr.entries[rt->ui.file_mgr.selected_idx].full_path,
                    (mode_t)rt->ui.fm_chmod_mode);
                (void)rec_fm_refresh(&rt->ui.file_mgr);
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_FM_DELETE_COMMIT:
            if (rt->ui.file_mgr.selected_idx >= 0 &&
                (uint32_t)rt->ui.file_mgr.selected_idx < rt->ui.file_mgr.entry_count) {
                (void)rec_fm_delete_entry(
                    rt->ui.file_mgr.entries[rt->ui.file_mgr.selected_idx].full_path);
                (void)rec_fm_refresh(&rt->ui.file_mgr);
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        /* === Flash, Backup, Restore & Task Runner === */
        case REC_ACT_OPEN_BACKUP_FLASH:
            rec_ui_show_view(&rt->ui, REC_VIEW_BACKUP_FLASH);
            break;

        case REC_ACT_CHOOSE_FLASH_FILE:
            (void)try_mount_userdata_rw(rt);
            rt->ui.fm_enforce_mounts = 1;
            rt->ui.file_mgr.pick_mode = REC_FM_PICK_FLASH_PKG;
            (void)rec_fm_refresh(&rt->ui.file_mgr);
            rec_ui_show_view(&rt->ui, REC_VIEW_FILE_MGR);
            break;

        case REC_ACT_SCAN_BACKUP_SETS: {
            (void)try_mount_userdata_rw(rt);
            if (!rt->otg_mounted && !is_usb_pc_connected(rt)) {
                (void)set_partition_mounted(rt, REC_MNT_ID_USB_OTG, 1, 1);
            }
            rec_backup_set_entry_t sets[REC_MAX_BACKUP_SETS];
            uint32_t cnt = rec_storage_scan_backup_sets(
                REC_BK_PARENT_INTERNAL,
                rt->otg_mounted ? REC_BK_PARENT_OTG : NULL,
                sets);
            rec_logf("scan_backup_sets count=%u otg=%d", cnt, rt->otg_mounted);
            rec_ui_set_backup_sets(&rt->ui, sets, cnt);
            rec_ui_show_view(&rt->ui, REC_VIEW_RESTORE_SELECT);
            break;
        }

        case REC_ACT_EXECUTE_CONFIRMED_TASK:
            execute_confirmed_task(rt);
            break;

        /* === Wipe & Lossless Maintenance === */
        case REC_ACT_EXECUTE_WIPE_F2FS:
            if (check_write_power_safe(rt, status, sizeof(status)) != 0) {
                rec_ui_set_status(&rt->ui, status);
                break;
            }
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 1, monotonic_ms());
            if (unmount_mountpoint_strict(REC_DATA_MNT_DIR) != 0) {
                snprintf(status, sizeof(status),
                         rec_tr(rt->ui.lang, REC_STR_STG_RS_TARGET_BUSY_FMT), "userdata");
                rec_ui_set_status(&rt->ui, status);
                rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
                break;
            }
            rt->data_mounted = 0;
            refresh_mount_table_to_ui(rt);
            if (rec_storage_format_userdata_f2fs("/dev/block/by-name/userdata",
                                                 REC_DATA_MNT_DIR, NULL,
                                                 &rt->ui.wipe_sm, 0,
                                                 status, sizeof(status)) == 0) {
                if (rec_bcb_clear("/dev/block/by-name/misc") != 0) {
                    rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_MSG_WIPE_BCB_CLEAR_FAIL));
                } else {
                    rec_ui_set_status(&rt->ui, status);
                }
                rec_ui_show_view(&rt->ui, REC_VIEW_HOME);
            } else {
                rec_ui_set_status(&rt->ui, status);
            }
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
            break;

        case REC_ACT_RUN_LOSSLESS_FSCK: {
            int was_mounted = rt->data_mounted;
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 1, monotonic_ms());
            unmount_userdata_safe(rt);
            rec_maint_stats_t mst;
            int frc = rec_storage_lossless_fsck_and_clean("/dev/block/by-name/userdata",
                                                          NULL, NULL, NULL,
                                                          &mst, status, sizeof(status));
            if (try_mount_userdata_rw(rt) == 0) {
                (void)rec_storage_clean_hotbind_stages(REC_DIJUN_VENDOR_DIR, &mst);
                sync_runtime_cfg_cache_from_mounted_data();
                unmount_userdata_safe(rt);
                if (was_mounted) {
                    (void)try_mount_userdata_rw(rt);
                }
            }
            rec_logf("lossless_fsck rc=%d fsck_exit=%d removed=%u",
                     frc, mst.fsck_exit_code, mst.removed_files + mst.removed_dirs);
            if (frc == 0) {
                snprintf(status, sizeof(status), rec_tr(rt->ui.lang, REC_STR_MSG_WIPE_CACHE_DONE_FMT),
                         mst.removed_files + mst.removed_dirs);
            } else if (!status[0]) {
                snprintf(status, sizeof(status), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_TASK_FAILED));
            }
            rec_ui_set_status(&rt->ui, status);
            rec_ui_show_view(&rt->ui, REC_VIEW_HOME);
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
            break;
        }

        /* === Settings HW Sync === */
        case REC_ACT_APPLY_SETTINGS_HW:
            xring_haptics_set_enabled(&rt->input.haptics, rt->ui.haptics_enabled);
            xring_haptics_set_strength_pct(&rt->input.haptics, rt->ui.haptic_strength_pct);
            if (rt->ui.vib_test_pulse_pending) {
                rt->ui.vib_test_pulse_pending = 0;
                xring_haptics_play_preset(&rt->input, XRING_HAP_SWITCH_TOGGLE);
            }
            if (!rt->drm.als_valid) {
                rt->ui.auto_brightness = 0;
                xring_drm_set_auto_brightness(&rt->drm, 0);
                (void)xring_drm_set_brightness_pct(&rt->drm, rt->ui.brightness_pct);
            } else {
                xring_drm_set_auto_brightness(&rt->drm, rt->ui.auto_brightness);
                if (!rt->ui.auto_brightness) {
                    (void)xring_drm_set_brightness_pct(&rt->drm, rt->ui.brightness_pct);
                } else {
                    (void)xring_drm_poll_als_auto_brightness(
                        &rt->drm, "/sys",
                        rt->data_mounted ? REC_DIJUN_VENDOR_DIR : REC_RUNTIME_CFG_CACHE);
                }
            }
            break;

        /* === Advanced: SELinux, Logs & Closed-Loop 6-Digit PIN === */
        case REC_ACT_APPLY_SELINUX_MODE: {
            int was_mounted = rt->data_mounted;
            if (try_mount_userdata_rw(rt) == 0) {
                (void)rec_storage_set_selinux_mode(REC_DIJUN_VENDOR_DIR, rt->ui.pending_selinux_mode);
                sync_runtime_cfg_cache_from_mounted_data();
                sync();
                if (!was_mounted) {
                    unmount_userdata_safe(rt);
                }
                sync_telemetry_to_ui(rt);
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_ADVANCED);
            break;
        }

        case REC_ACT_EXPORT_FAULT_BUNDLE:
        case REC_ACT_EXPORT_RESCUE_BUNDLE: {
            char exp_log[320] = {0};
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 1, monotonic_ms());
            int erc = xring_ui_run_fault_bundle_export(
                &rt->ui,
                &rt->wdt_fd,
                rt->data_mounted,
                rt->running_slot,
                rt->next_boot_slot,
                REC_VERSION_STR,
                exp_log,
                sizeof(exp_log));
            rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
            if (exp_log[0]) {
                rec_logf("%s", exp_log);
            }
            (void)erc;
            break;
        }

        case REC_ACT_OPEN_LOG_VIEWER:
        case REC_ACT_LOG_SOURCE_PSTORE: {
            char lbuf[3584] = {0};
            int n = rec_storage_read_log_tail("/sys/fs/pstore", 1, lbuf, sizeof(lbuf));
            rec_ui_set_log_content(&rt->ui, 0, n > 0 ? lbuf : "");
            rec_ui_show_view(&rt->ui, REC_VIEW_LOG_VIEWER);
            break;
        }

        case REC_ACT_LOG_SOURCE_DMESG: {
            char lbuf[3584] = {0};
            int n = rec_storage_read_dmesg_tail(NULL, lbuf, sizeof(lbuf));
            rec_ui_set_log_content(&rt->ui, 1, n > 0 ? lbuf : "");
            rec_ui_show_view(&rt->ui, REC_VIEW_LOG_VIEWER);
            break;
        }

        case REC_ACT_LOG_SOURCE_RECOVERY: {
            char lbuf[3584] = {0};
            int n = rec_storage_read_log_tail(REC_LOG_FILE_PATH, 0, lbuf, sizeof(lbuf));
            rec_ui_set_log_content(&rt->ui, 2, n > 0 ? lbuf : "");
            rec_ui_show_view(&rt->ui, REC_VIEW_LOG_VIEWER);
            break;
        }

        case REC_ACT_LOG_EXPORT_INTERNAL:
        case REC_ACT_LOG_EXPORT_OTG: {
            int to_otg = (act == REC_ACT_LOG_EXPORT_OTG);
            if (to_otg) (void)set_partition_mounted(rt, REC_MNT_ID_USB_OTG, 1, 1);
            else (void)try_mount_userdata_rw(rt);
            char saved[256] = {0};
            const char *fn = (rt->ui.log_tab == 0) ? "pstore_crash.log"
                             : (rt->ui.log_tab == 1 ? "dmesg_kernel.log" : "recovery_session.log");
            if (rec_storage_export_log_text(to_otg ? REC_LOG_EXPORT_OTG : REC_LOG_EXPORT_INTERNAL,
                                            fn, rt->ui.log_text, saved, sizeof(saved)) == 0) {
                snprintf(status, sizeof(status), rec_tr(rt->ui.lang, REC_STR_MSG_LOG_EXPORT_OK_FMT), saved);
            } else {
                snprintf(status, sizeof(status), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_LOG_EXPORT_FAIL));
            }
            rec_ui_set_status(&rt->ui, status);
            rec_ui_show_view(&rt->ui, REC_VIEW_HOME);
            break;
        }

        case REC_ACT_PIN_COMMIT_NEW: {
            int was_mounted = rt->data_mounted;
            if (try_mount_userdata_rw(rt) == 0) {
                (void)mkdir_p_path(REC_DIJUN_VENDOR_DIR, 0755);
                uint8_t salt16[16];
                uint64_t ns = monotonic_ns();
                for (int i = 0; i < 16; ++i) salt16[i] = (uint8_t)((ns >> ((i % 8) * 8)) ^ (i * 0x5AU));
                if (rec_pin_write_hash_file(REC_PIN_HASH_FILE, rt->ui.pin_committed_buf,
                                            salt16, REC_PIN_DEFAULT_ITERS) == 0) {
                    sync_runtime_cfg_cache_from_mounted_data();
                    (void)rec_pin_load_state(REC_RUNTIME_PIN_CACHE, &rt->pin);
                    rt->pin.unlocked = 1;
                    xring_usb_mark_pin_unlocked();
                    sync();
                    if (!was_mounted) {
                        unmount_userdata_safe(rt);
                    }
                    sync_telemetry_to_ui(rt);
                    rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_PIN_SAVED_MSG));
                } else if (!was_mounted) {
                    unmount_userdata_safe(rt);
                }
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_ADVANCED);
            break;
        }

        case REC_ACT_PIN_CLEAR_EXISTING: {
            int was_mounted = rt->data_mounted;
            if (rt->ui.pin_clear_verified && try_mount_userdata_rw(rt) == 0) {
                rt->ui.pin_clear_verified = 0;
                (void)rec_pin_clear_hash_file(REC_PIN_HASH_FILE, &rt->pin);
                sync_runtime_cfg_cache_from_mounted_data();
                (void)unlink(XRING_PIN_UNLOCK_STAMP);
                sync();
                if (!was_mounted) {
                    unmount_userdata_safe(rt);
                }
                sync_telemetry_to_ui(rt);
                rec_ui_set_status(&rt->ui, rec_tr(rt->ui.lang, REC_STR_PIN_CLEARED_MSG));
            }
            rec_ui_show_view(&rt->ui, REC_VIEW_ADVANCED);
            break;
        }

        case REC_ACT_WIFI_TOGGLE:
            rec_logf("action: wifi master toggle enable=%d", rt->ui.wifi_req_enable);
            rec_wifi_request_enable(&rt->wifi, rt->ui.wifi_req_enable);
            break;

        case REC_ACT_WIFI_SCAN:
            rec_wifi_request_scan(&rt->wifi);
            break;

        case REC_ACT_WIFI_CONNECT:
            rec_logf("action: wifi connect sec=%d", (int)rt->ui.wifi_target_ap.sec);
            rec_wifi_request_connect(&rt->wifi, &rt->ui.wifi_target_ap, rt->ui.wifi_pass_buf);
            memset(rt->ui.wifi_pass_buf, 0, sizeof(rt->ui.wifi_pass_buf));
            break;

        case REC_ACT_WIFI_DISCONNECT:
            rec_logf("action: wifi disconnect");
            rec_wifi_request_disconnect(&rt->wifi);
            break;

        case REC_ACT_WIFI_TOGGLE_HDC:
            rec_logf("action: wireless hdc toggle enable=%d", rt->ui.wifi_req_hdc_enable);
            rec_wifi_set_wireless_hdc(&rt->wifi, rt->ui.wifi_req_hdc_enable);
            break;

        default:
            break;
    }
}

static void charger_log_bridge(const char *msg, void *user_ctx) {
    (void)user_ctx;
    if (msg && msg[0]) rec_logf("%s", msg);
}

static int has_any_drm_card_node(const char *dri_dir) {
    DIR *d = opendir(dri_dir);
    if (!d) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "card", 4U) == 0 &&
            de->d_name[4] >= '0' && de->d_name[4] <= '9') {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

/* === Deterministic Offline `1440x3200` BMP Preview Renderer (`--headless-render-bmp`) === */
static int run_headless_render_cli(int argc, char **argv) {
    const char *bmp_out = NULL;
    const char *ttf_path = REC_DEFAULT_TTF_PATH;
    const char *view_arg = "home_dark";
    rec_ui_view_t view = REC_VIEW_HOME;
    rec_ui_theme_t theme = REC_THEME_OLED_DARK;
    rec_lang_t lang = REC_LANG_ZH;
    int lockscreen = 0;
    int intro_ms = -1;
    int charger_view = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--headless-render-bmp") == 0 && i + 1 < argc) {
            bmp_out = argv[++i];
        } else if (strcmp(argv[i], "--ttf") == 0 && i + 1 < argc) {
            ttf_path = argv[++i];
        } else if (strcmp(argv[i], "--view") == 0 && i + 1 < argc) {
            view_arg = argv[++i];
            if (strcmp(view_arg, "intro_f1") == 0)      intro_ms = 390;
            else if (strcmp(view_arg, "intro_f2") == 0) intro_ms = 1280;
            else if (strcmp(view_arg, "intro_f3") == 0) intro_ms = 3000;
            else if (strcmp(view_arg, "intro_f4") == 0) intro_ms = 3425;
            else if (strcmp(view_arg, "charger") == 0 || strcmp(view_arg, "charger_zh") == 0) {
                charger_view = 1;
                lang = REC_LANG_ZH;
            } else if (strcmp(view_arg, "charger_en") == 0) {
                charger_view = 1;
                lang = REC_LANG_EN;
            } else if (rec_ui_parse_view_arg(view_arg, &view, &theme, &lang, &lockscreen) != 0) {
                fprintf(stderr, "unknown --view argument: %s\n", view_arg);
                return 2;
            }
        }
    }
    if (!bmp_out) return 2;

    xring_drm_ctx_t drm;
    if (xring_drm_init(&drm, 1, "/tmp/rec_headless_bl", 0ULL) != 0) {
        return 3;
    }

    if (charger_view) {
        rec_charger_fsm_t cfsm;
        rec_charger_fsm_init(&cfsm, NULL, 1000ULL);
        rec_charger_telemetry_t ctel;
        memset(&ctel, 0, sizeof(ctel));
        ctel.online_valid = 1;
        ctel.charger_online = 1;
        ctel.usb_online = 1;
        ctel.capacity_valid = 1;
        ctel.capacity_pct = (lang == REC_LANG_EN) ? 68 : 84;
        ctel.power_valid = 1;
        ctel.power_mw = (lang == REC_LANG_EN) ? 45200 : 88400;
        ctel.temp_valid = 1;
        ctel.batt_temp_deci_c = 324;
        ctel.speed = REC_CHG_SPEED_SUPER_FAST;
        (void)rec_charger_fsm_update_telemetry(&cfsm, &ctel, 1000ULL);
        rec_charger_render_stats_t cst;
        memset(&cst, 0, sizeof(cst));
        int rrc = rec_charger_render_frame(drm.shadow_fb, XRING_FB_WIDTH, XRING_FB_HEIGHT,
                                           &cfsm, lang, 1000ULL, &cst);
        int exp_rc = (rrc == 0) ? xring_drm_export_bmp(&drm, bmp_out) : -1;
        printf("HEADLESS_RENDER view=%s lang=%d bmp=%s rc=%d black_permille=%u lit=%llu crc32=0x%08x\n",
               view_arg, (int)lang, bmp_out, exp_rc,
               cst.black_ratio_permille,
               (unsigned long long)cst.lit_pixels,
               cst.frame_crc32);
        xring_drm_destroy(&drm);
        return (rrc == 0 && exp_rc == 0 && cst.black_ratio_permille >= 900U && cst.lit_pixels > 5000ULL) ? 0 : 5;
    }

    rec_pin_state_t pin;
    (void)rec_pin_load_state(NULL, &pin);
    if (strcmp(view_arg, "pin_boot_lock") == 0) {
        pin.configured = 1;
        pin.unlocked = 0;
        pin.input_len = 2;
    } else if (view == REC_VIEW_PIN_PAD) {
        pin.configured = 1;
        pin.unlocked = 1;
        pin.input_len = 3;
    }

    rec_runtime_t rt;
    memset(&rt, 0, sizeof(rt));
    rt.drm = drm;
    rt.pin = pin;

    if (rec_ui_init(&rt.ui, ttf_path, theme, &rt.pin, ui_present_bridge, NULL, &rt) != 0) {
        xring_drm_destroy(&rt.drm);
        return 4;
    }
    if (lang != REC_LANG_ZH) {
        rec_ui_set_lang(&rt.ui, lang);
    }

    if (intro_ms >= 0) {
        rec_ui_tick(&rt.ui, 32U);
        size_t fb_bytes = XRING_FB_SIZE_BYTES;
        uint32_t *home_ref = (uint32_t *)malloc(fb_bytes);
        if (!home_ref) {
            rec_ui_destroy(&rt.ui);
            xring_drm_destroy(&rt.drm);
            return 4;
        }
        memcpy(home_ref, rt.drm.shadow_fb, fb_bytes);
        rec_intro_render_frame(rt.drm.shadow_fb, home_ref, (uint32_t)intro_ms);
        free(home_ref);

        int exp_rc = xring_drm_export_bmp(&rt.drm, bmp_out);
        xring_fb_stats_t st;
        xring_drm_compute_stats(&rt.drm, 0x00000000U, &st);
        printf("HEADLESS_RENDER view=%s intro_ms=%d bmp=%s rc=%d non_bg=%llu blue=%llu crc32=0x%08x\n",
               view_arg, intro_ms, bmp_out, exp_rc,
               (unsigned long long)st.non_bg_pixels,
               (unsigned long long)st.accent_blue_pixels,
               st.frame_crc32);
        rec_ui_destroy(&rt.ui);
        xring_drm_destroy(&rt.drm);
        return (exp_rc == 0 && st.non_bg_pixels > 2000ULL) ? 0 : 5;
    }

    /* Populate realistic showcase states for offline screenshots only (never live runtime) */
    {
        rec_ui_telemetry_t show_tel = rt.ui.telemetry;
        show_tel.battery_valid = 1;
        show_tel.battery_pct = 86;
        show_tel.temp_valid = 1;
        show_tel.batt_temp_deci_c = 310;
        show_tel.soc_temp_deci_c = 310;
        snprintf(show_tel.running_slot, sizeof(show_tel.running_slot), "B");
        snprintf(show_tel.next_boot_slot, sizeof(show_tel.next_boot_slot), "B");
        snprintf(show_tel.active_slot, sizeof(show_tel.active_slot), "B");
        rec_ui_update_telemetry(&rt.ui, &show_tel);
    }
    if (lockscreen) {
        rt.ui.screen_guard.state = REC_SCR_AWAKE_LOCKED;
        rt.ui.screen_guard.slide_permille = 0;
        rec_ui_sync_lock_overlay(&rt.ui);
    } else if (strcmp(view_arg, "slot_switch") == 0) {
        snprintf(rt.ui.telemetry.running_slot, sizeof(rt.ui.telemetry.running_slot), "B");
        snprintf(rt.ui.telemetry.next_boot_slot, sizeof(rt.ui.telemetry.next_boot_slot), "B");
        rec_slot_health_t ha = { 1, 1, 0, 0, 0ULL, 0 };
        rec_slot_health_t hb = { 1, 1, 1, 1, 2688ULL * 1024ULL * 1024ULL, 1 };
        rec_ui_set_slot_health(&rt.ui, &ha, &hb);
    } else if (strcmp(view_arg, "hdc_active") == 0) {
        rec_ui_update_hdc_state(&rt.ui, 1, 64U, rec_tr(rt.ui.lang, REC_STR_HDC_WRITE_TITLE),
            "[HDC] host connected: hdc sideload paeoniaos-next-7.0-dijun.zip\n"
            "[stream] received 1842 / 2880 MiB (CRC32 OK)\n"
            "[ota] writing logical partition system_b ...");
    } else if (strcmp(view_arg, "hdc_done") == 0) {
        rec_ui_update_hdc_state(&rt.ui, 2, 100U, rec_tr(rt.ui.lang, REC_STR_HDC_DONE_TITLE),
            "[HDC] package verification PASSED (RSA-4096-PSS + SHA-256)\n"
            "[ota] flashed boot_b, init_boot_b, vendor_boot_b, system_b, vendor_b\n"
            "[done] 100% completed cleanly, zero GPT modifications.");
    } else if (view == REC_VIEW_MOUNT) {
        rec_mount_table_t mt;
        memset(&mt, 0, sizeof(mt));
        mt.mounted[REC_MNT_ID_SYSTEM] = 1;  snprintf(mt.fstype[REC_MNT_ID_SYSTEM], 24, "erofs");
        mt.mounted[REC_MNT_ID_VENDOR] = 1;  snprintf(mt.fstype[REC_MNT_ID_VENDOR], 24, "erofs");
        mt.mounted[REC_MNT_ID_DATA] = 1;    mt.mounted_rw[REC_MNT_ID_DATA] = 1; snprintf(mt.fstype[REC_MNT_ID_DATA], 24, "f2fs");
        mt.mounted[REC_MNT_ID_METADATA] = 1; mt.mounted_rw[REC_MNT_ID_METADATA] = 0; snprintf(mt.fstype[REC_MNT_ID_METADATA], 24, "f2fs");
        mt.mounted[REC_MNT_ID_PERSIST] = 1; mt.mounted_rw[REC_MNT_ID_PERSIST] = 0; snprintf(mt.fstype[REC_MNT_ID_PERSIST], 24, "ext4");
        rec_ui_set_mounts(&rt.ui, &mt);
    } else if (view == REC_VIEW_FILE_MGR) {
        rt.ui.file_mgr.entry_count = 4U;
        rt.ui.file_mgr.selected_idx = 2;
        snprintf(rt.ui.file_mgr.entries[0].name, 96, "Download");
        snprintf(rt.ui.file_mgr.entries[0].full_path, 256, "/data/media/0/Download");
        rt.ui.file_mgr.entries[0].is_dir = 1; rt.ui.file_mgr.entries[0].mode = 0755U;
        snprintf(rt.ui.file_mgr.entries[1].name, 96, "PaeoniaOS");
        snprintf(rt.ui.file_mgr.entries[1].full_path, 256, "/data/media/0/PaeoniaOS");
        rt.ui.file_mgr.entries[1].is_dir = 1; rt.ui.file_mgr.entries[1].mode = 0755U;
        snprintf(rt.ui.file_mgr.entries[2].name, 96, "init_boot_custom.img");
        snprintf(rt.ui.file_mgr.entries[2].full_path, 256, "/data/media/0/init_boot_custom.img");
        rt.ui.file_mgr.entries[2].is_dir = 0; rt.ui.file_mgr.entries[2].mode = 0644U;
        rt.ui.file_mgr.entries[2].size_bytes = 8ULL * 1024ULL * 1024ULL;
        snprintf(rt.ui.file_mgr.entries[3].name, 96, "paeoniaos-omnisu-module.zip");
        snprintf(rt.ui.file_mgr.entries[3].full_path, 256, "/data/media/0/paeoniaos-omnisu-module.zip");
        rt.ui.file_mgr.entries[3].is_dir = 0; rt.ui.file_mgr.entries[3].mode = 0644U;
        rt.ui.file_mgr.entries[3].size_bytes = 24ULL * 1024ULL * 1024ULL;
        snprintf(rt.ui.file_mgr.clip_path, 256, "/data/media/0/Download/paeoniaos-omnisu-module.zip");
        snprintf(rt.ui.file_mgr.clip_leaf, 96, "paeoniaos-omnisu-module.zip");
    } else if (strcmp(view_arg, "flash_img") == 0 || strcmp(view_arg, "backup_flash") == 0) {
        rt.ui.bkflash_tab = 0;
        rt.ui.selected_flash_target_idx = 1U;
        rt.ui.flash_slot_mode = REC_FLASH_SLOT_B;
        rec_ui_select_flash_file(&rt.ui, "/data/media/0/Download/init_boot_b.img",
                                 "init_boot_b.img", 8ULL * 1024ULL * 1024ULL, 0);
    } else if (strcmp(view_arg, "backup_all") == 0) {
        rt.ui.bkflash_tab = 1;
        rt.ui.backup_part_mask = REC_BK_MASK_DEFAULT;
    } else if (strcmp(view_arg, "restore_select") == 0) {
        rec_backup_set_entry_t demo;
        memset(&demo, 0, sizeof(demo));
        snprintf(demo.dir_path, sizeof(demo.dir_path), "/data/media/0/PaeoniaOS/Backups/bk_20261201");
        snprintf(demo.display_name, sizeof(demo.display_name), "bk_20261201");
        demo.avail_part_mask = 0x77FU;
        demo.part_count = 10U;
        demo.total_bytes = 6420ULL * 1024ULL * 1024ULL;
        demo.has_sha256sums = 1;
        rec_ui_set_backup_sets(&rt.ui, &demo, 1U);
    } else if (strcmp(view_arg, "task_confirm") == 0) {
        rt.ui.pending_task_kind = REC_TASK_FLASH_IMG;
        rt.ui.selected_flash_target_idx = 1U;
        rt.ui.flash_slot_mode = REC_FLASH_SLOT_B;
        rt.ui.flash_verify_enabled = 1;
        rec_ui_select_flash_file(&rt.ui, "/data/media/0/Download/init_boot_b.img",
                                 "init_boot_b.img", 8ULL * 1024ULL * 1024ULL, 0);
    } else if (strcmp(view_arg, "task_progress") == 0) {
        char stg[128];
        snprintf(stg, sizeof(stg), rec_tr(rt.ui.lang, REC_STR_MSG_FLASH_IMG_DONE_FMT), 8ULL);
        rec_ui_update_task_progress(&rt.ui, 0, 0, 100U,
            stg,
            "=== PaeoniaOS Recovery Task Runner ===\n"
            "[verify] SHA-256 computed: 89ab41e2f019c4d2...\n"
            "[write] /dev/block/by-name/init_boot_b (8388608 bytes) OK\n"
            "[sync] fsync completed cleanly.");
    } else if (strcmp(view_arg, "terminal_sym") == 0) {
        rt.ui.term_sym_mode = 1;
    } else if (view == REC_VIEW_SETTINGS || view == REC_VIEW_SLEEP_PICKER) {
        /* Showcase real dijun bare-metal Recovery layout (honest manual brightness + 4 presets) */
        rec_ui_set_als_available(&rt.ui, 0);
    } else if (view == REC_VIEW_LOG_VIEWER) {
        rec_ui_set_log_content(&rt.ui, 0,
            "=== /sys/fs/pstore/console-ramoops-0 ===\n"
            "[   12.104882] xring-drm e8800000.dpu: CRTC-0 1440x3200@120 atomic modeset OK\n"
            "[   12.318009] cs40l26_input: DVL PWLE + 5.25ms 30Hz CLAB active brake armed\n"
            "[   12.609412] paeoniaos-recovery: running_slot=B next_slot=B zero-GPT-write OK\n");
    } else if (view == REC_VIEW_WIFI || view == REC_VIEW_WIFI_PASS) {
        rec_wifi_snapshot_t ws;
        memset(&ws, 0, sizeof(ws));
        ws.enabled = 1;
        ws.state = REC_WIFI_CONNECTED;
        ws.wireless_hdc_enabled = 1;
        ws.wireless_hdc_active = 1;
        ws.wireless_hdc_port = REC_WIFI_TCP_HDC_PORT;
        ws.pin_allowed = 1;
        snprintf(ws.connected_ssid, sizeof(ws.connected_ssid), "PaeoniaOS-5G");
        snprintf(ws.ip_addr, sizeof(ws.ip_addr), "192.168.1.168");
        snprintf(ws.gateway, sizeof(ws.gateway), "192.168.1.1");
        snprintf(ws.dns_addr, sizeof(ws.dns_addr), "192.168.1.1");
        ws.connected_freq_mhz = 5180;
        ws.connected_rssi_dbm = -46;
        ws.connected_bw_mhz = 160;
        ws.connected_link_mbps = 2882;
        ws.status_code = REC_WSTAT_CONNECTED;
        snprintf(ws.status_msg, sizeof(ws.status_msg), "已连接");
        static const char kShowcaseScan[] =
            "bssid / frequency / signal level / flags / ssid\n"
            "aa:bb:cc:dd:ee:01\t5180\t-46\t[WPA2-PSK+SAE-CCMP][ESS]\tPaeoniaOS-5G\n"
            "aa:bb:cc:dd:ee:02\t6155\t-54\t[WPA2-SAE-CCMP][ESS]\tLab-WiFi7-6G\n"
            "aa:bb:cc:dd:ee:03\t2437\t-64\t[ESS]\tGuest-Open\n"
            "aa:bb:cc:dd:ee:04\t5745\t-71\t[WPA2-PSK-CCMP][ESS]\tStudio-Office\n";
        ws.ap_count = rec_wifi_parse_scan_results(kShowcaseScan, ws.connected_ssid, ws.aps, REC_WIFI_MAX_APS);
        rec_ui_update_wifi(&rt.ui, &ws);
        if (view == REC_VIEW_WIFI_PASS && ws.ap_count >= 2U) {
            rt.ui.wifi_target_ap = ws.aps[1];
            snprintf(rt.ui.wifi_pass_buf, sizeof(rt.ui.wifi_pass_buf), "Pass2026");
            rt.ui.wifi_pass_show = 1;
        }
    }

    if (view != REC_VIEW_HOME) {
        rec_ui_show_view(&rt.ui, view);
    }
    rec_ui_tick(&rt.ui, 32U);

    int exp_rc = xring_drm_export_bmp(&rt.drm, bmp_out);
    xring_fb_stats_t st;
    xring_drm_compute_stats(&rt.drm, rec_ui_current_bg_rgb24(&rt.ui), &st);
    printf("HEADLESS_RENDER view=%s theme=%d bmp=%s rc=%d non_bg=%llu blue=%llu green=%llu red=%llu text=%llu crc32=0x%08x\n",
           view_arg, (int)theme, bmp_out, exp_rc,
           (unsigned long long)st.non_bg_pixels,
           (unsigned long long)st.accent_blue_pixels,
           (unsigned long long)st.ready_green_pixels,
           (unsigned long long)st.danger_red_pixels,
           (unsigned long long)st.contrast_text_pixels,
           st.frame_crc32);

    rec_ui_destroy(&rt.ui);
    xring_drm_destroy(&rt.drm);
    return (exp_rc == 0 && st.non_bg_pixels > 40000ULL && st.contrast_text_pixels > 3000ULL) ? 0 : 5;
}

int main(int argc, char **argv) {
    /* 0. Built-in `/bin/reboot` & `/bin/poweroff` multi-call applets + `--reboot*` flags
     *    (MUST run BEFORE `getpid() != 1` exit check so shell/console commands work!) */
    xring_pwr_cmd_t pwr_cmd = XRING_PWR_CMD_NONE;
    const char *dry_run_root = NULL;
    int pwr_parse_rc = xring_parse_multicall_power_args(argc, argv, &pwr_cmd, &dry_run_root);
    if (pwr_parse_rc != 0) {
        fprintf(stderr, "Usage: reboot [-f] [system|bootloader|recovery|fastboot|fastbootd] | poweroff [-f]\n");
        return 2;
    }
    if (pwr_cmd != XRING_PWR_CMD_NONE) {
        return xring_execute_multicall_power(pwr_cmd, dry_run_root) == 0 ? 0 : 1;
    }

    /* 0b. Built-in `/bin/export-fault-bundle` multi-call applet & `--export-fault-bundle` CLI */
    int exp_handled = 0;
    int exp_rc = xring_parse_and_run_fault_export_cli(argc, argv, &exp_handled);
    if (exp_handled) {
        return exp_rc;
    }

    /* 1. Offline CLI inspection & headless verification modes */
    if (argc >= 2) {
        if (strcmp(argv[1], "--version") == 0) {
            printf("dijun-recovery %s (PaeoniaOS Recovery, 1440x3200@120fps, HDC Sideload, Fastbootd 512MiB, zero-GPT-write)\n",
                   REC_VERSION_STR);
            return 0;
        }
        if (strcmp(argv[1], "--print-f2fs-spec") == 0) {
            char mkfs_cmd[512], mnt_opts[256];
            const char *blk = (argc >= 3) ? argv[2] : "/dev/block/by-name/userdata";
            if (rec_storage_build_f2fs_spec(blk, mkfs_cmd, sizeof(mkfs_cmd),
                                            mnt_opts, sizeof(mnt_opts)) != 0) {
                return 1;
            }
            printf("MKFS_CMD=%s\nMOUNT_OPTS=%s\n", mkfs_cmd, mnt_opts);
            return 0;
        }
        if (strcmp(argv[1], "--verify-dsot") == 0 && argc >= 4) {
            sota_policy_v22_t pol;
            memset(&pol, 0, sizeof(pol));
            if (argc >= 5) {
                pol.active_slot = ota_normalize_target_slot(argv[4]);
                pol.enforce_inactive_slot = (pol.active_slot != OTA_SLOT_INVALID) ? 1 : 0;
            }
            sota_verify_summary_t sum;
            char err[192] = {0};
            int rc = sota_verify_package_v22(argv[2], argv[3], &pol, NULL, NULL,
                                             NULL, NULL, &sum, err, sizeof(err));
            if (rc != 0) {
                fprintf(stderr, "DSOT_VERIFY_FAIL rc=%d err=%s\n", rc, err);
                return 1;
            }
            printf("DSOT_VERIFY_PASS ver=%u mode=%u targets=%u arb=%u slot=%s key_fp=%s cross_key=%d\n",
                   sum.version, sum.pkg_mode, sum.num_targets,
                   sum.anti_rollback_seq, sum.target_slot,
                   sum.signing_key_fp[0] ? sum.signing_key_fp : "-",
                   sum.is_cross_key);
            return 0;
        }
        if (strcmp(argv[1], "--verify-backup-dir") == 0 && argc >= 3) {
            rec_backup_verify_info_t bi;
            char err[192] = {0};
            int rc = rec_storage_verify_backup_dir(argv[2], 1, &bi, err, sizeof(err));
            if (rc != 0) {
                fprintf(stderr, "BACKUP_VERIFY_FAIL rc=%d err=%s\n", rc, err);
                return 1;
            }
            printf("BACKUP_VERIFY_PASS format=%s count=%u mask=0x%03X safe_mask=0x%03X bytes=%llu companion=%d\n",
                   bi.format, bi.part_count, bi.part_mask, bi.restore_safe_mask,
                   (unsigned long long)bi.total_bytes, bi.companion_verified);
            return 0;
        }
        for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "--headless-render-bmp") == 0) {
                return run_headless_render_cli(argc, argv);
            }
        }
    }

    int has_daemon_flag = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--recovery-daemon") == 0) {
            has_daemon_flag = 1;
            break;
        }
    }
    if (getpid() != 1 && !has_daemon_flag) {
        printf("dijun-recovery %s: non-PID1 invocation, exiting cleanly.\n", REC_VERSION_STR);
        return 0;
    }

    /* 2. Real Hardware PID 1 Recovery Bring-Up */
    mount_early_filesystems();
    (void)xring_populate_sysfs_dev_nodes("/sys", "/dev");
    rec_logf("booting PaeoniaOS Recovery %s (PID=%d)", REC_VERSION_STR, (int)getpid());

    rec_runtime_t *rt = (rec_runtime_t *)calloc(1U, sizeof(rec_runtime_t));
    if (!rt) return 1;
    rt->wdt_fd = -1;

    /* Phase 1: Zero-violation topological USB + WDT + UFS + clocks/regulators/SMMU closure */
    uint32_t p1_loaded = 0, p2_loaded = 0;
    (void)xring_load_recovery_module_list("/rec_modules", "modules.order.recovery.phase1",
                                          "/proc/bootconfig", &rt->wdt_fd, &p1_loaded);
    (void)xring_populate_sysfs_dev_nodes("/sys", "/dev");
    xring_pet_watchdog(&rt->wdt_fd, "/dev");
    rec_logf("phase1 core kmod closure loaded (%u modules: USB+WDT+UFS)", p1_loaded);

    int linked_parts = 0;
    for (int i = 0; i < 60; ++i) {
        xring_pet_watchdog(&rt->wdt_fd, "/dev");
        linked_parts = rec_populate_block_by_name("/sys/class/block", "/dev", "/dev/block/by-name");
        if (linked_parts > 0 &&
            access("/dev/block/by-name/misc", R_OK) == 0 &&
            access("/dev/block/by-name/userdata", R_OK) == 0) {
            break;
        }
        struct timespec ts = { 0, 50 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }
    rec_logf("populated %d /dev/block/by-name partition links", linked_parts);

    /* 10B.6 Off-mode OLED Charger UI (`--mode=charger` or safe `/run/dijun_recovery_mode`):
     * Strictly isolated BEFORE USB rescue / HDC / Fastbootd / `/data` probe / wipe! */
    if (rec_charger_detect_mode(argc, argv, REC_CHG_DEFAULT_MODE_FILE) == 1) {
        (void)xring_load_recovery_module_list("/rec_modules", "modules.order.recovery.phase2",
                                              "/proc/bootconfig", &rt->wdt_fd, &p2_loaded);
        /* Bounded readiness settle (<= 500ms) for async DRM/input/power_supply registration */
        for (int wait_i = 0; wait_i < 10; ++wait_i) {
            (void)xring_populate_sysfs_dev_nodes("/sys", "/dev");
            xring_pet_watchdog(&rt->wdt_fd, "/dev");
            int have_drm = has_any_drm_card_node("/dev/dri");
            int have_psy = (access("/sys/class/power_supply/battery/capacity", R_OK) == 0 ||
                            access("/sys/class/power_supply/usb/online", R_OK) == 0);
            if (have_drm && have_psy) break;
            struct timespec ts = { 0, 50 * 1000 * 1000L };
            nanosleep(&ts, NULL);
        }
        rec_logf("entering isolated --mode=charger (p1=%u p2=%u, zero fastbootd/hdc/wifi/data)",
                 p1_loaded, p2_loaded);

        xring_charger_ops_t cops;
        memset(&cops, 0, sizeof(cops));
        cops.sys_root = "/sys";
        cops.backlight_dir = "/sys/class/backlight/panel0-backlight";
        cops.misc_path = "/dev/block/by-name/misc";
        cops.dev_dir = "/dev";
        cops.smooth_fade_steps = 5;
        cops.smooth_fade_step_ms = 25U;
        cops.awake_brightness_pct = 25U;
        cops.lang = REC_LANG_ZH;
        cops.headless = 0;
        cops.wdt_fd_ptr = &rt->wdt_fd;
        cops.log_cb = charger_log_bridge;

        xring_charger_run_result_t cres;
        memset(&cres, 0, sizeof(cres));
        int crc = xring_charger_run_session(NULL, &cops, &cres);
        if (getpid() == 1) {
            /* PID 1 MUST NEVER exit (would trigger Kernel Panic: Attempted to kill init!).
             * Only reboot if misc BCB/DJBC clear was explicitly verified; otherwise safe power-off. */
            rec_logf("charger session exited in PID1 (rc=%d act=%d cleared=%d), enforcing safe power transition",
                     crc, (int)cres.exit_action, cres.misc_cleared);
            sync();
            if (cres.exit_action == REC_CHG_ACT_REBOOT_SYSTEM && cres.misc_cleared == 1) {
                xring_reboot_system();
            } else {
                xring_power_off();
            }
            for (;;) {
                xring_pet_watchdog(&rt->wdt_fd, "/dev");
                struct timespec ts = { 1, 0 };
                nanosleep(&ts, NULL);
            }
        }
        if (rt->wdt_fd >= 0) close(rt->wdt_fd);
        free(rt);
        return (crc == 0) ? 0 : 1;
    }

    char stage1_mode[192] = {0};
    {
        int mfd = open("/run/dijun_recovery_mode", O_RDONLY | O_CLOEXEC);
        if (mfd >= 0) {
            ssize_t r = read(mfd, stage1_mode, sizeof(stage1_mode) - 1U);
            close(mfd);
            if (r > 0) {
                stage1_mode[r] = '\0';
                char *nl = strpbrk(stage1_mode, "\r\n");
                if (nl) *nl = '\0';
            }
        }
    }

    rec_bcb_msg_t bcb;
    rec_bcb_parsed_t bcb_parsed;
    memset(&bcb_parsed, 0, sizeof(bcb_parsed));
    if (rec_bcb_read("/dev/block/by-name/misc", &bcb) == 0) {
        (void)rec_bcb_parse(&bcb, &bcb_parsed);
    }

    djbc_block_t djbc_cmd;
    memset(&djbc_cmd, 0, sizeof(djbc_cmd));
    int have_djbc = (djbc_peek_oneshot("/dev/block/by-name/misc", &djbc_cmd) == 1);

    int auto_wipe = (strcmp(stage1_mode, "wipe_data") == 0) ||
                    (bcb_parsed.action == REC_BCB_ACTION_WIPE_DATA) ||
                    (have_djbc && djbc_cmd.target_mode == DJBC_MODE_WIPE_DATA);

    int auto_ota_consumed = 0;
    int auto_ota_consume_rc = 0;
    if (!auto_wipe && have_djbc) {
        if (djbc_cmd.target_mode == DJBC_MODE_AUTO_OTA) {
            djbc_block_t consumed_cmd;
            memset(&consumed_cmd, 0, sizeof(consumed_cmd));
            auto_ota_consume_rc = djbc_consume_oneshot("/dev/block/by-name/misc", &consumed_cmd);
            if (auto_ota_consume_rc == 1 && consumed_cmd.target_mode == DJBC_MODE_AUTO_OTA) {
                djbc_cmd = consumed_cmd;
                auto_ota_consumed = 1;
            }
            rec_logf("DJBC_MODE_AUTO_OTA one-shot consume rc=%d consumed=%d pkg=%.*s",
                     auto_ota_consume_rc, auto_ota_consumed,
                     (int)sizeof(djbc_cmd.ota_pkg_path), djbc_cmd.ota_pkg_path);
        } else {
            (void)djbc_consume_oneshot("/dev/block/by-name/misc", &djbc_cmd);
        }
    }

    (void)unlink(XRING_PIN_UNLOCK_STAMP);
    if (!auto_wipe) {
        probe_userdata_boot_configs_ro(rt);
    } else {
        rt->data_mounted = 0;
        (void)rec_pin_load_state(NULL, &rt->pin);
    }

    /* t=0s Zero-Wait USB Rescue Console + Full OpenHarmony hdcd (`12d1:5000` ACM+HDC)
     * BEFORE Phase 2 DRM/Touch/Audio/Charging drivers so serial & hdc are ALWAYS alive! */
    xring_usb_ctrl_init(&rt->usb, "/config", "/sys", "/dev", REC_RUNTIME_PIN_CACHE);
    int u_rc = xring_usb_start_rescue_acm(&rt->usb, 1);
    rec_logf("t=0s USB rescue console started (rc=%d, composite_hdc=%d, hdcd_pid=%d, pin_cfg=%d)",
             u_rc, rt->usb.composite_hdc_active, (int)rt->usb.hdcd_pid, rt->pin.configured);

    /* Phase 2: Display DRM + Touch + CS40L26A Haptics + Safe Battery/Charging telemetry */
    (void)xring_load_recovery_module_list("/rec_modules", "modules.order.recovery.phase2",
                                          "/proc/bootconfig", &rt->wdt_fd, &p2_loaded);
    (void)xring_populate_sysfs_dev_nodes("/sys", "/dev");
    xring_pet_watchdog(&rt->wdt_fd, "/dev");
    rec_logf("phase2 peripheral kmod closure loaded (%u modules, total=%u)",
             p2_loaded, p1_loaded + p2_loaded);

    int auto_wipe_stay_in_ui = 0;
    char auto_wipe_ui_msg[224] = {0};
    if (auto_wipe) {
        rec_logf("checking live battery power gate before automatic BCB --user_wipe_data F2FS format");
        char wstatus[224] = {0};
        xring_telemetry_raw_t wipe_raw;
        int wipe_pwr_rc = xring_check_write_power_safe_raw("/sys", "/proc/cmdline",
                                                           "/proc/bootconfig", &wipe_raw);
        if (wipe_pwr_rc != 0) {
            auto_wipe_stay_in_ui = 1;
            if (wipe_pwr_rc == -2) {
                snprintf(auto_wipe_ui_msg, sizeof(auto_wipe_ui_msg),
                         rec_tr(REC_LANG_ZH, REC_STR_MSG_POWER_LOW_BLOCK_FMT),
                         15, wipe_raw.battery_pct);
            } else {
                snprintf(auto_wipe_ui_msg, sizeof(auto_wipe_ui_msg), "%s",
                         rec_tr(REC_LANG_ZH, REC_STR_MSG_POWER_UNKNOWN_BLOCK));
            }
            rec_logf("auto_wipe BLOCKED by live power gate (rc=%d valid=%d pct=%d): %s",
                     wipe_pwr_rc, wipe_raw.battery_valid, wipe_raw.battery_pct, auto_wipe_ui_msg);
        } else if (unmount_mountpoint_strict(REC_DATA_MNT_DIR) != 0) {
            auto_wipe_stay_in_ui = 1;
            snprintf(auto_wipe_ui_msg, sizeof(auto_wipe_ui_msg),
                     "auto_wipe aborted: /data strict unmount failed");
            rec_logf("%s", auto_wipe_ui_msg);
        } else {
            rt->data_mounted = 0;
            int wrc = rec_storage_format_userdata_f2fs("/dev/block/by-name/userdata",
                                                       REC_DATA_MNT_DIR, NULL, NULL,
                                                       1, wstatus, sizeof(wstatus));
            rec_logf("auto_wipe result rc=%d: %s", wrc, wstatus);
            if (wrc == 0) {
                int clr_rc = rec_bcb_clear("/dev/block/by-name/misc");
                int dj_clr_rc = 0;
                if (have_djbc) {
                    djbc_block_t tmp_dj;
                    int cr = djbc_consume_oneshot("/dev/block/by-name/misc", &tmp_dj);
                    if (cr < 0) dj_clr_rc = cr;
                }
                rec_bcb_msg_t ver_bcb;
                rec_bcb_parsed_t ver_parsed;
                memset(&ver_parsed, 0, sizeof(ver_parsed));
                int ver_bcb_ok = (rec_bcb_read("/dev/block/by-name/misc", &ver_bcb) == 0 &&
                                  rec_bcb_parse(&ver_bcb, &ver_parsed) == 0 &&
                                  ver_parsed.action == REC_BCB_ACTION_NONE);
                djbc_block_t ver_dj;
                int ver_dj_ok = (djbc_peek_oneshot("/dev/block/by-name/misc", &ver_dj) == 0);
                if (clr_rc == 0 && dj_clr_rc == 0 && ver_bcb_ok && ver_dj_ok) {
                    rec_logf("auto_wipe BCB+DJBC clear & readback verified; rebooting cleanly");
                    xring_usb_ctrl_shutdown(&rt->usb);
                    sync();
                    xring_reboot_system();
                } else {
                    auto_wipe_stay_in_ui = 1;
                    snprintf(auto_wipe_ui_msg, sizeof(auto_wipe_ui_msg),
                             "%s", rec_tr(REC_LANG_ZH, REC_STR_MSG_WIPE_BCB_CLEAR_FAIL));
                    rec_logf("auto_wipe BCB clear/readback FAILED (clr=%d dj=%d ver_bcb=%d ver_dj=%d): staying in Recovery",
                             clr_rc, dj_clr_rc, ver_bcb_ok, ver_dj_ok);
                }
            } else {
                auto_wipe_stay_in_ui = 1;
                snprintf(auto_wipe_ui_msg, sizeof(auto_wipe_ui_msg), "%s", wstatus);
            }
        }
    }

    /* Bring up `1440x3200 @ 120fps` KMS Display + 240Hz Touch/DT2W + CS40L26A Haptics + OLED UI */
    uint64_t boot_now = monotonic_ms();
    int drm_rc = xring_drm_init(&rt->drm, 0, "/sys/class/backlight/panel0-backlight", boot_now);
    rec_logf("drm_init rc=%d headless=%d fd=%d conn=%u crtc=%u(idx=%u) plane=%u mode=%s@%u "
             "commits_ok=%u fail=%u last_errno=%d fail_stage=%d fail_errno=%d bri=%u",
             drm_rc, rt->drm.headless_mode, rt->drm.drm_fd, rt->drm.conn_id,
             rt->drm.crtc_id, rt->drm.crtc_index, rt->drm.primary_plane_id,
             rt->drm.chosen_mode_name, rt->drm.chosen_vrefresh,
             rt->drm.commit_ok_count, rt->drm.commit_fail_count,
             rt->drm.last_commit_errno, rt->drm.init_fail_stage, rt->drm.init_fail_errno,
             rt->drm.current_brightness);
    (void)xring_drm_poll_als_auto_brightness(
        &rt->drm, "/sys",
        rt->data_mounted ? REC_DIJUN_VENDOR_DIR : REC_RUNTIME_CFG_CACHE);
    xring_input_init(&rt->input, "/dev/input", 1);
    (void)xring_touch_arm_dt2w_wakeup(&rt->input, "/sys", "/dev/xiaomi-touch");

    (void)rec_ui_init(&rt->ui, REC_DEFAULT_TTF_PATH, REC_THEME_OLED_DARK,
                      &rt->pin, ui_present_bridge, ui_haptic_bridge, rt);
    (void)rec_wifi_init(&rt->wifi, /*headless_sim=*/0);
    rec_wifi_set_pin_allowed(&rt->wifi, (!rt->pin.configured || rt->pin.unlocked) ? 1 : 0);
    rt->ui.screen_guard.last_activity_ms = boot_now;
    rt->ui.fm_enforce_mounts = 1;
    rec_ui_set_als_available(&rt->ui, rt->drm.als_valid);
    if (!rt->drm.als_valid) {
        xring_drm_set_auto_brightness(&rt->drm, 0);
    }
    sync_telemetry_to_ui(rt);
    refresh_mount_table_to_ui(rt);
    if (auto_wipe_stay_in_ui && auto_wipe_ui_msg[0]) {
        rec_ui_set_status(&rt->ui, auto_wipe_ui_msg);
    }

    /* Play 120fps PaeoniaOS Recovery R-B1 Option C entrance animation on normal interactive entry */
    int direct_fastbootd = (strcmp(stage1_mode, "fastbootd") == 0 ||
                            bcb_parsed.action == REC_BCB_ACTION_FASTBOOTD ||
                            (have_djbc && djbc_cmd.target_mode == DJBC_MODE_FASTBOOTD));
    if (!direct_fastbootd) {
        run_intro_animation_120fps(rt);
        rec_logf("intro_anim done flips=%u commits_ok=%u commits_fail=%u last_errno=%d bri=%u",
                 rt->drm.flip_count, rt->drm.commit_ok_count, rt->drm.commit_fail_count,
                 rt->drm.last_commit_errno, rt->drm.current_brightness);
    }

    char s1_auto_ota_pkg[REC_AUTO_OTA_MAX_PKG_PATH] = {0};
    int have_s1_auto_ota = (stage1_extract_auto_ota_pkg(stage1_mode, s1_auto_ota_pkg,
                                                        sizeof(s1_auto_ota_pkg)) == 1) ? 1 : 0;
    char ota_pkg[REC_AUTO_OTA_MAX_PKG_PATH] = {0};
    int consumed_flag = 1;
    int consume_err = 0;
    int sel_rc = stage1_select_auto_ota_source(have_s1_auto_ota, s1_auto_ota_pkg,
                                               have_djbc, djbc_cmd.target_mode,
                                               djbc_cmd.ota_pkg_path, sizeof(djbc_cmd.ota_pkg_path),
                                               auto_ota_consumed, auto_ota_consume_rc,
                                               (bcb_parsed.action == REC_BCB_ACTION_UPDATE_PKG) ? 1 : 0,
                                               bcb_parsed.update_pkg_path,
                                               ota_pkg, sizeof(ota_pkg),
                                               &consumed_flag, &consume_err);
    int pending_auto_ota = (sel_rc == 1) ? 1 : 0;

    if (direct_fastbootd) {
        (void)rec_bcb_clear("/dev/block/by-name/misc");
        (void)activate_fastbootd_mode(rt);
    } else if (pending_auto_ota) {
        if (rt->ui.pin_gate_locked) {
            /* P1-1: clear BCB when PIN-locked so device doesn't loop forever into Recovery */
            (void)rec_bcb_clear("/dev/block/by-name/misc");
            rec_logf("AUTO_OTA deferred/aborted: PIN gate locked (BCB cleared), pkg=%s", ota_pkg);
            rec_ui_set_status(&rt->ui, "AUTO_OTA blocked while PIN locked (BCB cleared)");
        } else {
            run_auto_ota_relay(rt, ota_pkg, consumed_flag, consume_err);
        }
    } else if (bcb_parsed.action == REC_BCB_ACTION_RECOVERY_UI) {
        (void)rec_bcb_clear("/dev/block/by-name/misc");
    }

    /* 120fps (`8ms`) Main Event Loop */
    uint64_t last_tick_ms      = monotonic_ms();
    uint64_t last_wdt_ms       = last_tick_ms;
    uint64_t last_tel_ms       = last_tick_ms;
    uint64_t last_als_ms       = last_tick_ms;
    uint64_t last_fb_ui_ms     = 0ULL;
    uint64_t last_hdc_ui_ms    = 0ULL;
    uint64_t last_ui_render_ms = last_tick_ms;

    for (;;) {
        uint64_t now = monotonic_ms();
        uint32_t dt = (now > last_tick_ms) ? (uint32_t)(now - last_tick_ms) : 8U;
        last_tick_ms = now;

        if (now - last_wdt_ms >= 500ULL) {
            xring_pet_watchdog(&rt->wdt_fd, "/dev");
            last_wdt_ms = now;
        }

        if (now - last_als_ms >= 250ULL) {
            if (rt->ui.auto_brightness && rt->ui.screen_guard.state != REC_SCR_BLANKED_LOCKED) {
                if (xring_drm_poll_als_auto_brightness(
                        &rt->drm, "/sys",
                        rt->data_mounted ? REC_DIJUN_VENDOR_DIR : REC_RUNTIME_CFG_CACHE) >= 0) {
                    rt->ui.brightness_pct = rt->drm.brightness_pct;
                }
            }
            last_als_ms = now;
        }

        if (now - last_tel_ms >= 1000ULL) {
            if (rt->pin.configured && rt->pin.unlocked) {
                xring_usb_mark_pin_unlocked();
            }
            rec_wifi_set_pin_allowed(&rt->wifi, (!rt->pin.configured || rt->pin.unlocked) ? 1 : 0);
            sync_telemetry_to_ui(rt);
            last_tel_ms = now;
        }

        rec_wifi_snapshot_t wsnap;
        if (rec_wifi_poll_snapshot(&rt->wifi, &wsnap)) {
            rec_ui_update_wifi(&rt->ui, &wsnap);
        }

        /* Poll evdev touch & physical keys and route through `rec_screen_guard` */
        rt->ui.screen_guard.edge_back_enabled =
            (rt->ui.current_view != REC_VIEW_HOME &&
             !rt->ui.pin_gate_locked &&
             !rt->ui.task_running) ? 1 : 0;
        int had_hw = xring_input_poll_hw(&rt->input);
        int32_t lv_x = rt->input.touch_x;
        int32_t lv_y = rt->input.touch_y;
        int lv_pressed = 0;

        rec_guard_event_t gev = rec_screen_guard_feed_touch(
            &rt->ui.screen_guard, rt->input.touch_x, rt->input.touch_y,
            rt->input.touch_pressed, now, &lv_x, &lv_y, &lv_pressed);

        for (uint32_t k = 0; k < rt->input.key_count; ++k) {
            int pass_key = 0;
            rec_guard_event_t kev = rec_screen_guard_feed_key(
                &rt->ui.screen_guard, rt->input.key_queue[k].code,
                rt->input.key_queue[k].pressed, now, &pass_key);
            if (kev != REC_GUARD_EV_NONE) gev = kev;
            if (pass_key && rt->input.key_queue[k].pressed) {
                if (rt->input.key_queue[k].code == XRING_KEY_VOLUMEUP) rec_ui_focus_step(&rt->ui, -1);
                else if (rt->input.key_queue[k].code == XRING_KEY_VOLUMEDOWN) rec_ui_focus_step(&rt->ui, +1);
                else if (rt->input.key_queue[k].code == XRING_KEY_POWER) rec_ui_activate_focused(&rt->ui);
            }
        }
        rt->input.key_count = 0U;
        rt->input.pending_key_delta = 0;
        rt->input.pending_key_confirm = 0;

        if (gev == REC_GUARD_EV_NONE) {
            gev = rec_screen_guard_tick(&rt->ui.screen_guard, now);
        }

        if (gev == REC_GUARD_EV_BLANKED) {
            /* Pure `#000000` + `BRI=0` + haptics muted + DT2W armed */
            xring_haptics_set_blanked(&rt->input.haptics, 1);
            (void)xring_drm_set_blanked(&rt->drm, 1);
            (void)xring_touch_arm_dt2w_wakeup(&rt->input, "/sys", "/dev/xiaomi-touch");
        } else if (gev == REC_GUARD_EV_WOKE_LOCKED) {
            xring_haptics_set_blanked(&rt->input.haptics, 0);
            rec_ui_sync_lock_overlay(&rt->ui);
            rec_ui_force_full_redraw(&rt->ui);
            (void)xring_drm_set_blanked(&rt->drm, 0);
            rec_ui_tick(&rt->ui, 8U);
            xring_haptics_play_preset(&rt->input, XRING_HAP_TAP_CRISP);
        } else if (gev == REC_GUARD_EV_SLIDE_PROGRESS) {
            rec_ui_sync_lock_overlay(&rt->ui);
        } else if (gev == REC_GUARD_EV_UNLOCKED) {
            xring_haptics_set_blanked(&rt->input.haptics, 0);
            (void)xring_drm_set_blanked(&rt->drm, 0);
            rec_ui_sync_lock_overlay(&rt->ui);
            rec_ui_force_full_redraw(&rt->ui);
            if (rt->pin.configured) {
                (void)unlink(XRING_PIN_UNLOCK_STAMP);
                rec_ui_enforce_pin_gate(&rt->ui, rt->ui.current_view);
                sync_telemetry_to_ui(rt);
            }
            rec_ui_tick(&rt->ui, 8U);
            xring_haptics_play_preset(&rt->input, XRING_HAP_UNLOCK_SUCCESS);
        } else if (gev == REC_GUARD_EV_EDGE_PROGRESS) {
            rec_ui_sync_edge_back_overlay(&rt->ui);
            if (rt->ui.screen_guard.edge_ready_tick_pending) {
                rt->ui.screen_guard.edge_ready_tick_pending = 0;
                xring_haptics_play_preset(&rt->input, XRING_HAP_TAP_CRISP);
            }
        } else if (gev == REC_GUARD_EV_EDGE_BACK) {
            rec_ui_sync_edge_back_overlay(&rt->ui);
            rec_ui_trigger_back(&rt->ui);
        } else if (had_hw && rt->ui.screen_guard.state == REC_SCR_ACTIVE_UNLOCKED) {
            (void)xring_drm_notify_user_activity(&rt->drm, now);
        }

        rec_ui_set_pointer(&rt->ui, lv_x, lv_y, lv_pressed);

        /* Step active USB protocol (`Fastbootd` or `HDC Sideload`) */
        int fb_dl_active = 0;
        if (rt->usb.mode == XRING_USB_MODE_FASTBOOT_FFS && rt->fastbootd_inited) {
            if (xring_usb_step_fastboot_ffs(&rt->usb, &rt->fastbootd)) {
                uint64_t after_fb = monotonic_ms();
                rt->ui.screen_guard.last_activity_ms = after_fb;
                int still_dl = (rt->fastbootd.pending_dl_expect > 0U);
                if (!still_dl || after_fb - last_fb_ui_ms >= 100ULL) {
                    uint64_t mib = (uint64_t)(rt->fastbootd.dl_cap / (1024ULL * 1024ULL));
                    rec_ui_update_fastbootd_info(&rt->ui, mib, rt->fastbootd.flash_ok_count,
                                                 rt->usb.last_fb_summary);
                    last_fb_ui_ms = after_fb;
                }
                if (rt->fastbootd.request_exit_mode == FB_EXIT_REBOOT_SYSTEM) {
                    rt->fastbootd.request_exit_mode = FB_EXIT_NONE;
                    handle_ui_action(rt, REC_ACT_REBOOT_SYSTEM);
                } else if (rt->fastbootd.request_exit_mode == FB_EXIT_REBOOT_BOOTLOADER) {
                    rt->fastbootd.request_exit_mode = FB_EXIT_NONE;
                    handle_ui_action(rt, REC_ACT_REBOOT_BOOTLOADER);
                } else if (rt->fastbootd.request_exit_mode == FB_EXIT_REBOOT_FASTBOOTD) {
                    rt->fastbootd.request_exit_mode = FB_EXIT_NONE;
                    rec_logf("action: fastbootd reboot-fastboot via verified one-shot DJBC");
                    const char *cur_suf = NULL;
                    if (rt->running_slot_state == (int)STAGE1_SLOT_A) cur_suf = "_a";
                    else if (rt->running_slot_state == (int)STAGE1_SLOT_B) cur_suf = "_b";
                    (void)run_ui_power_transition(rt, XRING_PWR_CMD_REBOOT_FASTBOOTD, cur_suf);
                } else if (rt->fastbootd.request_exit_mode == FB_EXIT_REBOOT_RECOVERY) {
                    rt->fastbootd.request_exit_mode = FB_EXIT_NONE;
                    handle_ui_action(rt, REC_ACT_EXIT_FASTBOOTD);
                }
            }
            fb_dl_active = (rt->usb.mode == XRING_USB_MODE_FASTBOOT_FFS &&
                            rt->fastbootd_inited &&
                            rt->fastbootd.pending_dl_expect > 0U);
        } else if (rt->usb.mode == XRING_USB_MODE_HDC_SIDELOAD) {
            if (xring_usb_step_hdc_sideload(&rt->usb, &rt->hdc_sl) > 0) {
                uint64_t after_hdc = monotonic_ms();
                rt->ui.screen_guard.last_activity_ms = after_hdc;
                if (rt->hdc_sl.state == REC_HDC_STREAMING || rt->hdc_sl.state == REC_HDC_CONNECTED) {
                    if (rt->hdc_sl.state != REC_HDC_STREAMING || after_hdc - last_hdc_ui_ms >= 100ULL) {
                        uint32_t spct = (rt->hdc_sl.progress_pct * 70U) / 100U;
                        if (spct == 0U) spct = 2U;
                        rec_ui_update_hdc_state(&rt->ui, 1, spct, rec_tr(rt->ui.lang, REC_STR_HDC_RECV_TITLE), rt->hdc_sl.log_buf);
                        last_hdc_ui_ms = after_hdc;
                    }
                } else if (rt->hdc_sl.state == REC_HDC_COMPLETED) {
                    rec_ui_update_hdc_state(&rt->ui, 1, 78U, rec_tr(rt->ui.lang, REC_STR_HDC_VERIFY_TITLE), rt->hdc_sl.log_buf);
                    rec_ui_tick(&rt->ui, 8U);
                    char ist[224] = {0};
                    int irc = -1;
                    if (check_write_power_safe(rt, ist, sizeof(ist)) != 0) {
                        irc = -20;
                    } else if (!is_running_slot_confirmed(rt)) {
                        snprintf(ist, sizeof(ist), "%s", rec_tr(rt->ui.lang, REC_STR_MSG_SLOT_UNKNOWN_BLOCK));
                        irc = -21;
                    } else {
                        (void)ensure_logical_mapper_ready(rt);
                        const char *pkg_p = rt->hdc_stage_pkg[0] ? rt->hdc_stage_pkg : REC_HDC_STAGE_PKG;
                        const char *zip_d = rt->zip_stage_dir[0] ? rt->zip_stage_dir : REC_ZIP_STAGE_TMP_DIR;
                        irc = rec_storage_install_zip_package(
                            pkg_p, REC_DEFAULT_PUB_DER,
                            rt->ui.hdc_verify_enabled, "/dev/block/by-name",
                            zip_d, ist, sizeof(ist));
                    }
                    rec_hdc_sideload_append_log(&rt->hdc_sl, ist);
                    rec_screen_guard_set_task_inhibit(&rt->ui.screen_guard, 0, monotonic_ms());
                    if (irc == 0) {
                        (void)rec_bcb_clear("/dev/block/by-name/misc");
                        rec_ui_update_hdc_state(&rt->ui, 2, 100U, rec_tr(rt->ui.lang, REC_STR_HDC_DONE_TITLE), rt->hdc_sl.log_buf);
                    } else {
                        rec_ui_update_hdc_state(&rt->ui, 0, 0U, ist, rt->hdc_sl.log_buf);
                    }
                    rt->hdc_sl.state = REC_HDC_IDLE;
                }
            }
        }

        int usb_stream_active = fb_dl_active ||
                                (rt->usb.mode == XRING_USB_MODE_HDC_SIDELOAD &&
                                 rt->hdc_sl.state == REC_HDC_STREAMING);

        uint64_t ui_now = monotonic_ms();
        if (!usb_stream_active || had_hw || gev != REC_GUARD_EV_NONE ||
            (ui_now - last_ui_render_ms >= 100ULL)) {
            uint32_t ui_dt = (ui_now > last_ui_render_ms) ? (uint32_t)(ui_now - last_ui_render_ms) : dt;
            if (ui_dt == 0U) ui_dt = 1U;
            rec_ui_tick(&rt->ui, ui_dt);
            last_ui_render_ms = ui_now;
        }

        rec_ui_action_t act = rec_ui_pop_action(&rt->ui);
        if (act != REC_ACT_NONE) {
            handle_ui_action(rt, act);
        }

        if (!usb_stream_active) {
            struct timespec sleep_ts = { 0, 8 * 1000 * 1000L }; /* 120fps ~8ms cadence */
            nanosleep(&sleep_ts, NULL);
        }
    }
}
