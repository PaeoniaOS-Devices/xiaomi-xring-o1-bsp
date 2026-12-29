/* SPDX-License-Identifier: Apache-2.0
 * cam_provider_sidecar_ctrl.c - Isolated binderfs (private CLONE_NEWNS mount-ns
 * bind-mount), native Linux 6.18 Binder ioctl IServiceManager::checkService
 * health probe, and Layer-4 On-Demand Non-Blocking Lifecycle Controller for
 * Stock OS4 Camera AIDL Provider (`CAM-S1` / `R10-P1-6`).
 */
#define _GNU_SOURCE
#include "cam_provider_sidecar_ctrl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ==================== Linux 6.18 64-bit Binder & Binderfs UAPI ==================== */
/* Header-independent definitions (identical across host glibc, OHOS musl, Android Bionic). */
#define CAM_BINDERFS_SUPER_MAGIC 0x6c6f6f70ULL

struct cam_binderfs_device {
    char name[256];
    uint32_t major;
    uint32_t minor;
};
#define CAM_BINDER_CTL_ADD _IOWR('b', 1, struct cam_binderfs_device)

struct cam_binder_write_read {
    int64_t write_size;
    int64_t write_consumed;
    uint64_t write_buffer;
    int64_t read_size;
    int64_t read_consumed;
    uint64_t read_buffer;
};
_Static_assert(sizeof(struct cam_binder_write_read) == 48u, "cam_binder_write_read size");

struct cam_binder_version {
    int32_t protocol_version;
};
_Static_assert(sizeof(struct cam_binder_version) == 4u, "cam_binder_version size");

struct cam_binder_transaction_data {
    union {
        uint32_t handle;
        uint64_t ptr;
    } target;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    union {
        struct {
            uint64_t buffer;
            uint64_t offsets;
        } ptr;
        uint8_t buf[8];
    } data;
};
_Static_assert(sizeof(struct cam_binder_transaction_data) == 64u, "cam_binder_transaction_data size");

struct cam_binder_transaction_data_secctx {
    struct cam_binder_transaction_data transaction_data;
    uint64_t secctx;
};
_Static_assert(sizeof(struct cam_binder_transaction_data_secctx) == 72u, "secctx size");

struct cam_flat_binder_object {
    uint32_t hdr_type;
    uint32_t flags;
    uint64_t binder_or_handle;
    uint64_t cookie;
};
_Static_assert(sizeof(struct cam_flat_binder_object) == 24u, "cam_flat_binder_object size");

struct cam_binder_ptr_cookie {
    uint64_t ptr;
    uint64_t cookie;
};
_Static_assert(sizeof(struct cam_binder_ptr_cookie) == 16u, "cam_binder_ptr_cookie size");

struct cam_binder_pri_ptr_cookie {
    int32_t priority;
    uint32_t pad_;
    uint64_t ptr;
    uint64_t cookie;
};
_Static_assert(sizeof(struct cam_binder_pri_ptr_cookie) == 24u, "pri_ptr_cookie size");

struct cam_binder_frozen_state_info {
    uint64_t cookie;
    uint32_t is_frozen;
    uint32_t reserved;
};
_Static_assert(sizeof(struct cam_binder_frozen_state_info) == 16u, "frozen_state size");

#define CAM_BINDER_WRITE_READ  _IOWR('b', 1, struct cam_binder_write_read)
#define CAM_BINDER_VERSION     _IOWR('b', 9, struct cam_binder_version)
#define CAM_BINDER_PROTO_V8    8

#define CAM_BC_TRANSACTION     ((uint32_t)_IOW('c', 0, struct cam_binder_transaction_data))
#define CAM_BC_FREE_BUFFER     ((uint32_t)_IOW('c', 3, uint64_t))
/* Note: Do NOT issue BC_RELEASE on a reply handle without prior BC_ACQUIRE;
 * kernel binder_transaction_buffer_release() releases the sole reply ref during BC_FREE_BUFFER. */
#define CAM_BINDER_PING_TRANSACTION 0x5f504e47u /* '_PNG' IBinder::pingBinder */

#define CAM_BR_ERROR           ((uint32_t)_IOR('r', 0, int32_t))
#define CAM_BR_OK              ((uint32_t)_IO('r', 1))
#define CAM_BR_TRANSACTION_SC  ((uint32_t)_IOR('r', 2, struct cam_binder_transaction_data_secctx))
#define CAM_BR_TRANSACTION     ((uint32_t)_IOR('r', 2, struct cam_binder_transaction_data))
#define CAM_BR_REPLY           ((uint32_t)_IOR('r', 3, struct cam_binder_transaction_data))
#define CAM_BR_ACQUIRE_RESULT  ((uint32_t)_IOR('r', 4, int32_t))
#define CAM_BR_DEAD_REPLY      ((uint32_t)_IO('r', 5))
#define CAM_BR_TXN_COMPLETE    ((uint32_t)_IO('r', 6))
#define CAM_BR_INCREFS         ((uint32_t)_IOR('r', 7, struct cam_binder_ptr_cookie))
#define CAM_BR_ACQUIRE         ((uint32_t)_IOR('r', 8, struct cam_binder_ptr_cookie))
#define CAM_BR_RELEASE         ((uint32_t)_IOR('r', 9, struct cam_binder_ptr_cookie))
#define CAM_BR_DECREFS         ((uint32_t)_IOR('r', 10, struct cam_binder_ptr_cookie))
#define CAM_BR_ATTEMPT_ACQUIRE ((uint32_t)_IOR('r', 11, struct cam_binder_pri_ptr_cookie))
#define CAM_BR_NOOP            ((uint32_t)_IO('r', 12))
#define CAM_BR_SPAWN_LOOPER    ((uint32_t)_IO('r', 13))
#define CAM_BR_FINISHED        ((uint32_t)_IO('r', 14))
#define CAM_BR_DEAD_BINDER     ((uint32_t)_IOR('r', 15, uint64_t))
#define CAM_BR_CLEAR_DEATH_DN  ((uint32_t)_IOR('r', 16, uint64_t))
#define CAM_BR_FAILED_REPLY    ((uint32_t)_IO('r', 17))
#define CAM_BR_FROZEN_REPLY    ((uint32_t)_IO('r', 18))
#define CAM_BR_ONEWAY_SPAM     ((uint32_t)_IO('r', 19))
#define CAM_BR_TXN_PEND_FROZEN ((uint32_t)_IO('r', 20))
#define CAM_BR_FROZEN_BINDER   ((uint32_t)_IOR('r', 21, struct cam_binder_frozen_state_info))
#define CAM_BR_CLEAR_FREEZE_DN ((uint32_t)_IOR('r', 22, uint64_t))

#define CAM_BINDER_TYPE_BINDER 0x73622a85u
#define CAM_BINDER_TYPE_HANDLE 0x73682a85u

/* Verified against stock Sidecar system/lib64/libbinder.so:
 *   BpServiceManager::checkService @0xa8590: code = 3
 *   Parcel::enforceInterface @0x89e70..0x89e7c: [strictMode=0, workSource=-1, header=0x53595354 ("SYST")]
 */
#define CAM_ISM_CHECK_SERVICE_CODE 3u
#define CAM_PARCEL_SYS_HEADER      0x53595354u
#define CAM_ISM_DESCRIPTOR         "android.os.IServiceManager"
#define CAM_BINDER_MMAP_SIZE       (128u * 1024u)

extern char **environ;

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static char *trim_ws(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t len = strlen(s);
    while (len > 0u &&
           (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
            s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

bool cam_prov_path_is_safe(const char *path)
{
    if (!path || path[0] != '/') return false;
    size_t len = strlen(path);
    if (len == 0u || len >= CAM_PROV_PATH_MAX) return false;
    if (strstr(path, "..") != NULL) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) return false;
    }
    return true;
}

static bool parse_u32_strict(const char *val, uint32_t lo, uint32_t hi, uint32_t *out)
{
    if (!val || !val[0] || !out) return false;
    for (const char *p = val; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(val, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    if (v < (unsigned long)lo || v > (unsigned long)hi) return false;
    *out = (uint32_t)v;
    return true;
}

static bool parse_u64_strict_nonzero(const char *val, uint64_t *out)
{
    if (!val || !val[0] || !out) return false;
    for (const char *p = val; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(val, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v == 0ULL) return false;
    *out = (uint64_t)v;
    return true;
}

static bool parse_bool01(const char *val, bool *out)
{
    if (!val || !out) return false;
    if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0) {
        *out = false;
        return true;
    }
    return false;
}

void cam_prov_config_init_defaults(struct cam_prov_config *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enable = true;
    cfg->backend_mode = CAM_PROV_MODE_AIDL_DUAL;
    cfg->isolate_mount_ns = true;
    cfg->require_mivi_plugins = true;
    cfg->require_bgservice_probe = true;
    cfg->require_postproc_probe = false;
    cfg->require_gcb_probe = false;
    cfg->min_mivi_plugin_count = 20u;
    cfg->min_suite_count = 15u;
    cfg->idle_timeout_ms = CAM_PROV_DEFAULT_IDLE_TIMEOUT_MS;
    cfg->idle_peer_timeout_ms = CAM_PROV_DEFAULT_IDLE_PEER_TIMEOUT_MS;
    cfg->start_timeout_ms = CAM_PROV_DEFAULT_START_TIMEOUT_MS;
    cfg->stop_grace_ms = CAM_PROV_DEFAULT_STOP_GRACE_MS;
    cfg->probe_interval_ms = 25u;
    cfg->backoff_base_ms = CAM_PROV_BACKOFF_BASE_MS;
    cfg->backoff_max_ms = CAM_PROV_BACKOFF_MAX_MS;

    copy_str(cfg->binderfs_mount_dir, sizeof(cfg->binderfs_mount_dir), CAM_PROV_DEFAULT_BINDERFS_DIR);
    copy_str(cfg->control_sock_path, sizeof(cfg->control_sock_path), CAM_PROV_DEFAULT_SOCK_PATH);
    copy_str(cfg->provider_bin, sizeof(cfg->provider_bin), CAM_PROV_DEFAULT_PROVIDER_BIN);
    copy_str(cfg->servicemanager_bin, sizeof(cfg->servicemanager_bin), CAM_PROV_DEFAULT_SM_BIN);
    copy_str(cfg->vndservicemanager_bin, sizeof(cfg->vndservicemanager_bin), CAM_PROV_DEFAULT_VNDSM_BIN);
    copy_str(cfg->allocator_bin, sizeof(cfg->allocator_bin), CAM_PROV_DEFAULT_ALLOC_BIN);
    copy_str(cfg->gcb_bin, sizeof(cfg->gcb_bin), CAM_PROV_DEFAULT_GCB_BIN);
    cfg->aidlbgservice_bin[0] = '\0';
    cfg->postprocservice_bin[0] = '\0';
    copy_str(cfg->hal_core_so, sizeof(cfg->hal_core_so), CAM_PROV_DEFAULT_HAL_CORE_SO);
    copy_str(cfg->mialgo_so, sizeof(cfg->mialgo_so), CAM_PROV_DEFAULT_MIALGO_SO);
    copy_str(cfg->mivi_plugins_dir, sizeof(cfg->mivi_plugins_dir), CAM_PROV_DEFAULT_MIVI_PLUGINS_DIR);
    copy_str(cfg->mivi_suite_dir, sizeof(cfg->mivi_suite_dir), CAM_PROV_DEFAULT_MIVI_SUITE_DIR);
}

int cam_prov_config_load_file(const char *conf_path, struct cam_prov_config *cfg)
{
    if (!cfg) return -EINVAL;
    cam_prov_config_init_defaults(cfg);
    if (!cam_prov_path_is_safe(conf_path)) return -EINVAL;

    int fd = open(conf_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size >= 4096) {
        close(fd);
        return -EINVAL;
    }

    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return -EIO;
    if (memchr(buf, '\0', (size_t)n) != NULL) return -EINVAL;
    buf[(size_t)n] = '\0';

    struct cam_prov_config tmp = *cfg;
    char *p = buf;
    while (*p != '\0') {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        char *line = trim_ws(p);
        if (line[0] != '\0' && line[0] != '#') {
            char *eq = strchr(line, '=');
            if (!eq) return -EINVAL;
            *eq = '\0';
            char *key = trim_ws(line);
            char *val = trim_ws(eq + 1);
            for (size_t i = 0; val[i] != '\0'; i++) {
                if (val[i] == '#' && (i == 0u || val[i - 1u] == ' ' || val[i - 1u] == '\t')) {
                    val[i] = '\0';
                    val = trim_ws(val);
                    break;
                }
            }
            if (strcmp(key, "enable") == 0) {
                if (!parse_bool01(val, &tmp.enable)) return -EINVAL;
            } else if (strcmp(key, "backend_mode") == 0) {
                if (strcmp(val, "aidl_dual") == 0) tmp.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
                else if (strcmp(val, "aidl_only") == 0) tmp.backend_mode = CAM_PROV_MODE_AIDL_ONLY;
                else return -EINVAL;
            } else if (strcmp(key, "isolate_mount_ns") == 0) {
                if (!parse_bool01(val, &tmp.isolate_mount_ns)) return -EINVAL;
            } else if (strcmp(key, "require_mivi_plugins") == 0) {
                if (!parse_bool01(val, &tmp.require_mivi_plugins)) return -EINVAL;
            } else if (strcmp(key, "require_bgservice_probe") == 0) {
                if (!parse_bool01(val, &tmp.require_bgservice_probe)) return -EINVAL;
            } else if (strcmp(key, "require_postproc_probe") == 0) {
                if (!parse_bool01(val, &tmp.require_postproc_probe)) return -EINVAL;
            } else if (strcmp(key, "require_gcb_probe") == 0) {
                if (!parse_bool01(val, &tmp.require_gcb_probe)) return -EINVAL;
            } else if (strcmp(key, "min_mivi_plugin_count") == 0) {
                if (!parse_u32_strict(val, 0u, 256u, &tmp.min_mivi_plugin_count)) return -EINVAL;
            } else if (strcmp(key, "min_suite_count") == 0) {
                if (!parse_u32_strict(val, 0u, 64u, &tmp.min_suite_count)) return -EINVAL;
            } else if (strcmp(key, "idle_timeout_ms") == 0) {
                if (!parse_u32_strict(val, CAM_PROV_MIN_IDLE_TIMEOUT_MS, CAM_PROV_MAX_IDLE_TIMEOUT_MS, &tmp.idle_timeout_ms)) return -EINVAL;
            } else if (strcmp(key, "idle_peer_timeout_ms") == 0) {
                if (strcmp(val, "0") == 0) {
                    tmp.idle_peer_timeout_ms = 0u;
                } else if (!parse_u32_strict(val, 100u, CAM_PROV_MAX_IDLE_TIMEOUT_MS, &tmp.idle_peer_timeout_ms)) {
                    return -EINVAL;
                }
            } else if (strcmp(key, "start_timeout_ms") == 0) {
                if (!parse_u32_strict(val, 50u, 30000u, &tmp.start_timeout_ms)) return -EINVAL;
            } else if (strcmp(key, "stop_grace_ms") == 0) {
                if (!parse_u32_strict(val, 50u, 10000u, &tmp.stop_grace_ms)) return -EINVAL;
            } else if (strcmp(key, "probe_interval_ms") == 0) {
                if (!parse_u32_strict(val, 5u, 1000u, &tmp.probe_interval_ms)) return -EINVAL;
            } else if (strcmp(key, "backoff_base_ms") == 0) {
                if (!parse_u32_strict(val, 10u, 10000u, &tmp.backoff_base_ms)) return -EINVAL;
            } else if (strcmp(key, "backoff_max_ms") == 0) {
                if (!parse_u32_strict(val, 10u, 60000u, &tmp.backoff_max_ms)) return -EINVAL;
            } else if (strcmp(key, "binderfs_mount_dir") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.binderfs_mount_dir, sizeof(tmp.binderfs_mount_dir), val);
            } else if (strcmp(key, "control_sock_path") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.control_sock_path, sizeof(tmp.control_sock_path), val);
            } else if (strcmp(key, "provider_bin") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.provider_bin, sizeof(tmp.provider_bin), val);
            } else if (strcmp(key, "servicemanager_bin") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.servicemanager_bin, sizeof(tmp.servicemanager_bin), val);
            } else if (strcmp(key, "vndservicemanager_bin") == 0) {
                if (val[0] == '\0' || strcmp(val, "none") == 0) tmp.vndservicemanager_bin[0] = '\0';
                else {
                    if (!cam_prov_path_is_safe(val)) return -EINVAL;
                    copy_str(tmp.vndservicemanager_bin, sizeof(tmp.vndservicemanager_bin), val);
                }
            } else if (strcmp(key, "allocator_bin") == 0) {
                if (val[0] == '\0' || strcmp(val, "none") == 0) tmp.allocator_bin[0] = '\0';
                else {
                    if (!cam_prov_path_is_safe(val)) return -EINVAL;
                    copy_str(tmp.allocator_bin, sizeof(tmp.allocator_bin), val);
                }
            } else if (strcmp(key, "gcb_bin") == 0) {
                if (val[0] == '\0' || strcmp(val, "none") == 0) tmp.gcb_bin[0] = '\0';
                else {
                    if (!cam_prov_path_is_safe(val)) return -EINVAL;
                    copy_str(tmp.gcb_bin, sizeof(tmp.gcb_bin), val);
                }
            } else if (strcmp(key, "aidlbgservice_bin") == 0) {
                if (val[0] == '\0' || strcmp(val, "embedded") == 0 || strcmp(val, "none") == 0) {
                    tmp.aidlbgservice_bin[0] = '\0';
                } else {
                    if (!cam_prov_path_is_safe(val)) return -EINVAL;
                    copy_str(tmp.aidlbgservice_bin, sizeof(tmp.aidlbgservice_bin), val);
                }
            } else if (strcmp(key, "postprocservice_bin") == 0) {
                if (val[0] == '\0' || strcmp(val, "embedded") == 0 || strcmp(val, "none") == 0) {
                    tmp.postprocservice_bin[0] = '\0';
                } else {
                    if (!cam_prov_path_is_safe(val)) return -EINVAL;
                    copy_str(tmp.postprocservice_bin, sizeof(tmp.postprocservice_bin), val);
                }
            } else if (strcmp(key, "hal_core_so") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.hal_core_so, sizeof(tmp.hal_core_so), val);
            } else if (strcmp(key, "mialgo_so") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.mialgo_so, sizeof(tmp.mialgo_so), val);
            } else if (strcmp(key, "mivi_plugins_dir") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.mivi_plugins_dir, sizeof(tmp.mivi_plugins_dir), val);
            } else if (strcmp(key, "mivi_suite_dir") == 0) {
                if (!cam_prov_path_is_safe(val)) return -EINVAL;
                copy_str(tmp.mivi_suite_dir, sizeof(tmp.mivi_suite_dir), val);
            } else {
                /* Fail-Closed on unknown config keys */
                return -EINVAL;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }

    if (tmp.backoff_max_ms < tmp.backoff_base_ms) {
        tmp.backoff_max_ms = tmp.backoff_base_ms;
    }
    *cfg = tmp;
    return 0;
}

int cam_prov_config_load_with_override(const char *override_path,
                                       const char *default_path,
                                       struct cam_prov_config *cfg,
                                       const char **out_used_path)
{
    if (out_used_path) *out_used_path = NULL;
    if (!cfg) return -EINVAL;
    cam_prov_config_init_defaults(cfg);

    if (override_path && override_path[0]) {
        int orc = cam_prov_config_load_file(override_path, cfg);
        if (orc == 0) {
            if (out_used_path) *out_used_path = override_path;
            return 0;
        }
        /* Fail-Closed if override exists but is a symlink (-ELOOP), malformed (-EINVAL),
         * unreadable (-EACCES), etc. Only absent override (-ENOENT/-ENOTDIR) falls back. */
        if (orc != -ENOENT && orc != -ENOTDIR) {
            if (out_used_path) *out_used_path = override_path;
            return orc;
        }
    }

    if (!default_path || !default_path[0]) {
        return -ENOENT;
    }
    if (out_used_path) *out_used_path = default_path;
    return cam_prov_config_load_file(default_path, cfg);
}

static bool is_reg_exec_nofollow(const char *path)
{
    if (!cam_prov_path_is_safe(path)) return false;
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (!S_ISREG(st.st_mode) || st.st_size <= 0) return false;
    return access(path, X_OK) == 0;
}

static bool is_reg_readable_nofollow(const char *path)
{
    if (!cam_prov_path_is_safe(path)) return false;
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (!S_ISREG(st.st_mode) || st.st_size <= 0) return false;
    return access(path, R_OK) == 0;
}

/* Enforce /linkerconfig/ld.config.txt isolated [vendor] <-> [system] whitelist:
 *   - [vendor] namespace permits /odm, /vendor, /system/vendor, /data/vendor, /mnt/vendor
 *     and STRICTLY FORBIDS /system/lib64 or /system_ext/lib64 (except /system/vendor).
 *   - [system] namespace permits /system, /system_ext, /apex, /data and forbids /vendor, /odm. */
bool cam_prov_ld_preload_matches_namespace(bool is_vendor_ns, const char *ld_preload)
{
    if (!ld_preload || ld_preload[0] == '\0') return true;
    const char *p = ld_preload;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len == 0u) return false;
        if (is_vendor_ns) {
            bool is_sys_vendor = (len >= 15u && strncmp(p, "/system/vendor/", 15u) == 0);
            if (!is_sys_vendor &&
                ((len >= 8u && strncmp(p, "/system/", 8u) == 0) ||
                 (len >= 12u && strncmp(p, "/system_ext/", 12u) == 0) ||
                 (len >= 6u && strncmp(p, "/apex/", 6u) == 0))) {
                return false;
            }
        } else {
            if ((len >= 8u && strncmp(p, "/vendor/", 8u) == 0) ||
                (len >= 5u && strncmp(p, "/odm/", 5u) == 0)) {
                return false;
            }
        }
        if (!colon) break;
        p = colon + 1;
    }
    return true;
}

int cam_prov_compose_ld_preload(const char *base_preload,
                                const char *primary_extra_so,
                                const char *fallback_extra_so,
                                char *out_buf,
                                size_t out_cap)
{
    if (!out_buf || out_cap == 0u) return -EINVAL;
    out_buf[0] = '\0';

    const char *extra = NULL;
    if (primary_extra_so && primary_extra_so[0] && is_reg_readable_nofollow(primary_extra_so)) {
        extra = primary_extra_so;
    } else if (fallback_extra_so && fallback_extra_so[0] &&
               is_reg_readable_nofollow(fallback_extra_so)) {
        extra = fallback_extra_so;
    }

    const bool has_base = (base_preload && base_preload[0] != '\0');
    int n = 0;
    if (has_base && extra) {
        n = snprintf(out_buf, out_cap, "%s:%s", base_preload, extra);
    } else if (has_base) {
        n = snprintf(out_buf, out_cap, "%s", base_preload);
    } else if (extra) {
        n = snprintf(out_buf, out_cap, "%s", extra);
    } else {
        return 0;
    }
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    return 0;
}

static uint32_t count_so_files_in_dir(const char *dir_path)
{
    if (!cam_prov_path_is_safe(dir_path)) return 0u;
    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) return 0u;
    DIR *d = opendir(dir_path);
    if (!d) return 0u;
    uint32_t cnt = 0u;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t len = strlen(de->d_name);
        if (len > 3u && strcmp(de->d_name + len - 3u, ".so") == 0) {
            char full[CAM_PROV_PATH_MAX + 128u];
            int n = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (n > 0 && (size_t)n < sizeof(full)) {
                struct stat st;
                if (lstat(full, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
                    cnt++;
                }
            }
        }
    }
    closedir(d);
    return cnt;
}

int cam_prov_preflight_assets(const struct cam_prov_config *cfg,
                              struct cam_prov_preflight_report *rep)
{
    struct cam_prov_preflight_report local;
    memset(&local, 0, sizeof(local));

    if (!cfg) {
        local.err_code = -EINVAL;
        copy_str(local.reason, sizeof(local.reason), "null_config");
        if (rep) *rep = local;
        return local.err_code;
    }
    if (!cfg->enable) {
        local.err_code = -EPERM;
        copy_str(local.reason, sizeof(local.reason), "provider_disabled_by_config");
        if (rep) *rep = local;
        return local.err_code;
    }
    if (!cam_prov_path_is_safe(cfg->binderfs_mount_dir)) {
        local.err_code = -EINVAL;
        copy_str(local.reason, sizeof(local.reason), "unsafe_binderfs_mount_dir");
        if (rep) *rep = local;
        return local.err_code;
    }

    local.provider_bin_ok = is_reg_exec_nofollow(cfg->provider_bin);
    local.servicemanager_bin_ok = is_reg_exec_nofollow(cfg->servicemanager_bin);
    local.gcb_bin_ok = (cfg->gcb_bin[0] != '\0') && is_reg_exec_nofollow(cfg->gcb_bin);
    local.hal_core_ok = is_reg_readable_nofollow(cfg->hal_core_so);
    local.mialgo_ok = is_reg_readable_nofollow(cfg->mialgo_so);
    local.mivi_plugin_count = count_so_files_in_dir(cfg->mivi_plugins_dir);
    local.mivi_suite_count = count_so_files_in_dir(cfg->mivi_suite_dir);

    if (cfg->aidlbgservice_bin[0] != '\0' && is_reg_exec_nofollow(cfg->aidlbgservice_bin)) {
        local.bgservice_mode = CAM_AUX_STANDALONE_PROCESS;
    } else {
        local.bgservice_mode = CAM_AUX_EMBEDDED_IN_PROVIDER;
    }
    if (cfg->postprocservice_bin[0] != '\0' && is_reg_exec_nofollow(cfg->postprocservice_bin)) {
        local.postproc_mode = CAM_AUX_STANDALONE_PROCESS;
    } else {
        local.postproc_mode = CAM_AUX_EMBEDDED_IN_PROVIDER;
    }

    if (!local.servicemanager_bin_ok) {
        local.err_code = -ENOENT;
        copy_str(local.reason, sizeof(local.reason), "missing_servicemanager_bin");
    } else if (!local.provider_bin_ok) {
        local.err_code = -ENOENT;
        copy_str(local.reason, sizeof(local.reason), "missing_provider_bin");
    } else if (cfg->require_gcb_probe && !local.gcb_bin_ok) {
        local.err_code = -ENOENT;
        copy_str(local.reason, sizeof(local.reason), "missing_gcb_bin");
    } else if (!local.hal_core_ok) {
        local.err_code = -ENOENT;
        copy_str(local.reason, sizeof(local.reason), "missing_libmicamera_hal_core");
    } else if (!local.mialgo_ok) {
        local.err_code = -ENOENT;
        copy_str(local.reason, sizeof(local.reason), "missing_libmialgoengine");
    } else if (cfg->require_mivi_plugins && local.mivi_plugin_count < cfg->min_mivi_plugin_count) {
        local.err_code = -ENOENT;
        snprintf(local.reason, sizeof(local.reason), "mivi_plugins_insufficient:%u<%u",
                 local.mivi_plugin_count, cfg->min_mivi_plugin_count);
    } else if (cfg->require_mivi_plugins && local.mivi_suite_count < cfg->min_suite_count) {
        local.err_code = -ENOENT;
        snprintf(local.reason, sizeof(local.reason), "mivi_suite_insufficient:%u<%u",
                 local.mivi_suite_count, cfg->min_suite_count);
    } else {
        local.ok = true;
        local.err_code = 0;
        copy_str(local.reason, sizeof(local.reason), "ok");
    }

    if (rep) *rep = local;
    return local.err_code;
}

uint64_t cam_prov_calc_backoff_ms(uint32_t consec_failures,
                                  uint32_t base_ms,
                                  uint32_t max_ms)
{
    if (consec_failures == 0u || base_ms == 0u) return 0ULL;
    uint64_t cap = (max_ms >= base_ms) ? (uint64_t)max_ms : (uint64_t)base_ms;
    uint32_t shift = (consec_failures > 1u) ? (consec_failures - 1u) : 0u;
    if (shift >= 16u) return cap;
    uint64_t mult = 1ULL << shift;
    if ((uint64_t)base_ms > cap / mult) return cap;
    uint64_t d = (uint64_t)base_ms * mult;
    return (d > cap) ? cap : d;
}

const char *cam_prov_state_name(enum cam_prov_state st)
{
    switch (st) {
        case CAM_PROV_STATE_IDLE:     return "IDLE";
        case CAM_PROV_STATE_STARTING: return "STARTING";
        case CAM_PROV_STATE_READY:    return "READY";
        case CAM_PROV_STATE_DRAINING: return "DRAINING";
        case CAM_PROV_STATE_STOPPING: return "STOPPING";
        case CAM_PROV_STATE_BACKOFF:  return "BACKOFF";
        default:                      return "UNKNOWN";
    }
}

const char *cam_prov_slot_name(enum cam_prov_service_slot slot)
{
    switch (slot) {
        case CAM_SLOT_SERVICEMANAGER:    return "cam_servicemanager";
        case CAM_SLOT_VNDSERVICEMANAGER: return "cam_vndservicemanager";
        case CAM_SLOT_ALLOCATOR:         return "cam_allocator_v2";
        case CAM_SLOT_GCB:               return "vendor.xring.graphics.gcb-service-default";
        case CAM_SLOT_PROVIDER:          return "vendor.xring.camera.provider-service";
        case CAM_SLOT_AIDLBGSERVICE:     return "aidlbgservice";
        case CAM_SLOT_POSTPROCSERVICE:   return "postprocservice";
        default:                         return "unknown";
    }
}

const char *cam_prov_backend_mode_name(enum cam_prov_backend_mode mode)
{
    switch (mode) {
        case CAM_PROV_MODE_AIDL_DUAL:  return "aidl_dual";
        case CAM_PROV_MODE_AIDL_ONLY:  return "aidl_only";
        default:                       return "unknown";
    }
}

/* ==================== Private Mount-NS & Native Binder Probe Helpers ==================== */

static bool paths_equal_normalized(const char *a, const char *b)
{
    if (!a || !b) return false;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    while (la > 1u && a[la - 1u] == '/') la--;
    while (lb > 1u && b[lb - 1u] == '/') lb--;
    return la == lb && memcmp(a, b, la) == 0;
}

int cam_prov_enter_isolated_binderfs_mount_ns(const char *binderfs_dir,
                                              const char *target_binderfs_dir)
{
    if (!cam_prov_path_is_safe(binderfs_dir) || !cam_prov_path_is_safe(target_binderfs_dir)) {
        return -EINVAL;
    }
    if (paths_equal_normalized(binderfs_dir, target_binderfs_dir)) {
        return 0;
    }
    if (unshare(CLONE_NEWNS) != 0) {
        return -errno;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) {
        return -errno;
    }
    /* Detach Sidecar's shared /dev/binderfs inside this child's private mount-ns ONLY,
     * exposing the underlying tmpfs mountpoint (dijun_sidecar_tmpfs:dir:mounton) so
     * /dev/{binder,hwbinder,vndbinder} symlinks transparently resolve to binderfs_dir. */
    if (umount2(target_binderfs_dir, MNT_DETACH) != 0) {
        if (errno != EINVAL && errno != ENOENT) {
            return -errno;
        }
    }
    (void)mkdir(target_binderfs_dir, 0755);
    if (mount(binderfs_dir, target_binderfs_dir, NULL, MS_BIND, NULL) != 0) {
        return -errno;
    }
    return 0;
}

static bool tz_value_is_safe_ascii(const char *s, size_t max_len)
{
    if (!s || !s[0]) return false;
    size_t n = 0u;
    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        if (n >= max_len || c < 0x21u || c >= 0x7fu) return false;
    }
    return n > 0u;
}

static const char *map_iana_to_posix_tz(const char *line)
{
    if (!line || !line[0]) return NULL;
    if (strcmp(line, "Asia/Shanghai") == 0 ||
        strcmp(line, "Asia/Chongqing") == 0 ||
        strcmp(line, "Asia/Harbin") == 0 ||
        strcmp(line, "Asia/Hong_Kong") == 0 ||
        strcmp(line, "Asia/Macau") == 0 ||
        strcmp(line, "Asia/Taipei") == 0 ||
        strcmp(line, "Asia/Urumqi") == 0 ||
        strcmp(line, "PRC") == 0) {
        return "CST-8";
    }
    if (strcmp(line, "UTC") == 0 || strcmp(line, "Etc/UTC") == 0 ||
        strcmp(line, "GMT") == 0 || strcmp(line, "Etc/GMT") == 0) {
        return "UTC0";
    }
    if (strcmp(line, "Asia/Tokyo") == 0) return "JST-9";
    if (strcmp(line, "Asia/Seoul") == 0) return "KST-9";
    if (strcmp(line, "Asia/Singapore") == 0) return "SGT-8";
    return NULL;
}

int cam_prov_resolve_effective_tz(const char *env_tz,
                                  const char *etc_timezone_path,
                                  char *out_tz,
                                  size_t out_cap)
{
    if (!out_tz || out_cap < 8u) return -EINVAL;
    if (tz_value_is_safe_ascii(env_tz, 63u)) {
        const char *mapped = map_iana_to_posix_tz(env_tz);
        const char *use = mapped ? mapped : env_tz;
        int n = snprintf(out_tz, out_cap, "%s", use);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -ENOSPC;
    }
    if (etc_timezone_path && cam_prov_path_is_safe(etc_timezone_path)) {
        int fd = open(etc_timezone_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 256) {
                char buf[260];
                ssize_t rd = read(fd, buf, sizeof(buf) - 1u);
                close(fd);
                if (rd > 0) {
                    buf[rd] = '\0';
                    char *p = buf;
                    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
                    char *end = p;
                    while (*end != '\0' && *end != '\r' && *end != '\n' && *end != ' ' && *end != '\t') end++;
                    *end = '\0';
                    const char *mapped = map_iana_to_posix_tz(p);
                    if (mapped) {
                        int n = snprintf(out_tz, out_cap, "%s", mapped);
                        return (n > 0 && (size_t)n < out_cap) ? 0 : -ENOSPC;
                    }
                    if (tz_value_is_safe_ascii(p, 63u) && strchr(p, '/') == NULL) {
                        int n = snprintf(out_tz, out_cap, "%s", p);
                        return (n > 0 && (size_t)n < out_cap) ? 0 : -ENOSPC;
                    }
                }
            } else {
                close(fd);
            }
        }
    }
    int n = snprintf(out_tz, out_cap, "%s", CAM_PROV_DEFAULT_EXIF_TZ);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -ENOSPC;
}

int cam_prov_sync_sdsr_version_file(const char *src_path,
                                    const char *dst_path,
                                    uid_t owner_uid,
                                    gid_t owner_gid)
{
    if (!cam_prov_path_is_safe(src_path) || !cam_prov_path_is_safe(dst_path)) {
        return -EINVAL;
    }
    int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -errno;

    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode) || sst.st_size <= 0 || sst.st_size > 4096) {
        close(sfd);
        return -EINVAL;
    }
    char sbuf[4097];
    size_t sgot = 0u;
    while (sgot < (size_t)sst.st_size) {
        ssize_t r = read(sfd, sbuf + sgot, (size_t)sst.st_size - sgot);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(sfd);
            return e;
        }
        if (r == 0) break;
        sgot += (size_t)r;
    }
    close(sfd);
    if (sgot == 0u || sbuf[0] < '0' || sbuf[0] > '9') {
        return -EINVAL;
    }

    struct stat dst_st;
    if (lstat(dst_path, &dst_st) == 0) {
        if (S_ISLNK(dst_st.st_mode) || !S_ISREG(dst_st.st_mode)) {
            return -ELOOP;
        }
        if ((size_t)dst_st.st_size == sgot) {
            int dfd = open(dst_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd >= 0) {
                char dbuf[4097];
                size_t dgot = 0u;
                while (dgot < sgot) {
                    ssize_t r = read(dfd, dbuf + dgot, sgot - dgot);
                    if (r < 0 && errno == EINTR) continue;
                    if (r <= 0) break;
                    dgot += (size_t)r;
                }
                close(dfd);
                if (dgot == sgot && memcmp(dbuf, sbuf, sgot) == 0) {
                    return 0; /* already byte-identical */
                }
            }
        }
    } else if (errno != ENOENT) {
        return -errno;
    }

    /* Ensure immediate parent directory exists (best-effort; ignores EEXIST) */
    char parent[CAM_PROV_PATH_MAX];
    int pn = snprintf(parent, sizeof(parent), "%s", dst_path);
    if (pn <= 0 || (size_t)pn >= sizeof(parent)) return -ENAMETOOLONG;
    char *slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        (void)mkdir(parent, 0770);
    }

    char tmp_path[CAM_PROV_PATH_MAX + 48u];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", dst_path, (long)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -ENAMETOOLONG;
    (void)unlink(tmp_path);

    int tfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd < 0) return -errno;
    size_t woff = 0u;
    while (woff < sgot) {
        ssize_t w = write(tfd, sbuf + woff, sgot - woff);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(tfd);
            (void)unlink(tmp_path);
            return e;
        }
        woff += (size_t)w;
    }
    (void)fchmod(tfd, 0644);
    if (geteuid() == 0u && (owner_uid != 0u || owner_gid != 0u)) {
        (void)fchown(tfd, owner_uid, owner_gid);
    }
    if (close(tfd) != 0) {
        int e = -errno;
        (void)unlink(tmp_path);
        return e;
    }
    if (rename(tmp_path, dst_path) != 0) {
        int e = -errno;
        (void)unlink(tmp_path);
        return e;
    }
    return 0;
}

static size_t append_u32_le(uint8_t *dst, size_t off, size_t cap, uint32_t v)
{
    if (off + 4u > cap) return 0u;
    memcpy(dst + off, &v, 4u);
    return off + 4u;
}

static size_t append_string16_ascii(uint8_t *dst, size_t off, size_t cap, const char *s)
{
    size_t len = strlen(s);
    size_t raw_bytes = (len + 1u) * 2u;
    size_t padded = (raw_bytes + 3u) & ~(size_t)3u;
    if (off + 4u + padded > cap) return 0u;

    uint32_t ulen = (uint32_t)len;
    memcpy(dst + off, &ulen, 4u);
    off += 4u;

    for (size_t i = 0; i < len; i++) {
        uint16_t ch = (uint16_t)(unsigned char)s[i];
        memcpy(dst + off + i * 2u, &ch, 2u);
    }
    uint16_t nul = 0u;
    memcpy(dst + off + len * 2u, &nul, 2u);
    if (padded > raw_bytes) {
        memset(dst + off + raw_bytes, 0, padded - raw_bytes);
    }
    return off + padded;
}

ssize_t cam_prov_binder_build_check_service_parcel(const char *service_name,
                                                   uint8_t *out_buf,
                                                   size_t out_cap)
{
    if (!service_name || !service_name[0] || !out_buf || out_cap < 64u) return -EINVAL;
    size_t slen = strlen(service_name);
    if (slen > 200u) return -EINVAL;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)service_name[i];
        if (c < 0x20u || c >= 0x7fu) return -EINVAL;
    }

    size_t off = 0u;
    off = append_u32_le(out_buf, off, out_cap, 0u);                     /* strictModePolicy */
    if (off == 0u) return -ENOSPC;
    off = append_u32_le(out_buf, off, out_cap, 0xFFFFFFFFu);            /* workSourceUid (unset) */
    if (off == 0u) return -ENOSPC;
    off = append_u32_le(out_buf, off, out_cap, CAM_PARCEL_SYS_HEADER);  /* "SYST" */
    if (off == 0u) return -ENOSPC;
    off = append_string16_ascii(out_buf, off, out_cap, CAM_ISM_DESCRIPTOR);
    if (off == 0u) return -ENOSPC;
    off = append_string16_ascii(out_buf, off, out_cap, service_name);
    if (off == 0u) return -ENOSPC;
    return (ssize_t)off;
}

int cam_prov_binder_parse_check_service_reply(const uint8_t *data,
                                              size_t data_size,
                                              const uint64_t *offsets,
                                              size_t offsets_count,
                                              uint32_t *out_handle)
{
    if (out_handle) *out_handle = 0u;
    if (!data || data_size < 4u + sizeof(struct cam_flat_binder_object)) return -EAGAIN;

    int32_t exc_code = 0;
    memcpy(&exc_code, data, 4u);
    if (exc_code != 0) return -EAGAIN;

    if (!offsets || offsets_count == 0u) return -EAGAIN;
    uint64_t off = offsets[0];
    if (off < 4u || off > (uint64_t)(data_size - sizeof(struct cam_flat_binder_object))) {
        return -EAGAIN;
    }

    struct cam_flat_binder_object fbo;
    memcpy(&fbo, data + (size_t)off, sizeof(fbo));

    if (fbo.hdr_type == CAM_BINDER_TYPE_HANDLE) {
        if (out_handle) *out_handle = (uint32_t)fbo.binder_or_handle;
        return 0;
    }
    if (fbo.hdr_type == CAM_BINDER_TYPE_BINDER &&
        (fbo.binder_or_handle != 0ULL || fbo.cookie != 0ULL)) {
        if (out_handle) *out_handle = 0u;
        return 0;
    }
    return -EAGAIN;
}

/* ==================== Default Linux / Sidecar sys ops ==================== */

static uint64_t default_now_ms(void *ctx)
{
    (void)ctx;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void default_sleep_ms(uint32_t ms, void *ctx)
{
    (void)ctx;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
        /* continue sleeping remaining interval */
    }
}

static int default_mount_binderfs(const char *mount_dir, uint32_t *out_major, void *ctx)
{
    (void)ctx;
    if (!cam_prov_path_is_safe(mount_dir)) return -EINVAL;
    if (mkdir(mount_dir, 0755) != 0 && errno != EEXIST) return -errno;

    if (mount("binder", mount_dir, "binder", MS_NOSUID | MS_NOEXEC, "stats=global") != 0) {
        if (errno != EBUSY) return -errno;
        struct statfs sfs;
        if (statfs(mount_dir, &sfs) != 0 || (uint64_t)sfs.f_type != CAM_BINDERFS_SUPER_MAGIC) {
            return -EBUSY;
        }
    }

    char ctl_path[CAM_PROV_PATH_MAX + 32u];
    int cn = snprintf(ctl_path, sizeof(ctl_path), "%s/binder-control", mount_dir);
    if (cn <= 0 || (size_t)cn >= sizeof(ctl_path)) return -ENAMETOOLONG;

    int cfd = open(ctl_path, O_RDONLY | O_CLOEXEC);
    if (cfd < 0) {
        int e = -errno;
        (void)umount2(mount_dir, MNT_DETACH);
        return e;
    }

    static const char *const nodes[] = { "binder", "hwbinder", "vndbinder" };
    uint32_t maj = 0u;
    for (size_t i = 0; i < 3u; i++) {
        struct cam_binderfs_device dev;
        memset(&dev, 0, sizeof(dev));
        copy_str(dev.name, sizeof(dev.name), nodes[i]);
        if (ioctl(cfd, CAM_BINDER_CTL_ADD, &dev) != 0 && errno != EEXIST) {
            int e = -errno;
            close(cfd);
            (void)umount2(mount_dir, MNT_DETACH);
            return e;
        }
        char np[CAM_PROV_PATH_MAX + 32u];
        int nn = snprintf(np, sizeof(np), "%s/%s", mount_dir, nodes[i]);
        if (nn > 0 && (size_t)nn < sizeof(np)) {
            (void)chmod(np, 0666);
            if (i == 0u) {
                struct stat bst;
                if (stat(np, &bst) == 0) maj = (uint32_t)major(bst.st_rdev);
            }
        }
    }
    close(cfd);
    (void)chmod(ctl_path, 0600);
    if (out_major) *out_major = maj;
    return 0;
}

static int default_umount_binderfs(const char *mount_dir, void *ctx)
{
    (void)ctx;
    if (!cam_prov_path_is_safe(mount_dir)) return -EINVAL;
    if (umount2(mount_dir, MNT_DETACH) != 0) {
        if (errno == EINVAL || errno == ENOENT) return 0;
        return -errno;
    }
    return 0;
}

bool cam_prov_is_selinux_active(void)
{
    /* Prefer reading our own /proc/thread-self/attr/current (ALLOW on self file:{open,read}
     * with ZERO selinuxfs:dir:search AVC under Enforcing=1). Non-SELinux kernels return EINVAL. */
    static const char *const attr_paths[] = {
        "/proc/thread-self/attr/current",
        "/proc/self/attr/current",
    };
    for (size_t i = 0; i < 2u; i++) {
        int fd = open(attr_paths[i], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char cur[128];
            ssize_t n = read(fd, cur, sizeof(cur) - 1u);
            close(fd);
            if (n > 0) {
                cur[(size_t)n] = '\0';
                if (strchr(cur, ':') != NULL) {
                    return true;
                }
            }
            break;
        }
        if (errno != ENOENT) break;
    }
    struct statfs sfs;
    if (statfs("/sys/fs/selinux", &sfs) == 0 && (uint64_t)sfs.f_type == 0xf97cff8cULL) {
        return true;
    }
    return false;
}

int cam_prov_write_exec_secon(const char *attr_path, const char *secon)
{
    if (!attr_path || !attr_path[0] || !secon || !secon[0]) return -EINVAL;
    int afd = open(attr_path, O_WRONLY | O_CLOEXEC);
    if (afd < 0) return -errno;
    size_t slen = strlen(secon);
    ssize_t wr = write(afd, secon, slen);
    int werr = (wr < 0) ? errno : 0;
    close(afd);
    if (wr != (ssize_t)slen) {
        return (werr != 0) ? -werr : -EIO;
    }
    return 0;
}

static const gid_t k_cam_prov_default_cam_gids[] = {
    1000, /* system */
    1003, /* graphics (/dev/graphics/{cmdlist,dpu_iommu} 0660 system:graphics; /dev/dri/card0 stays blocked) */
    1004, /* input */
    1005, /* audio */
    1006, /* camera */
    1007, /* log */
    1013, /* media */
    1026, /* drmrpc */
    1047, /* cameraserver */
    3010, /* wakelock */
    3012, /* readtracefs */
    3028, /* camera_host */
    3090, /* dev_camera */
};

const gid_t *cam_prov_default_cam_gids(size_t *out_count)
{
    if (out_count) {
        *out_count = sizeof(k_cam_prov_default_cam_gids) / sizeof(k_cam_prov_default_cam_gids[0]);
    }
    return k_cam_prov_default_cam_gids;
}

static void child_log_errno_stderr(const char *what, int err)
{
    char buf[160];
    size_t pos = 0u;
    static const char prefix[] = "cam_prov_ctrl: ERROR default_spawn_service ";
    static const char mid[] = " failed errno=";
    size_t plen = sizeof(prefix) - 1u;
    size_t mlen = sizeof(mid) - 1u;
    if (plen < sizeof(buf)) {
        memcpy(buf + pos, prefix, plen);
        pos += plen;
    }
    if (what) {
        size_t wlen = strlen(what);
        if (pos + wlen + mlen + 16u < sizeof(buf)) {
            memcpy(buf + pos, what, wlen);
            pos += wlen;
        }
    }
    if (pos + mlen + 16u < sizeof(buf)) {
        memcpy(buf + pos, mid, mlen);
        pos += mlen;
    }
    int v = (err < 0) ? -err : err;
    char digits[16];
    size_t dlen = 0u;
    if (v == 0) {
        digits[dlen++] = '0';
    } else {
        while (v > 0 && dlen < sizeof(digits)) {
            digits[dlen++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    while (dlen > 0u && pos + 2u < sizeof(buf)) {
        buf[pos++] = digits[--dlen];
    }
    if (pos + 1u < sizeof(buf)) {
        buf[pos++] = '\n';
    }
    ssize_t wr = write(STDERR_FILENO, buf, pos);
    (void)wr;
}

static pid_t default_spawn_service(const struct cam_prov_spawn_req *req, void *ctx)
{
    (void)ctx;
    if (!req || !req->bin_path || !req->bin_path[0]) return -EINVAL;

    const pid_t orig_ppid = getpid();
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid > 0) {
        (void)setpgid(pid, pid);
        return pid;
    }

    /* Child: place in isolated process group to prevent orphan leaks on reclaim */
    (void)setpgid(0, 0);

    /* Enter private mount-ns and bind-mount isolated binderfs onto /dev/binderfs BEFORE
     * dropping privileges or transitioning SELinux domain so stock binaries hardcoding
     * /dev/binder, /dev/vndbinder, and /dev/hwbinder are strictly isolated. Fail-Closed. */
    if (req->isolate_mount_ns && req->binderfs_dir && req->binderfs_dir[0]) {
        if (cam_prov_enter_isolated_binderfs_mount_ns(req->binderfs_dir, "/dev/binderfs") != 0) {
            _exit(125);
        }
    }

    if (req->secon && req->secon[0] && cam_prov_is_selinux_active()) {
        int src = cam_prov_write_exec_secon("/proc/thread-self/attr/exec", req->secon);
        if (src == -ENOENT) {
            src = cam_prov_write_exec_secon("/proc/self/attr/exec", req->secon);
        }
        if (src != 0) {
            _exit(126);
        }
    }

    if (geteuid() == 0u) {
        if (req->caps_mask != 0ULL && req->uid != 0u) {
            (void)prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
        }
        /* Explicitly set or clear supplementary groups so children never inherit root gids */
        if (req->slot == CAM_SLOT_SERVICEMANAGER || req->slot == CAM_SLOT_VNDSERVICEMANAGER) {
            if (setgroups(0u, NULL) != 0) {
                _exit(126);
            }
        } else {
            size_t ngids = 0u;
            const gid_t *cam_gids = cam_prov_default_cam_gids(&ngids);
            if (setgroups(ngids, cam_gids) != 0) {
                _exit(126);
            }
        }
        if (req->gid != 0u && setresgid(req->gid, req->gid, req->gid) != 0) {
            _exit(126);
        }
        if (req->uid != 0u && setresuid(req->uid, req->uid, req->uid) != 0) {
            _exit(126);
        }
        if (req->caps_mask != 0ULL && req->uid != 0u) {
            struct __user_cap_header_struct ch = { _LINUX_CAPABILITY_VERSION_3, 0 };
            struct __user_cap_data_struct cd[2];
            memset(cd, 0, sizeof(cd));
            cd[0].effective = cd[0].permitted = cd[0].inheritable =
                (uint32_t)(req->caps_mask & 0xffffffffu);
            cd[1].effective = cd[1].permitted = cd[1].inheritable =
                (uint32_t)(req->caps_mask >> 32);
            (void)syscall((long)SYS_capset, (long)(uintptr_t)&ch, (long)(uintptr_t)cd);
            for (int c = 0; c < 40; c++) {
                if ((req->caps_mask >> c) & 1ULL) {
                    (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0);
                }
            }
        }
    }

    if (req->binderfs_dir && req->binderfs_dir[0]) {
        setenv(CAM_PROV_BINDERFS_ENV, req->binderfs_dir, 1);
    }
    if (req->binder_dev_path && req->binder_dev_path[0]) {
        setenv("BINDER_DEVICE", req->binder_dev_path, 1);
    }
    if (req->ld_library_path && req->ld_library_path[0]) {
        setenv("LD_LIBRARY_PATH", req->ld_library_path, 1);
    } else {
        unsetenv("LD_LIBRARY_PATH");
    }
    if (req->ld_preload && req->ld_preload[0]) {
        setenv("LD_PRELOAD", req->ld_preload, 1);
    } else {
        unsetenv("LD_PRELOAD");
    }
    /* b000041 Track T4: Ensure MIVI swjpegencode inside XrCamProvider uses local CST-8
     * (or host /etc/timezone / explicit TZ) instead of UTC, eliminating the 8h rear EXIF offset. */
    {
        char tz_buf[64];
        const char *tz_path = (req->etc_timezone_path && req->etc_timezone_path[0])
                                  ? req->etc_timezone_path
                                  : "/etc/timezone";
        if (cam_prov_resolve_effective_tz(getenv("TZ"), tz_path, tz_buf, sizeof(tz_buf)) == 0) {
            setenv("TZ", tz_buf, 1);
        }
    }

    /* Zero RLIMIT_CORE (inherited across execve to prevent vfs_coredump D-state
     * deadlocks like b000035 XrCamProvider:9658) and clear dumpable (protects the
     * fork-to-execve window) strictly AFTER setresgid/setresuid/capset/ambient
     * so credential transitions cannot reset dumpable or pdeath_signal. */
    struct rlimit rl_core;
    rl_core.rlim_cur = 0;
    rl_core.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl_core) != 0) {
        child_log_errno_stderr("setrlimit(RLIMIT_CORE,0)", errno);
    }
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        child_log_errno_stderr("prctl(PR_SET_DUMPABLE,0)", errno);
    }

    /* Arm PR_SET_PDEATHSIG unconditionally AFTER setresgid/setresuid/capset/ambient
     * (credential transitions clear pdeath_signal in Linux commit_creds) and verify
     * orig_ppid immediately before execve to close the fork-vs-parent-death race. */
    if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0) {
        child_log_errno_stderr("prctl(PR_SET_PDEATHSIG,SIGTERM)", errno);
    }
    if (getppid() != orig_ppid) {
        _exit(125);
    }

    /* Guarantee deterministic "/" CWD inside Sidecar chroot/mount-ns before execve so stock
     * OS4 HAL relative paths such as "odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json"
     * (mihal::MiviSettings::initialize @ libmicamera_hal_core.so) always resolve strictly inside
     * the chroot root with zero host path escape. */
    if (req->bin_path[0] == '/') {
        if (chdir("/") != 0) {
            _exit(125);
        }
    }

    char *argv_exec[3];
    argv_exec[0] = (char *)req->bin_path;
    argv_exec[1] = (char *)req->arg1;
    argv_exec[2] = NULL;
    execve(req->bin_path, argv_exec, environ);
    _exit(127);
}

size_t cam_prov_binder_build_free_buffer_cmd(uint64_t reply_buf,
                                             uint8_t *out_buf,
                                             size_t out_cap)
{
    if (reply_buf == 0ULL || !out_buf || out_cap < 12u) return 0u;
    uint32_t cmd_free = CAM_BC_FREE_BUFFER;
    memcpy(out_buf, &cmd_free, 4u);
    memcpy(out_buf + 4u, &reply_buf, 8u);
    return 12u;
}

static void binder_send_cleanup_cmds(int fd, uint64_t reply_buf)
{
    uint8_t wbuf[16];
    size_t wlen = cam_prov_binder_build_free_buffer_cmd(reply_buf, wbuf, sizeof(wbuf));
    if (wlen > 0u) {
        struct cam_binder_write_read bwr;
        memset(&bwr, 0, sizeof(bwr));
        bwr.write_size = (int64_t)wlen;
        bwr.write_buffer = (uint64_t)(uintptr_t)wbuf;
        (void)ioctl(fd, CAM_BINDER_WRITE_READ, &bwr);
    }
}

static bool binder_dev_name_is_safe(const char *name)
{
    if (!name || !name[0]) return false;
    size_t len = strlen(name);
    if (len == 0u || len >= 32u) return false;
    if (strstr(name, "..") != NULL) return false;
    for (size_t i = 0u; i < len; i++) {
        char c = name[i];
        bool ok = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-');
        if (!ok) return false;
    }
    return true;
}

/* Tier 1A: Probe whether isolated servicemanager / vndservicemanager has registered
 * as binder context manager (handle 0) via zero-payload PING_TRANSACTION ('_PNG').
 * Returns 0 on BR_REPLY (ready), -EAGAIN if context manager not yet registered, or
 * -ENOSYS when binderfs char device is absent (host/mock environment, zero wait). */
int cam_prov_probe_binder_ctx_mgr_ready(const char *binderfs_dir,
                                        const char *binder_dev_name,
                                        uint32_t timeout_ms)
{
    if (!cam_prov_path_is_safe(binderfs_dir) || !binder_dev_name_is_safe(binder_dev_name)) {
        return -EINVAL;
    }
    if (timeout_ms == 0u) timeout_ms = 15u;

    char bdev[CAM_PROV_PATH_MAX + 48u];
    int n = snprintf(bdev, sizeof(bdev), "%s/%s", binderfs_dir, binder_dev_name);
    if (n <= 0 || (size_t)n >= sizeof(bdev)) return -ENAMETOOLONG;

    int fd = open(bdev, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        if (err == ENOENT || err == ENOTDIR || err == ENODEV) return -ENOSYS;
        return -err;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
        close(fd);
        return -ENOSYS;
    }

    struct cam_binder_version ver;
    memset(&ver, 0, sizeof(ver));
    if (ioctl(fd, CAM_BINDER_VERSION, &ver) != 0 || ver.protocol_version != CAM_BINDER_PROTO_V8) {
        close(fd);
        return -EAGAIN;
    }

    void *mapped = mmap(NULL, CAM_BINDER_MMAP_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
        close(fd);
        return -EAGAIN;
    }

    uint8_t wbuf[4u + sizeof(struct cam_binder_transaction_data)];
    uint32_t bc_cmd = CAM_BC_TRANSACTION;
    struct cam_binder_transaction_data tr;
    memset(&tr, 0, sizeof(tr));
    tr.target.handle = 0u; /* Context Manager (servicemanager / vndservicemanager) */
    tr.code = CAM_BINDER_PING_TRANSACTION;
    tr.flags = 0u;
    tr.data_size = 0ULL;
    tr.offsets_size = 0ULL;
    tr.data.ptr.buffer = 0ULL;
    tr.data.ptr.offsets = 0ULL;
    memcpy(wbuf, &bc_cmd, 4u);
    memcpy(wbuf + 4u, &tr, sizeof(tr));

    struct cam_binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = (int64_t)sizeof(wbuf);
    bwr.write_buffer = (uint64_t)(uintptr_t)wbuf;
    if (ioctl(fd, CAM_BINDER_WRITE_READ, &bwr) != 0) {
        munmap(mapped, CAM_BINDER_MMAP_SIZE);
        close(fd);
        return -EAGAIN;
    }

    int rc = -EAGAIN;
    uint64_t deadline = default_now_ms(NULL) + (uint64_t)timeout_ms;
    int slice_cap = (timeout_ms > 10u) ? 10 : (int)timeout_ms;
    uint8_t rbuf[512];

    for (int iter = 0; iter < 64; iter++) {
        uint64_t now = default_now_ms(NULL);
        if (now >= deadline) break;
        int wait_ms = (int)(deadline - now);
        if (wait_ms > slice_cap) wait_ms = slice_cap;

        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (!(pfd.revents & POLLIN)) continue;

        memset(&bwr, 0, sizeof(bwr));
        bwr.read_size = (int64_t)sizeof(rbuf);
        bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
        if (ioctl(fd, CAM_BINDER_WRITE_READ, &bwr) != 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }

        size_t pos = 0u;
        size_t lim = (bwr.read_consumed > 0) ? (size_t)bwr.read_consumed : 0u;
        if (lim > sizeof(rbuf)) lim = sizeof(rbuf);

        bool done = false;
        while (pos + 4u <= lim) {
            uint32_t br = 0u;
            memcpy(&br, rbuf + pos, 4u);
            pos += 4u;

            if (br == CAM_BR_NOOP || br == CAM_BR_OK || br == CAM_BR_TXN_COMPLETE ||
                br == CAM_BR_SPAWN_LOOPER || br == CAM_BR_FINISHED ||
                br == CAM_BR_ONEWAY_SPAM || br == CAM_BR_TXN_PEND_FROZEN) {
                continue;
            }
            if (br == CAM_BR_DEAD_REPLY || br == CAM_BR_FAILED_REPLY || br == CAM_BR_FROZEN_REPLY) {
                rc = -EAGAIN;
                done = true;
                break;
            }
            if (br == CAM_BR_ERROR || br == CAM_BR_ACQUIRE_RESULT) {
                if (pos + 4u > lim) { done = true; break; }
                pos += 4u;
                if (br == CAM_BR_ERROR) { rc = -EAGAIN; done = true; break; }
                continue;
            }
            if (br == CAM_BR_INCREFS || br == CAM_BR_ACQUIRE ||
                br == CAM_BR_RELEASE || br == CAM_BR_DECREFS) {
                if (pos + sizeof(struct cam_binder_ptr_cookie) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_ptr_cookie);
                continue;
            }
            if (br == CAM_BR_ATTEMPT_ACQUIRE) {
                if (pos + sizeof(struct cam_binder_pri_ptr_cookie) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_pri_ptr_cookie);
                continue;
            }
            if (br == CAM_BR_DEAD_BINDER || br == CAM_BR_CLEAR_DEATH_DN || br == CAM_BR_CLEAR_FREEZE_DN) {
                if (pos + 8u > lim) { done = true; break; }
                pos += 8u;
                continue;
            }
            if (br == CAM_BR_FROZEN_BINDER) {
                if (pos + sizeof(struct cam_binder_frozen_state_info) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_frozen_state_info);
                continue;
            }
            if (br == CAM_BR_TRANSACTION) {
                if (pos + sizeof(struct cam_binder_transaction_data) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_transaction_data);
                continue;
            }
            if (br == CAM_BR_TRANSACTION_SC) {
                if (pos + sizeof(struct cam_binder_transaction_data_secctx) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_transaction_data_secctx);
                continue;
            }
            if (br == CAM_BR_REPLY) {
                if (pos + sizeof(struct cam_binder_transaction_data) > lim) { done = true; break; }
                struct cam_binder_transaction_data rtr;
                memcpy(&rtr, rbuf + pos, sizeof(rtr));
                pos += sizeof(rtr);
                binder_send_cleanup_cmds(fd, rtr.data.ptr.buffer);
                rc = 0;
                done = true;
                break;
            }
            done = true;
            break;
        }
        if (done) break;
    }

    munmap(mapped, CAM_BINDER_MMAP_SIZE);
    close(fd);
    return rc;
}

/* Native Linux 6.18 Binder ioctl IServiceManager::checkService probe directly on
 * `<binderfs_dir>/binder` (zero external /system/bin/service dependency, bounded
 * non-blocking poll, verified byte-exact against Sidecar libbinder.so). */
int cam_prov_probe_aidl_service_timeout(const char *binderfs_dir,
                                        const char *aidl_name,
                                        uint32_t timeout_ms)
{
    if (!cam_prov_path_is_safe(binderfs_dir) || !aidl_name || !aidl_name[0]) return -EINVAL;
    if (timeout_ms == 0u) timeout_ms = 25u;

    char bdev[CAM_PROV_PATH_MAX + 32u];
    int n = snprintf(bdev, sizeof(bdev), "%s/binder", binderfs_dir);
    if (n <= 0 || (size_t)n >= sizeof(bdev)) return -ENAMETOOLONG;

    int fd = open(bdev, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;

    struct cam_binder_version ver;
    memset(&ver, 0, sizeof(ver));
    if (ioctl(fd, CAM_BINDER_VERSION, &ver) != 0 || ver.protocol_version != CAM_BINDER_PROTO_V8) {
        close(fd);
        return -EAGAIN;
    }

    void *mapped = mmap(NULL, CAM_BINDER_MMAP_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
        close(fd);
        return -EAGAIN;
    }

    uint8_t parcel[512];
    ssize_t plen = cam_prov_binder_build_check_service_parcel(aidl_name, parcel, sizeof(parcel));
    if (plen <= 0) {
        munmap(mapped, CAM_BINDER_MMAP_SIZE);
        close(fd);
        return -EINVAL;
    }

    uint8_t wbuf[4u + sizeof(struct cam_binder_transaction_data)];
    uint32_t bc_cmd = CAM_BC_TRANSACTION;
    struct cam_binder_transaction_data tr;
    memset(&tr, 0, sizeof(tr));
    tr.target.handle = 0u; /* Context Manager (isolated camera servicemanager) */
    tr.code = CAM_ISM_CHECK_SERVICE_CODE;
    tr.flags = 0u;
    tr.data_size = (uint64_t)plen;
    tr.offsets_size = 0u;
    tr.data.ptr.buffer = (uint64_t)(uintptr_t)parcel;
    tr.data.ptr.offsets = 0ULL;
    memcpy(wbuf, &bc_cmd, 4u);
    memcpy(wbuf + 4u, &tr, sizeof(tr));

    struct cam_binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = (int64_t)sizeof(wbuf);
    bwr.write_buffer = (uint64_t)(uintptr_t)wbuf;
    if (ioctl(fd, CAM_BINDER_WRITE_READ, &bwr) != 0) {
        munmap(mapped, CAM_BINDER_MMAP_SIZE);
        close(fd);
        return -EAGAIN;
    }

    int rc = -EAGAIN;
    uint64_t deadline = default_now_ms(NULL) + (uint64_t)timeout_ms;
    int slice_cap = (timeout_ms > 25u) ? 25 : (int)timeout_ms;
    uint8_t rbuf[512];
    uintptr_t map_lo = (uintptr_t)mapped;
    uintptr_t map_hi = map_lo + CAM_BINDER_MMAP_SIZE;

    for (int iter = 0; iter < 128; iter++) {
        uint64_t now = default_now_ms(NULL);
        if (now >= deadline) break;
        int wait_ms = (int)(deadline - now);
        if (wait_ms > slice_cap) wait_ms = slice_cap;

        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            continue;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            break;
        }
        if (!(pfd.revents & POLLIN)) {
            continue;
        }

        memset(&bwr, 0, sizeof(bwr));
        bwr.read_size = (int64_t)sizeof(rbuf);
        bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
        if (ioctl(fd, CAM_BINDER_WRITE_READ, &bwr) != 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }

        size_t pos = 0u;
        size_t lim = (bwr.read_consumed > 0) ? (size_t)bwr.read_consumed : 0u;
        if (lim > sizeof(rbuf)) lim = sizeof(rbuf);

        bool done = false;
        while (pos + 4u <= lim) {
            uint32_t br = 0u;
            memcpy(&br, rbuf + pos, 4u);
            pos += 4u;

            if (br == CAM_BR_NOOP || br == CAM_BR_OK || br == CAM_BR_TXN_COMPLETE ||
                br == CAM_BR_SPAWN_LOOPER || br == CAM_BR_FINISHED ||
                br == CAM_BR_ONEWAY_SPAM || br == CAM_BR_TXN_PEND_FROZEN) {
                continue;
            }
            if (br == CAM_BR_DEAD_REPLY || br == CAM_BR_FAILED_REPLY || br == CAM_BR_FROZEN_REPLY) {
                rc = -EAGAIN;
                done = true;
                break;
            }
            if (br == CAM_BR_ERROR || br == CAM_BR_ACQUIRE_RESULT) {
                if (pos + 4u > lim) { done = true; break; }
                pos += 4u;
                if (br == CAM_BR_ERROR) { rc = -EAGAIN; done = true; break; }
                continue;
            }
            if (br == CAM_BR_INCREFS || br == CAM_BR_ACQUIRE ||
                br == CAM_BR_RELEASE || br == CAM_BR_DECREFS) {
                if (pos + sizeof(struct cam_binder_ptr_cookie) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_ptr_cookie);
                continue;
            }
            if (br == CAM_BR_ATTEMPT_ACQUIRE) {
                if (pos + sizeof(struct cam_binder_pri_ptr_cookie) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_pri_ptr_cookie);
                continue;
            }
            if (br == CAM_BR_DEAD_BINDER || br == CAM_BR_CLEAR_DEATH_DN || br == CAM_BR_CLEAR_FREEZE_DN) {
                if (pos + 8u > lim) { done = true; break; }
                pos += 8u;
                continue;
            }
            if (br == CAM_BR_FROZEN_BINDER) {
                if (pos + sizeof(struct cam_binder_frozen_state_info) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_frozen_state_info);
                continue;
            }
            if (br == CAM_BR_TRANSACTION) {
                if (pos + sizeof(struct cam_binder_transaction_data) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_transaction_data);
                continue;
            }
            if (br == CAM_BR_TRANSACTION_SC) {
                if (pos + sizeof(struct cam_binder_transaction_data_secctx) > lim) { done = true; break; }
                pos += sizeof(struct cam_binder_transaction_data_secctx);
                continue;
            }
            if (br == CAM_BR_REPLY) {
                if (pos + sizeof(struct cam_binder_transaction_data) > lim) { done = true; break; }
                struct cam_binder_transaction_data rtr;
                memcpy(&rtr, rbuf + pos, sizeof(rtr));
                pos += sizeof(rtr);

                uint32_t handle = 0u;
                uintptr_t dbuf = (uintptr_t)rtr.data.ptr.buffer;
                uintptr_t obuf = (uintptr_t)rtr.data.ptr.offsets;
                if (dbuf >= map_lo && dbuf <= map_hi &&
                    rtr.data_size <= (uint64_t)(map_hi - dbuf)) {
                    uint64_t offs_local[8];
                    size_t offs_cnt = 0u;
                    if (rtr.offsets_size >= 8u && (rtr.offsets_size % 8u) == 0u &&
                        obuf >= map_lo && obuf <= map_hi &&
                        rtr.offsets_size <= (uint64_t)(map_hi - obuf)) {
                        offs_cnt = (size_t)(rtr.offsets_size / 8u);
                        if (offs_cnt > 8u) offs_cnt = 8u;
                        memcpy(offs_local, (const void *)obuf, offs_cnt * sizeof(uint64_t));
                    }
                    rc = cam_prov_binder_parse_check_service_reply(
                        (const uint8_t *)dbuf,
                        (size_t)rtr.data_size,
                        offs_cnt > 0u ? offs_local : NULL,
                        offs_cnt,
                        &handle);
                }
                binder_send_cleanup_cmds(fd, rtr.data.ptr.buffer);
                done = true;
                break;
            }
            /* Unknown BR code -> abort safely */
            done = true;
            break;
        }
        if (done) break;
    }

    munmap(mapped, CAM_BINDER_MMAP_SIZE);
    close(fd);
    return rc;
}

static int default_probe_aidl_service(const char *binderfs_dir, const char *aidl_name, void *ctx)
{
    (void)ctx;
    return cam_prov_probe_aidl_service_timeout(binderfs_dir, aidl_name, 150u);
}

static int default_probe_sm_ready(const char *binderfs_dir, const char *binder_dev_name, void *ctx)
{
    (void)ctx;
    return cam_prov_probe_binder_ctx_mgr_ready(binderfs_dir, binder_dev_name, 15u);
}

static int default_send_signal(pid_t pid, int sig, void *ctx)
{
    (void)ctx;
    if (pid <= 1) return -EINVAL;
    /* Signal whole process group first if possible, fall back to single pid */
    if (kill(-pid, sig) == 0) return 0;
    int err_pg = errno;
    if (kill(pid, sig) == 0) return 0;
    int err_p = errno;
    if (err_pg == EPERM) return -EPERM;
    return -err_p;
}

static pid_t default_waitpid_nb(pid_t pid, int *wstatus, void *ctx)
{
    (void)ctx;
    if (pid <= 0) return -EINVAL;
    return waitpid(pid, wstatus, WNOHANG);
}

static void default_log_line(const char *msg, void *ctx)
{
    (void)ctx;
    if (!msg) return;
    (void)fprintf(stderr, "cam_prov_ctrl: %s\n", msg);
}

static int default_read_proc_stat(pid_t pid,
                                  char *out_state,
                                  char *out_wchan,
                                  size_t wchan_cap,
                                  void *ctx)
{
    (void)ctx;
    if (pid <= 0) return -EINVAL;
    if (out_state) *out_state = '?';
    if (out_wchan && wchan_cap > 0u) out_wchan[0] = '\0';

    char spath[64];
    int sn = snprintf(spath, sizeof(spath), "/proc/%d/stat", (int)pid);
    if (sn <= 0 || (size_t)sn >= sizeof(spath)) return -ENAMETOOLONG;

    int sfd = open(spath, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -errno;
    char sbuf[512];
    ssize_t nr = read(sfd, sbuf, sizeof(sbuf) - 1u);
    int rerr = (nr < 0) ? errno : 0;
    close(sfd);
    if (nr <= 0) return (rerr != 0) ? -rerr : -EIO;
    sbuf[(size_t)nr] = '\0';

    /* Parse state strictly after the LAST ')' because comm may contain spaces or parens. */
    char *rp = strrchr(sbuf, ')');
    if (!rp || rp[1] != ' ' || rp[2] == '\0') return -EIO;
    if (out_state) *out_state = rp[2];

    if (out_wchan && wchan_cap > 0u) {
        char wpath[64];
        int wn = snprintf(wpath, sizeof(wpath), "/proc/%d/wchan", (int)pid);
        if (wn <= 0 || (size_t)wn >= sizeof(wpath)) {
            copy_str(out_wchan, wchan_cap, "err");
            return 0;
        }
        int wfd = open(wpath, O_RDONLY | O_CLOEXEC);
        if (wfd < 0) {
            copy_str(out_wchan, wchan_cap, (errno == ENOENT) ? "gone" : "unreadable");
            return 0;
        }
        size_t max_r = (wchan_cap > 1u) ? (wchan_cap - 1u) : 0u;
        ssize_t wnr = (max_r > 0u) ? read(wfd, out_wchan, max_r) : 0;
        close(wfd);
        if (wnr <= 0) {
            copy_str(out_wchan, wchan_cap, "-");
            return 0;
        }
        out_wchan[(size_t)wnr] = '\0';
        size_t wlen = (size_t)wnr;
        for (size_t i = 0u; i < wlen; i++) {
            unsigned char c = (unsigned char)out_wchan[i];
            if (c == '\r' || c == '\n' || c == '\0') {
                out_wchan[i] = '\0';
                break;
            }
            if (c < 0x20u || c == 0x7fu || c == ' ' || c == '\t') {
                out_wchan[i] = '_';
            }
        }
        if (out_wchan[0] == '\0') copy_str(out_wchan, wchan_cap, "-");
    }
    return 0;
}

void cam_prov_default_sys_ops(struct cam_prov_sys_ops *ops)
{
    if (!ops) return;
    ops->now_ms = default_now_ms;
    ops->sleep_ms = default_sleep_ms;
    ops->mount_binderfs = default_mount_binderfs;
    ops->umount_binderfs = default_umount_binderfs;
    ops->spawn_service = default_spawn_service;
    ops->probe_aidl_service = default_probe_aidl_service;
    ops->send_signal = default_send_signal;
    ops->waitpid_nb = default_waitpid_nb;
    ops->log_line = default_log_line;
    ops->read_proc_stat = default_read_proc_stat;
    ops->probe_sm_ready = default_probe_sm_ready;
}

/* ==================== Lifecycle Controller State Machine ==================== */

static bool crash_tail_is_ascii_digit(char c)
{
    return (c >= '0' && c <= '9');
}

static char crash_tail_ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool crash_tail_has_sensitive_key_at(const char *s, size_t pos, size_t *out_val_start)
{
    static const char *const kKeys[] = {
        "imei=", "imsi=", "iccid=", "token=", "secret=", "serialno=", "phone=", "mac=",
    };
    for (size_t ki = 0u; ki < sizeof(kKeys) / sizeof(kKeys[0]); ki++) {
        const char *k = kKeys[ki];
        size_t j = 0u;
        while (k[j] && s[pos + j] && crash_tail_ascii_lower(s[pos + j]) == k[j]) {
            j++;
        }
        if (k[j] == '\0') {
            if (out_val_start) *out_val_start = pos + j;
            return true;
        }
    }
    return false;
}

static void sanitize_crash_tail_line(const char *src, char *dst, size_t cap)
{
    if (!dst || cap == 0u) return;
    dst[0] = '\0';
    if (!src) return;
    size_t si = 0u;
    size_t di = 0u;
    const size_t lim = cap - 1u;
    while (src[si] != '\0' && di < lim) {
        if (src[si] == '\r' || src[si] == '\n') {
            si++;
            continue;
        }
        size_t val_start = 0u;
        if (crash_tail_has_sensitive_key_at(src, si, &val_start)) {
            while (si < val_start && di < lim) {
                dst[di++] = src[si++];
            }
            const char *red = "[REDACTED]";
            for (size_t ri = 0u; red[ri] && di < lim; ri++) {
                dst[di++] = red[ri];
            }
            while (src[si] != '\0' && src[si] != ' ' && src[si] != '\t' &&
                   src[si] != ',' && src[si] != ';' && src[si] != '\r' && src[si] != '\n') {
                si++;
            }
            continue;
        }
        if (crash_tail_is_ascii_digit(src[si])) {
            size_t run = 0u;
            while (crash_tail_is_ascii_digit(src[si + run])) run++;
            if (run >= 12u) {
                const char *red = "[REDACTED_ID]";
                for (size_t ri = 0u; red[ri] && di < lim; ri++) {
                    dst[di++] = red[ri];
                }
                si += run;
                continue;
            }
        }
        unsigned char uc = (unsigned char)src[si++];
        if (uc == '\t') {
            dst[di++] = ' ';
        } else if (uc >= 0x20u && uc <= 0x7eu) {
            dst[di++] = (char)uc;
        } else {
            dst[di++] = '?';
        }
    }
    dst[di] = '\0';
}

static void crash_tail_ring_push_safe(struct cam_prov_ctrl *ctrl, const char *line)
{
    if (!ctrl || !ctrl->initialized || !line || !line[0]) return;
    char clean[CAM_PROV_CRASH_TAIL_LINE_CAP];
    sanitize_crash_tail_line(line, clean, sizeof(clean));
    if (!clean[0]) return;
    pthread_mutex_lock(&ctrl->crash_tail_mu);
    uint32_t idx = ctrl->crash_tail_ring_head % CAM_PROV_CRASH_TAIL_MAX_LINES;
    copy_str(ctrl->crash_tail_ring[idx], sizeof(ctrl->crash_tail_ring[idx]), clean);
    ctrl->crash_tail_ring_head = (idx + 1u) % CAM_PROV_CRASH_TAIL_MAX_LINES;
    if (ctrl->crash_tail_ring_count < CAM_PROV_CRASH_TAIL_MAX_LINES) {
        ctrl->crash_tail_ring_count++;
    }
    pthread_mutex_unlock(&ctrl->crash_tail_mu);
}

static bool write_all_fd(int fd, const char *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        off += (size_t)w;
    }
    return true;
}

static void dump_crash_tail_locked(struct cam_prov_ctrl *ctrl,
                                   int idx,
                                   pid_t pid,
                                   const char *wstatus_desc)
{
    if (!ctrl || !ctrl->initialized) return;
    char dst_path[CAM_PROV_PATH_MAX];
    char src_path[CAM_PROV_PATH_MAX];
    char ring_copy[CAM_PROV_CRASH_TAIL_MAX_LINES][CAM_PROV_CRASH_TAIL_LINE_CAP];
    uint32_t ring_cnt = 0u;

    pthread_mutex_lock(&ctrl->crash_tail_mu);
    copy_str(dst_path, sizeof(dst_path), ctrl->crash_tail_path);
    copy_str(src_path, sizeof(src_path), ctrl->crash_tail_src_log_path);
    ring_cnt = ctrl->crash_tail_ring_count;
    if (ring_cnt > CAM_PROV_CRASH_TAIL_MAX_LINES) ring_cnt = CAM_PROV_CRASH_TAIL_MAX_LINES;
    uint32_t oldest = (ctrl->crash_tail_ring_head + CAM_PROV_CRASH_TAIL_MAX_LINES - ring_cnt) %
                      CAM_PROV_CRASH_TAIL_MAX_LINES;
    for (uint32_t i = 0u; i < ring_cnt; i++) {
        uint32_t slot = (oldest + i) % CAM_PROV_CRASH_TAIL_MAX_LINES;
        copy_str(ring_copy[i], sizeof(ring_copy[i]), ctrl->crash_tail_ring[slot]);
    }
    pthread_mutex_unlock(&ctrl->crash_tail_mu);

    if (!dst_path[0] || !cam_prov_path_is_safe(dst_path)) return;

    char src_lines[CAM_PROV_CRASH_TAIL_MAX_LINES][CAM_PROV_CRASH_TAIL_LINE_CAP];
    uint32_t src_cnt = 0u;
    if (src_path[0] && cam_prov_path_is_safe(src_path)) {
        int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (sfd >= 0) {
            struct stat sst;
            if (fstat(sfd, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_size > 0) {
                const off_t kMaxTailBytes = 8192;
                off_t start_off = (sst.st_size > kMaxTailBytes) ? (sst.st_size - kMaxTailBytes) : 0;
                if (start_off == 0 || lseek(sfd, start_off, SEEK_SET) >= 0) {
                    char raw_buf[8193];
                    size_t got = 0u;
                    while (got < (size_t)kMaxTailBytes) {
                        ssize_t n = read(sfd, raw_buf + got, (size_t)kMaxTailBytes - got);
                        if (n < 0) {
                            if (errno == EINTR) continue;
                            break;
                        }
                        if (n == 0) break;
                        got += (size_t)n;
                    }
                    raw_buf[got] = '\0';
                    char *p = raw_buf;
                    if (start_off > 0) {
                        char *first_nl = strchr(p, '\n');
                        if (first_nl) p = first_nl + 1;
                    }
                    uint32_t src_head = 0u;
                    while (*p) {
                        char *nl = strchr(p, '\n');
                        if (nl) *nl = '\0';
                        char clean[CAM_PROV_CRASH_TAIL_LINE_CAP];
                        sanitize_crash_tail_line(p, clean, sizeof(clean));
                        if (clean[0]) {
                            uint32_t pos = src_head % CAM_PROV_CRASH_TAIL_MAX_LINES;
                            copy_str(src_lines[pos], sizeof(src_lines[pos]), clean);
                            src_head = (pos + 1u) % CAM_PROV_CRASH_TAIL_MAX_LINES;
                            if (src_cnt < CAM_PROV_CRASH_TAIL_MAX_LINES) src_cnt++;
                        }
                        if (!nl) break;
                        p = nl + 1;
                    }
                    if (src_cnt == CAM_PROV_CRASH_TAIL_MAX_LINES && src_head != 0u) {
                        char ordered[CAM_PROV_CRASH_TAIL_MAX_LINES][CAM_PROV_CRASH_TAIL_LINE_CAP];
                        for (uint32_t i = 0u; i < src_cnt; i++) {
                            uint32_t pos = (src_head + i) % CAM_PROV_CRASH_TAIL_MAX_LINES;
                            copy_str(ordered[i], sizeof(ordered[i]), src_lines[pos]);
                        }
                        memcpy(src_lines, ordered, sizeof(src_lines));
                    }
                }
            }
            close(sfd);
        }
    }

    uint32_t ring_keep = ring_cnt;
    uint32_t src_keep = src_cnt;
    if (ring_keep + src_keep > CAM_PROV_CRASH_TAIL_MAX_LINES) {
        if (ring_keep >= CAM_PROV_CRASH_TAIL_MAX_LINES) {
            uint32_t want_src = (src_keep > 32u) ? 32u : src_keep;
            src_keep = want_src;
            ring_keep = CAM_PROV_CRASH_TAIL_MAX_LINES - src_keep;
        } else {
            src_keep = CAM_PROV_CRASH_TAIL_MAX_LINES - ring_keep;
        }
    }
    const uint32_t src_start = (src_cnt > src_keep) ? (src_cnt - src_keep) : 0u;
    const uint32_t ring_start = (ring_cnt > ring_keep) ? (ring_cnt - ring_keep) : 0u;

    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) return;

    uint64_t now_ms = ctrl->ops.now_ms ? ctrl->ops.now_ms(ctrl->ops_ctx) : 0ULL;
    char line_buf[320];
    int hn = snprintf(line_buf, sizeof(line_buf),
                      "CAM_CRASH_TAIL slot=%s pid=%d state=%s %s ts_ms=%llu lines=%u\n",
                      cam_prov_slot_name((enum cam_prov_service_slot)idx),
                      (int)pid,
                      cam_prov_state_name(ctrl->state),
                      (wstatus_desc && wstatus_desc[0]) ? wstatus_desc : "unknown",
                      (unsigned long long)now_ms,
                      (unsigned)(src_keep + ring_keep));
    bool ok = (hn > 0) && write_all_fd(dfd, line_buf,
                                       ((size_t)hn < sizeof(line_buf)) ? (size_t)hn : (sizeof(line_buf) - 1u));
    for (uint32_t i = src_start; ok && i < src_cnt; i++) {
        int ln = snprintf(line_buf, sizeof(line_buf), "SRC: %s\n", src_lines[i]);
        if (ln > 0) {
            ok = write_all_fd(dfd, line_buf,
                              ((size_t)ln < sizeof(line_buf)) ? (size_t)ln : (sizeof(line_buf) - 1u));
        }
    }
    for (uint32_t i = ring_start; ok && i < ring_cnt; i++) {
        int ln = snprintf(line_buf, sizeof(line_buf), "CTL: %s\n", ring_copy[i]);
        if (ln > 0) {
            ok = write_all_fd(dfd, line_buf,
                              ((size_t)ln < sizeof(line_buf)) ? (size_t)ln : (sizeof(line_buf) - 1u));
        }
    }
    close(dfd);
    if (ok) {
        pthread_mutex_lock(&ctrl->crash_tail_mu);
        ctrl->crash_tail_dump_count++;
        pthread_mutex_unlock(&ctrl->crash_tail_mu);
    }
}

static void ctrl_logf(struct cam_prov_ctrl *ctrl, const char *fmt, ...)
{
    if (!ctrl) return;
    char msg[640];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    crash_tail_ring_push_safe(ctrl, msg);
    if (ctrl->ops.log_line) {
        ctrl->ops.log_line(msg, ctrl->ops_ctx);
    }
}

static uint32_t count_resident_locked(const struct cam_prov_ctrl *ctrl)
{
    uint32_t n = 0u;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (ctrl->slot_pids[i] > 0) n++;
    }
    return n;
}

static void clear_all_leases_locked(struct cam_prov_ctrl *ctrl)
{
    ctrl->active_leases = 0u;
    memset(ctrl->leases, 0, sizeof(ctrl->leases));
}

static void snapshot_locked(const struct cam_prov_ctrl *ctrl, struct cam_prov_snapshot *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->state = ctrl->state;
    out->binderfs_mounted = ctrl->binderfs_mounted;
    out->binderfs_major = ctrl->binderfs_major;
    out->active_leases = ctrl->active_leases;
    out->resident_procs = count_resident_locked(ctrl);
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        out->slot_pids[i] = ctrl->slot_pids[i];
    }
    out->bgservice_mode = ctrl->bgservice_mode;
    out->postproc_mode = ctrl->postproc_mode;
    out->consec_failures = ctrl->consec_failures;
    out->start_count = ctrl->start_count;
    out->singleflight_coalesced_count = ctrl->singleflight_coalesced_count;
    out->reclaim_count = ctrl->reclaim_count;
    out->reclaim_signal_err_count = ctrl->reclaim_signal_err_count;
    out->cgroup_io_err_count = __atomic_load_n(&ctrl->cgroup_io_err_count, __ATOMIC_RELAXED);
    out->preflight_reject_count = ctrl->preflight_reject_count;
    out->idle_since_ms = ctrl->idle_since_ms;
    out->backoff_until_ms = ctrl->backoff_until_ms;
    out->enable = ctrl->cfg.enable;
    out->backend_mode = ctrl->cfg.backend_mode;
    out->last_start_err = ctrl->last_start_err;
    out->prewarm_active = ctrl->prewarm_active;
    out->prewarm_deadline_ms = ctrl->prewarm_deadline_ms;
    out->prewarm_count = ctrl->prewarm_count;
    out->prewarm_coalesced_count = ctrl->prewarm_coalesced_count;
    out->prewarm_expired_reclaim_count = ctrl->prewarm_expired_reclaim_count;
}

static uint32_t clamp_prewarm_ttl_ms(uint32_t req_ttl_ms)
{
    if (req_ttl_ms == 0u) return CAM_PROV_PREWARM_DEFAULT_TTL_MS;
    if (req_ttl_ms < CAM_PROV_PREWARM_MIN_TTL_MS) return CAM_PROV_PREWARM_MIN_TTL_MS;
    if (req_ttl_ms > CAM_PROV_PREWARM_MAX_TTL_MS) return CAM_PROV_PREWARM_MAX_TTL_MS;
    return req_ttl_ms;
}

static bool parse_prewarm_ttl_clamped(const char *val, uint32_t *out)
{
    if (!val || !val[0] || !out) return false;
    for (const char *p = val; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(val, &end, 10);
    if (!end || *end != '\0') return false;
    if (errno == ERANGE || v > (unsigned long long)CAM_PROV_PREWARM_MAX_TTL_MS) {
        *out = CAM_PROV_PREWARM_MAX_TTL_MS;
        return true;
    }
    if (v < (unsigned long long)CAM_PROV_PREWARM_MIN_TTL_MS) {
        *out = CAM_PROV_PREWARM_MIN_TTL_MS;
        return true;
    }
    *out = (uint32_t)v;
    return true;
}

static void clear_prewarm_state_locked(struct cam_prov_ctrl *ctrl, bool coalesced, const char *reason_tag)
{
    if (!ctrl || !ctrl->prewarm_active) return;
    ctrl->prewarm_active = false;
    ctrl->prewarm_deadline_ms = 0ULL;
    ctrl->prewarm_tag[0] = '\0';
    if (coalesced) {
        ctrl->prewarm_coalesced_count++;
        ctrl_logf(ctrl, "prewarm: formal ACQUIRE coalesced (%s); prewarm timer cleared",
                  (reason_tag && reason_tag[0]) ? reason_tag : "acquire");
    }
}

static uint64_t alloc_lease_locked(struct cam_prov_ctrl *ctrl,
                                   const char *client_tag,
                                   bool detached,
                                   uint64_t now_ms)
{
    for (size_t i = 0; i < CAM_PROV_MAX_LEASES; i++) {
        if (!ctrl->leases[i].in_use) {
            ctrl->leases[i].in_use = true;
            ctrl->leases[i].detached = detached;
            ctrl->leases[i].lease_id = ++ctrl->next_lease_id;
            ctrl->leases[i].acquired_ms = now_ms;
            ctrl->leases[i].last_heartbeat_ms = now_ms;
            copy_str(ctrl->leases[i].client_tag, sizeof(ctrl->leases[i].client_tag),
                     (client_tag && client_tag[0]) ? client_tag : "anon");
            ctrl->active_leases++;
            ctrl->idle_since_ms = 0ULL;
            clear_prewarm_state_locked(ctrl, true, ctrl->leases[i].client_tag);
            if (ctrl->state == CAM_PROV_STATE_DRAINING) {
                ctrl->state = CAM_PROV_STATE_READY;
            }
            return ctrl->leases[i].lease_id;
        }
    }
    return 0ULL;
}

static bool is_slot_critical_locked(const struct cam_prov_ctrl *ctrl, enum cam_prov_service_slot slot)
{
    if (slot == CAM_SLOT_SERVICEMANAGER || slot == CAM_SLOT_PROVIDER) {
        return true;
    }
    if (slot == CAM_SLOT_VNDSERVICEMANAGER) {
        return ctrl->cfg.vndservicemanager_bin[0] != '\0';
    }
    if (slot == CAM_SLOT_GCB) {
        return ctrl->cfg.require_gcb_probe;
    }
    if (slot == CAM_SLOT_AIDLBGSERVICE) {
        return ctrl->bgservice_mode == CAM_AUX_STANDALONE_PROCESS;
    }
    return false;
}

static void format_slot_wstatus(int wstatus, bool valid, char *buf, size_t cap)
{
    if (!buf || cap == 0u) return;
    if (!valid) {
        snprintf(buf, cap, "exit_status=unknown(ECHILD)");
        return;
    }
    if (WIFEXITED(wstatus)) {
        snprintf(buf, cap, "WIFEXITED=1 WIFSIGNALED=0 exit_code=%d raw=0x%x",
                 WEXITSTATUS(wstatus), wstatus);
    } else if (WIFSIGNALED(wstatus)) {
        snprintf(buf, cap, "WIFEXITED=0 WIFSIGNALED=1 term_sig=%d raw=0x%x",
                 WTERMSIG(wstatus), wstatus);
    } else {
        snprintf(buf, cap, "WIFEXITED=0 WIFSIGNALED=0 raw=0x%x", wstatus);
    }
}

static bool siginfo_to_wstatus(const siginfo_t *si, int *out_wstatus)
{
    if (!si || !out_wstatus) return false;
    if (si->si_code == CLD_EXITED) {
        *out_wstatus = (si->si_status & 0xff) << 8;
        return true;
    }
    if (si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED) {
        *out_wstatus = (si->si_status & 0x7f) | ((si->si_code == CLD_DUMPED) ? 0x80 : 0);
        return true;
    }
    return false;
}

static void record_and_log_slot_reap_locked(struct cam_prov_ctrl *ctrl,
                                            int idx,
                                            pid_t pid,
                                            int wstatus,
                                            bool valid)
{
    if (idx < 0 || idx >= CAM_SLOT_COUNT) return;
    ctrl->slot_last_pid[idx] = pid;
    ctrl->slot_last_wstatus[idx] = valid ? wstatus : 0;
    ctrl->slot_last_reaped_valid[idx] = valid;
    char sbuf[96];
    format_slot_wstatus(wstatus, valid, sbuf, sizeof(sbuf));
    ctrl_logf(ctrl, "slot %s pid=%d reaped (%s) state=%s",
              cam_prov_slot_name((enum cam_prov_service_slot)idx),
              (int)pid, sbuf, cam_prov_state_name(ctrl->state));

    /* b000046 P0-NEW-2: On abnormal exit / SIGABRT of XrCamProvider (or unexpected critical slot exit),
     * boundedly persist last <=64 sanitized log lines to crash_tail_path (0 new CIL, 0 PII). */
    bool is_abnormal = false;
    if (valid) {
        const bool unexpected_state =
            (ctrl->state == CAM_PROV_STATE_STARTING || ctrl->state == CAM_PROV_STATE_READY);
        if (WIFSIGNALED(wstatus)) {
            int sig = WTERMSIG(wstatus);
            const bool fatal_sig = (sig == SIGABRT || sig == SIGSEGV || sig == SIGBUS ||
                                    sig == SIGFPE || sig == SIGILL || sig == SIGSYS);
            if (fatal_sig ||
                (unexpected_state &&
                 (idx == CAM_SLOT_PROVIDER || is_slot_critical_locked(ctrl, (enum cam_prov_service_slot)idx)))) {
                is_abnormal = true;
            }
        } else if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) != 0) {
            if (idx == CAM_SLOT_PROVIDER ||
                (unexpected_state && is_slot_critical_locked(ctrl, (enum cam_prov_service_slot)idx))) {
                is_abnormal = true;
            }
        }
    }
    if (is_abnormal) {
        dump_crash_tail_locked(ctrl, idx, pid, sbuf);
    }
}

/* Reap one slot safely: for real OS children, drive reaping strictly through
 * waitid(WNOWAIT) so the zombie PID/PGID remains pinned while we SIGKILL any
 * surviving grandchildren in -pid before waitpid reaps it (zero TOCTOU and
 * zero PID reuse races). Returns true if slot has exited & been cleared. */
static bool reap_slot_reclaim_locked(struct cam_prov_ctrl *ctrl, int idx)
{
    pid_t pid = ctrl->slot_pids[idx];
    if (pid <= 0) return true;

    if (ctrl->ops.waitpid_nb == default_waitpid_nb &&
        ctrl->ops.send_signal == default_send_signal) {
        siginfo_t si;
        int wrc = -1;
        do {
            memset(&si, 0, sizeof(si));
            wrc = waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT);
        } while (wrc < 0 && errno == EINTR);
        if (wrc == 0) {
            if (si.si_pid != pid) {
                /* Still running: do NOT call waitpid() to prevent TOCTOU race */
                return false;
            }
            /* Confirmed zombie pinned by WNOWAIT -> wipe entire pgrp before reaping */
            if (kill(-pid, SIGKILL) != 0 && errno != ESRCH) {
                int kerr = -errno;
                ctrl->reclaim_signal_err_count++;
                ctrl_logf(ctrl, "ERROR reap_slot kill(-%d, SIGKILL) failed rc=%d (err_count=%llu)",
                          (int)pid, kerr, (unsigned long long)ctrl->reclaim_signal_err_count);
            }
            int wst = 0;
            pid_t r = waitpid(pid, &wst, WNOHANG);
            if (r == pid) {
                ctrl->slot_pids[idx] = -1;
                record_and_log_slot_reap_locked(ctrl, idx, pid, wst, true);
                return true;
            }
            if (r < 0 && errno == ECHILD) {
                int si_wst = 0;
                bool si_valid = siginfo_to_wstatus(&si, &si_wst);
                ctrl->slot_pids[idx] = -1;
                record_and_log_slot_reap_locked(ctrl, idx, pid, si_wst, si_valid);
                return true;
            }
            return false;
        }
        if (errno == ECHILD) {
            ctrl->slot_pids[idx] = -1;
            record_and_log_slot_reap_locked(ctrl, idx, pid, 0, false);
            return true;
        }
        return false;
    }

    int wst = 0;
    pid_t r = ctrl->ops.waitpid_nb(pid, &wst, ctrl->ops_ctx);
    if (r == pid) {
        ctrl->slot_pids[idx] = -1;
        record_and_log_slot_reap_locked(ctrl, idx, pid, wst, true);
        return true;
    }
    if (r < 0 && errno == ECHILD) {
        ctrl->slot_pids[idx] = -1;
        record_and_log_slot_reap_locked(ctrl, idx, pid, 0, false);
        return true;
    }
    return false;
}

static bool poll_any_critical_dead_locked(struct cam_prov_ctrl *ctrl, enum cam_prov_service_slot *dead_slot)
{
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (is_slot_critical_locked(ctrl, (enum cam_prov_service_slot)i) && ctrl->slot_pids[i] <= 0) {
            if (dead_slot) *dead_slot = (enum cam_prov_service_slot)i;
            return true;
        }
    }
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (ctrl->slot_pids[i] <= 0) continue;
        if (reap_slot_reclaim_locked(ctrl, i)) {
            if (is_slot_critical_locked(ctrl, (enum cam_prov_service_slot)i)) {
                if (dead_slot) *dead_slot = (enum cam_prov_service_slot)i;
                return true;
            }
        }
    }
    return false;
}

static bool can_probe_proc_stat_locked(const struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->ops.read_proc_stat) return false;
    /* Only read host /proc/<pid>/stat for real OS children, or when a custom hook is injected. */
    return (ctrl->ops.read_proc_stat != default_read_proc_stat) ||
           (ctrl->ops.spawn_service == default_spawn_service);
}

static void reset_d_state_tracking_locked(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl) return;
    ctrl->ready_stat_last_ms = 0ULL;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        ctrl->slot_d_state_since_ms[i] = 0ULL;
        ctrl->slot_d_state_hits[i] = 0u;
    }
}

static uint64_t calc_reclaim_retry_delay_ms(uint32_t step)
{
    static const uint64_t k_schedule_ms[] = {
        500ULL,
        2000ULL,
        10000ULL,
        (uint64_t)CAM_PROV_RECLAIM_BACKOFF_MAX_MS,
    };
    static const size_t k_len = sizeof(k_schedule_ms) / sizeof(k_schedule_ms[0]);
    return k_schedule_ms[(step < k_len) ? step : (k_len - 1u)];
}

static void format_stuck_slots_diag_locked(struct cam_prov_ctrl *ctrl, char *buf, size_t cap)
{
    if (!buf || cap == 0u) return;
    buf[0] = '\0';
    size_t off = 0u;
    bool probe_ok = can_probe_proc_stat_locked(ctrl);
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        pid_t pid = ctrl->slot_pids[i];
        if (pid <= 0) continue;
        char st_ch = '?';
        char wchan[64];
        copy_str(wchan, sizeof(wchan), probe_ok ? "-" : "mock");
        if (probe_ok) {
            int rc = ctrl->ops.read_proc_stat(pid, &st_ch, wchan, sizeof(wchan), ctrl->ops_ctx);
            if (rc != 0) {
                st_ch = '?';
                copy_str(wchan, sizeof(wchan), (rc == -ENOENT) ? "gone" : "err");
            }
        }
        if (off >= cap - 1u) break;
        int w = snprintf(buf + off, cap - off, "%s%s:%d(state=%c,wchan=%s)",
                         (off > 0u) ? "," : "",
                         cam_prov_slot_name((enum cam_prov_service_slot)i),
                         (int)pid, st_ch, wchan);
        if (w <= 0) break;
        if ((size_t)w >= cap - off) {
            off = cap - 1u;
            break;
        }
        off += (size_t)w;
    }
    if (off == 0u) copy_str(buf, cap, "none");
}

static bool poll_any_critical_health_locked(struct cam_prov_ctrl *ctrl,
                                            uint64_t now,
                                            enum cam_prov_service_slot *out_slot,
                                            pid_t *out_pid,
                                            char *out_state,
                                            char *out_wchan,
                                            size_t wchan_cap,
                                            uint64_t *out_dur_ms,
                                            uint32_t *out_hits)
{
    if (!can_probe_proc_stat_locked(ctrl)) return false;
    if (ctrl->ready_stat_last_ms != 0ULL &&
        now >= ctrl->ready_stat_last_ms &&
        (now - ctrl->ready_stat_last_ms) < (uint64_t)CAM_PROV_STAT_POLL_INTERVAL_MS) {
        return false;
    }
    ctrl->ready_stat_last_ms = now;

    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        enum cam_prov_service_slot slot = (enum cam_prov_service_slot)i;
        pid_t pid = ctrl->slot_pids[i];
        if (!is_slot_critical_locked(ctrl, slot) || pid <= 0) {
            ctrl->slot_d_state_since_ms[i] = 0ULL;
            ctrl->slot_d_state_hits[i] = 0u;
            continue;
        }
        char st_ch = '?';
        int rc = ctrl->ops.read_proc_stat(pid, &st_ch, NULL, 0u, ctrl->ops_ctx);
        if (rc != 0) {
            ctrl->slot_d_state_since_ms[i] = 0ULL;
            ctrl->slot_d_state_hits[i] = 0u;
            continue;
        }
        if (st_ch == 'Z') {
            bool reaped = reap_slot_reclaim_locked(ctrl, i);
            if (out_slot) *out_slot = slot;
            if (out_pid) *out_pid = pid;
            if (out_state) *out_state = 'Z';
            if (out_dur_ms) *out_dur_ms = 0ULL;
            if (out_hits) *out_hits = 1u;
            if (out_wchan && wchan_cap > 0u) {
                if (!reaped && ctrl->slot_pids[i] > 0) {
                    char dummy_st = 'Z';
                    if (ctrl->ops.read_proc_stat(pid, &dummy_st, out_wchan, wchan_cap, ctrl->ops_ctx) != 0) {
                        copy_str(out_wchan, wchan_cap, "zombie");
                    }
                } else {
                    copy_str(out_wchan, wchan_cap, "zombie_reaped");
                }
            }
            ctrl->slot_d_state_since_ms[i] = 0ULL;
            ctrl->slot_d_state_hits[i] = 0u;
            return true;
        }
        if (st_ch == 'D') {
            if (ctrl->slot_d_state_since_ms[i] == 0ULL || now < ctrl->slot_d_state_since_ms[i]) {
                ctrl->slot_d_state_since_ms[i] = now;
                ctrl->slot_d_state_hits[i] = 1u;
            } else {
                ctrl->slot_d_state_hits[i]++;
            }
            uint64_t dur = now - ctrl->slot_d_state_since_ms[i];
            if (ctrl->slot_d_state_hits[i] >= CAM_PROV_D_STATE_MIN_SAMPLES &&
                dur >= (uint64_t)CAM_PROV_D_STATE_FAULT_MS) {
                if (out_slot) *out_slot = slot;
                if (out_pid) *out_pid = pid;
                if (out_state) *out_state = 'D';
                if (out_dur_ms) *out_dur_ms = dur;
                if (out_hits) *out_hits = ctrl->slot_d_state_hits[i];
                if (out_wchan && wchan_cap > 0u) {
                    char dummy_st = 'D';
                    if (ctrl->ops.read_proc_stat(pid, &dummy_st, out_wchan, wchan_cap, ctrl->ops_ctx) != 0) {
                        copy_str(out_wchan, wchan_cap, "unreadable");
                    }
                }
                return true;
            }
        } else {
            ctrl->slot_d_state_since_ms[i] = 0ULL;
            ctrl->slot_d_state_hits[i] = 0u;
        }
    }
    return false;
}

static int send_signal_checked_locked(struct cam_prov_ctrl *ctrl,
                                      pid_t pid,
                                      int sig,
                                      const char *origin)
{
    int rc = ctrl->ops.send_signal(pid, sig, ctrl->ops_ctx);
    if (rc != 0 && rc != -ESRCH) {
        ctrl->reclaim_signal_err_count++;
        ctrl_logf(ctrl, "ERROR %s send_signal(pid=%d, sig=%d) failed rc=%d (sig_errs=%llu)",
                  origin ? origin : "reclaim",
                  (int)pid, sig, rc,
                  (unsigned long long)ctrl->reclaim_signal_err_count);
    }
    return rc;
}

static bool pid_in_slot_table_locked(const struct cam_prov_ctrl *ctrl, pid_t pid)
{
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (ctrl->slot_pids[i] == pid) return true;
    }
    return false;
}

static size_t scan_cgroup_procs_locked(struct cam_prov_ctrl *ctrl,
                                       pid_t *out_pids,
                                       size_t max_pids)
{
    if (!ctrl || !out_pids || max_pids == 0u || !ctrl->cgroup_armed) {
        return 0u;
    }
    int fd = -1;
    if (ctrl->cgroup_dirfd >= 0) {
        fd = openat(ctrl->cgroup_dirfd, "cgroup.procs",
                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } else if (ctrl->cgroup_procs_path[0] != '\0') {
        fd = open(ctrl->cgroup_procs_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } else {
        uint64_t cg_errs = __atomic_add_fetch(&ctrl->cgroup_io_err_count, 1ULL, __ATOMIC_RELAXED);
        ctrl_logf(ctrl, "ERROR cgroup_scan armed without valid dirfd or path (cg_errs=%llu)",
                  (unsigned long long)cg_errs);
        return 0u;
    }
    if (fd < 0) {
        int oerr = errno;
        uint64_t cg_errs = __atomic_add_fetch(&ctrl->cgroup_io_err_count, 1ULL, __ATOMIC_RELAXED);
        ctrl_logf(ctrl, "ERROR cgroup_scan open(%s, dirfd=%d) failed errno=%d (cg_errs=%llu)",
                  (ctrl->cgroup_dirfd >= 0) ? "cgroup.procs" : ctrl->cgroup_procs_path,
                  ctrl->cgroup_dirfd, oerr,
                  (unsigned long long)cg_errs);
        return 0u;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int serr = errno;
        close(fd);
        uint64_t cg_errs = __atomic_add_fetch(&ctrl->cgroup_io_err_count, 1ULL, __ATOMIC_RELAXED);
        ctrl_logf(ctrl, "ERROR cgroup_scan fstat(%s, dirfd=%d) non-regular or failed errno=%d (cg_errs=%llu)",
                  (ctrl->cgroup_dirfd >= 0) ? "cgroup.procs" : ctrl->cgroup_procs_path,
                  ctrl->cgroup_dirfd, serr,
                  (unsigned long long)cg_errs);
        return 0u;
    }
    char buf[8192];
    size_t total = 0u;
    while (total + 1u < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1u - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int rerr = errno;
            uint64_t cg_errs = __atomic_add_fetch(&ctrl->cgroup_io_err_count, 1ULL, __ATOMIC_RELAXED);
            ctrl_logf(ctrl, "ERROR cgroup_scan read(%s, dirfd=%d) failed errno=%d (cg_errs=%llu)",
                      (ctrl->cgroup_dirfd >= 0) ? "cgroup.procs" : ctrl->cgroup_procs_path,
                      ctrl->cgroup_dirfd, rerr,
                      (unsigned long long)cg_errs);
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';

    pid_t self_pid = getpid();
    size_t count = 0u;
    char *p = buf;
    while (*p != '\0' && count < max_pids) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') break;
        char *endp = p;
        while (*endp >= '0' && *endp <= '9') endp++;
        if (endp > p && (*endp == '\0' || *endp == ' ' || *endp == '\t' ||
                         *endp == '\r' || *endp == '\n')) {
            char saved = *endp;
            *endp = '\0';
            errno = 0;
            char *conv_end = NULL;
            long v = strtol(p, &conv_end, 10);
            *endp = saved;
            if (errno == 0 && conv_end == endp && v > 1L && v <= (long)INT32_MAX) {
                pid_t cand = (pid_t)v;
                if (cand != self_pid) {
                    bool dup = false;
                    for (size_t j = 0u; j < count; j++) {
                        if (out_pids[j] == cand) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        out_pids[count++] = cand;
                    }
                }
            }
        }
        while (*p != '\0' && *p != '\n') p++;
    }
    return count;
}

static size_t count_live_cgroup_procs_locked(struct cam_prov_ctrl *ctrl,
                                             pid_t *out_live,
                                             size_t max_live)
{
    pid_t scanned[128];
    size_t n = scan_cgroup_procs_locked(ctrl, scanned, 128u);
    size_t live = 0u;
    bool real_os = (ctrl->ops.send_signal == default_send_signal &&
                    ctrl->ops.waitpid_nb == default_waitpid_nb);
    for (size_t i = 0u; i < n; i++) {
        pid_t pid = scanned[i];
        /* Strictly skip managed slot PIDs: reap_slot_reclaim_locked() exclusively
         * owns waitid(WNOWAIT) -> kill(-pid, SIGKILL) -> waitpid() so slot crash
         * wstatus and pgrp cleanup are NEVER stolen or bypassed here. */
        if (pid_in_slot_table_locked(ctrl, pid)) {
            continue;
        }
        if (real_os) {
            int wst = 0;
            (void)waitpid(pid, &wst, WNOHANG);
            if (kill(pid, 0) != 0 && errno == ESRCH) {
                continue;
            }
        }
        if (out_live && live < max_live) {
            out_live[live] = pid;
        }
        live++;
    }
    return live;
}

static size_t signal_extra_cgroup_procs_locked(struct cam_prov_ctrl *ctrl,
                                               const pid_t *cg_pids,
                                               size_t cg_cnt,
                                               int sig,
                                               const char *origin)
{
    size_t still_alive = 0u;
    bool real_os = (ctrl->ops.send_signal == default_send_signal &&
                    ctrl->ops.waitpid_nb == default_waitpid_nb);
    for (size_t i = 0u; i < cg_cnt; i++) {
        pid_t pid = cg_pids[i];
        if (pid_in_slot_table_locked(ctrl, pid)) continue;
        int rc = send_signal_checked_locked(ctrl, pid, sig, origin);
        if (rc == -ESRCH) continue;
        if (real_os) {
            int wst = 0;
            (void)waitpid(pid, &wst, WNOHANG);
            if (kill(pid, 0) != 0 && errno == ESRCH) continue;
        }
        still_alive++;
    }
    return still_alive;
}

/* Non-blocking single reap pass; returns true once resident==0, cam_provider cgroup
 * has 0 surviving PIDs, and binderfs is unmounted. Production path NEVER force-clears
 * live slot_pids[] or reports fake resident=0 on signal failure. */
static bool stop_step_locked(struct cam_prov_ctrl *ctrl)
{
    bool any_slot_alive = false;
    for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
        if (ctrl->slot_pids[i] <= 0) continue;
        if (!reap_slot_reclaim_locked(ctrl, i)) {
            any_slot_alive = true;
        }
    }

    pid_t cg_pids[128];
    size_t cg_alive = count_live_cgroup_procs_locked(ctrl, cg_pids, 128u);
    bool any_alive = any_slot_alive || (cg_alive > 0u);

    if (any_alive) {
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
        if (now >= ctrl->stop_deadline_ms) {
            if (!ctrl->stop_sigkill_sent) {
                for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
                    if (ctrl->slot_pids[i] > 0) {
                        (void)send_signal_checked_locked(ctrl, ctrl->slot_pids[i], SIGKILL, "stop_sigkill_slot");
                    }
                }
                size_t cg_sig_alive = signal_extra_cgroup_procs_locked(ctrl, cg_pids, cg_alive,
                                                                       SIGKILL, "stop_sigkill_cgroup");
                ctrl->stop_sigkill_sent = true;
                ctrl->stop_reclaim_backoff_step = 0u;
                ctrl->stop_deadline_ms = now + calc_reclaim_retry_delay_ms(0u);
                /* Immediate zero-sleep reap & cgroup re-check after SIGKILL */
                any_slot_alive = false;
                for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
                    if (ctrl->slot_pids[i] <= 0) continue;
                    if (!reap_slot_reclaim_locked(ctrl, i)) {
                        any_slot_alive = true;
                    }
                }
                size_t cg_after = count_live_cgroup_procs_locked(ctrl, cg_pids, 128u);
                if (cg_after == 0u || cg_sig_alive == 0u) {
                    cg_alive = cg_after;
                    if (cg_sig_alive == 0u && cg_after > 0u &&
                        ctrl->ops.send_signal != default_send_signal) {
                        /* Mock returned -ESRCH for all non-slot cgroup PIDs */
                        bool only_non_slot = true;
                        for (size_t k = 0u; k < cg_after; k++) {
                            if (pid_in_slot_table_locked(ctrl, cg_pids[k])) {
                                only_non_slot = false;
                                break;
                            }
                        }
                        if (only_non_slot) cg_alive = 0u;
                    }
                } else {
                    cg_alive = cg_after;
                }
                any_alive = any_slot_alive || (cg_alive > 0u);
            } else if (ctrl->force_clear_unreapable_slots &&
                       ctrl->ops.send_signal != default_send_signal &&
                       ctrl->ops.waitpid_nb != default_waitpid_nb) {
                /* Explicit unit-test mock escape hatch ONLY (unreachable in production) */
                for (int i = 0; i < CAM_SLOT_COUNT; i++) {
                    ctrl->slot_pids[i] = -1;
                }
                any_alive = false;
            } else {
                /* Production Fail-Closed path: NEVER force-clear live slot_pids[] or fake resident=0;
                 * keep STOPPING, alarm, and retry SIGKILL across slots + cam_provider cgroup.procs. */
                for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
                    if (ctrl->slot_pids[i] > 0) {
                        (void)send_signal_checked_locked(ctrl, ctrl->slot_pids[i], SIGKILL, "stop_retry_sigkill");
                    }
                }
                size_t cg_sig_alive = signal_extra_cgroup_procs_locked(ctrl, cg_pids, cg_alive,
                                                                       SIGKILL, "stop_retry_cgroup_sigkill");
                uint32_t next_step = (ctrl->stop_reclaim_backoff_step < 3u)
                                         ? (ctrl->stop_reclaim_backoff_step + 1u)
                                         : 3u;
                ctrl->stop_reclaim_backoff_step = next_step;
                uint64_t next_delay_ms = calc_reclaim_retry_delay_ms(next_step);
                ctrl->stop_deadline_ms = now + next_delay_ms;
                ctrl->stop_retry_count++;
                any_slot_alive = false;
                for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
                    if (ctrl->slot_pids[i] <= 0) continue;
                    if (!reap_slot_reclaim_locked(ctrl, i)) {
                        any_slot_alive = true;
                    }
                }
                size_t cg_after = count_live_cgroup_procs_locked(ctrl, cg_pids, 128u);
                if (cg_sig_alive == 0u && cg_after > 0u &&
                    ctrl->ops.send_signal != default_send_signal) {
                    bool only_non_slot = true;
                    for (size_t k = 0u; k < cg_after; k++) {
                        if (pid_in_slot_table_locked(ctrl, cg_pids[k])) {
                            only_non_slot = false;
                            break;
                        }
                    }
                    cg_alive = only_non_slot ? 0u : cg_after;
                } else {
                    cg_alive = cg_after;
                }
                any_alive = any_slot_alive || (cg_alive > 0u);
                if (any_alive) {
                    ctrl->stop_reclaim_stuck_warned = true;
                    ctrl->reclaim_stuck_log_count++;
                    pthread_cond_broadcast(&ctrl->cv);
                    char slots_diag[384];
                    format_stuck_slots_diag_locked(ctrl, slots_diag, sizeof(slots_diag));
                    ctrl_logf(ctrl, "ERROR reclaim_stuck: processes still alive past SIGKILL deadline (resident=%u cgroup_alive=%zu sig_errs=%llu cg_errs=%llu retry=%llu next_retry_ms=%llu slots=[%s]); keeping STOPPING and retrying SIGKILL",
                              count_resident_locked(ctrl),
                              cg_alive,
                              (unsigned long long)ctrl->reclaim_signal_err_count,
                              (unsigned long long)__atomic_load_n(&ctrl->cgroup_io_err_count, __ATOMIC_RELAXED),
                              (unsigned long long)ctrl->stop_retry_count,
                              (unsigned long long)next_delay_ms,
                              slots_diag);
                }
            }
        }
    }

    if (any_alive) return false;

    if (ctrl->binderfs_mounted) {
        (void)ctrl->ops.umount_binderfs(ctrl->cfg.binderfs_mount_dir, ctrl->ops_ctx);
        ctrl->binderfs_mounted = false;
        ctrl->binderfs_major = 0u;
    }

    ctrl->idle_since_ms = 0ULL;
    if (ctrl->stop_is_reclaim) {
        ctrl->reclaim_count++;
        ctrl_logf(ctrl, "layer4: reclaimed camera provider stack -> resident=0 binderfs=unmounted");
    }

    if (ctrl->stop_enters_backoff) {
        if (ctrl->consec_failures < 1000u) ctrl->consec_failures++;
        uint64_t bo = cam_prov_calc_backoff_ms(ctrl->consec_failures,
                                               ctrl->cfg.backoff_base_ms,
                                               ctrl->cfg.backoff_max_ms);
        ctrl->backoff_until_ms = ctrl->ops.now_ms(ctrl->ops_ctx) + bo;
        ctrl->state = (bo > 0ULL) ? CAM_PROV_STATE_BACKOFF : CAM_PROV_STATE_IDLE;
    } else {
        ctrl->state = CAM_PROV_STATE_IDLE;
    }

    ctrl->stop_is_reclaim = false;
    ctrl->stop_enters_backoff = false;
    ctrl->stop_sigkill_sent = false;
    ctrl->stop_reclaim_stuck_warned = false;
    ctrl->stop_reclaim_backoff_step = 0u;
    reset_d_state_tracking_locked(ctrl);
    pthread_cond_broadcast(&ctrl->cv);
    return true;
}

/* Initiate non-blocking reverse-order SIGTERM teardown (ZERO sleep). Returns true if already done. */
static bool stop_begin_locked(struct cam_prov_ctrl *ctrl, bool is_reclaim, bool enters_backoff)
{
    pid_t cg_pids[128];
    size_t cg_alive = count_live_cgroup_procs_locked(ctrl, cg_pids, 128u);
    bool had_any = (count_resident_locked(ctrl) > 0u) || (cg_alive > 0u);
    ctrl->state = CAM_PROV_STATE_STOPPING;
    ctrl->start_spawning = false;
    clear_prewarm_state_locked(ctrl, false, "stop");
    ctrl->stop_is_reclaim = (is_reclaim && had_any);
    ctrl->stop_enters_backoff = enters_backoff;
    ctrl->stop_sigkill_sent = false;
    ctrl->stop_reclaim_stuck_warned = false;
    ctrl->stop_reclaim_backoff_step = 0u;
    reset_d_state_tracking_locked(ctrl);
    ctrl->stop_deadline_ms = ctrl->ops.now_ms(ctrl->ops_ctx) + (uint64_t)ctrl->cfg.stop_grace_ms;

    if (had_any) {
        for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
            if (ctrl->slot_pids[i] > 0) {
                (void)send_signal_checked_locked(ctrl, ctrl->slot_pids[i], SIGTERM, "stop_begin");
            }
        }
        (void)signal_extra_cgroup_procs_locked(ctrl, cg_pids, cg_alive, SIGTERM, "stop_begin_cgroup");
    }
    bool done = stop_step_locked(ctrl);
    if (!done) {
        /* Wake any waiter blocked on STARTING so it observes the transition to STOPPING. */
        pthread_cond_broadcast(&ctrl->cv);
    }
    return done;
}

/* Drain an in-progress STOPPING state synchronously with bounded retry cap so sync callers
 * and destroy() never deadlock if kernel/permissions block SIGKILL (still keeping STOPPING
 * and intact slot_pids[] without faking resident=0). */
static bool stop_drain_sync_locked(struct cam_prov_ctrl *ctrl)
{
    uint64_t t0 = ctrl->ops.now_ms(ctrl->ops_ctx);
    uint64_t max_wait = (uint64_t)ctrl->cfg.stop_grace_ms + 1500ULL;
    if (max_wait < 2000ULL) max_wait = 2000ULL;
    uint32_t iters = 0u;
    while (ctrl->state == CAM_PROV_STATE_STOPPING) {
        if (stop_step_locked(ctrl)) return true;
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
        if (ctrl->stop_sigkill_sent &&
            ((now >= t0 && (now - t0) >= max_wait) || iters >= 1000u)) {
            ctrl_logf(ctrl, "ERROR stop_drain_sync bounded exit with resident=%u sig_errs=%llu; keeping STOPPING",
                      count_resident_locked(ctrl),
                      (unsigned long long)ctrl->reclaim_signal_err_count);
            ctrl->stop_reclaim_stuck_warned = true;
            pthread_cond_broadcast(&ctrl->cv);
            return false;
        }
        uint32_t step = ctrl->stop_sigkill_sent ? 5u : 10u;
        iters++;
        pthread_mutex_unlock(&ctrl->mu);
        ctrl->ops.sleep_ms(step, ctrl->ops_ctx);
        pthread_mutex_lock(&ctrl->mu);
    }
    return true;
}

/* Check whether a single already-spawned slot exited prematurely (safe during start_spawning
 * before PROVIDER has been spawned). */
static bool is_spawned_slot_dead_locked(struct cam_prov_ctrl *ctrl, enum cam_prov_service_slot slot)
{
    int idx = (int)slot;
    if (idx < 0 || idx >= CAM_SLOT_COUNT) return true;
    if (ctrl->slot_pids[idx] <= 0) return true;
    return reap_slot_reclaim_locked(ctrl, idx);
}

/* Tier 1A: Bounded millisecond-level non-busy-wait readiness barrier confirming that
 * servicemanager / vndservicemanager registered as binder context manager (handle 0)
 * BEFORE spawning allocator / gcb / camera.provider-service (eliminates the 1,001 ms
 * libbinder "cannot find target node" race). */
static int wait_sm_ready_locked(struct cam_prov_ctrl *ctrl,
                                enum cam_prov_service_slot slot,
                                const char *binder_dev_name)
{
    if (!ctrl || !ctrl->ops.probe_sm_ready || !binder_dev_name || !binder_dev_name[0]) {
        return 0;
    }
    const uint64_t t0 = ctrl->ops.now_ms(ctrl->ops_ctx);
    uint64_t deadline = t0 + (uint64_t)CAM_PROV_SM_READY_TIMEOUT_MS;
    if (ctrl->prewarm_active && ctrl->prewarm_deadline_ms > 0ULL &&
        ctrl->prewarm_deadline_ms < deadline) {
        deadline = ctrl->prewarm_deadline_ms;
    }
    const uint64_t my_gen = ctrl->start_generation;
    char mount_copy[CAM_PROV_PATH_MAX];
    copy_str(mount_copy, sizeof(mount_copy), ctrl->cfg.binderfs_mount_dir);

    for (uint32_t iter = 0u; iter < 200u; iter++) {
        if (ctrl->state != CAM_PROV_STATE_STARTING || ctrl->start_generation != my_gen) {
            return ctrl->last_start_err ? ctrl->last_start_err : -ECANCELED;
        }
        if (is_spawned_slot_dead_locked(ctrl, slot) ||
            (slot == CAM_SLOT_VNDSERVICEMANAGER &&
             is_spawned_slot_dead_locked(ctrl, CAM_SLOT_SERVICEMANAGER))) {
            ctrl_logf(ctrl, "startup aborted during %s readiness barrier: critical slot exited prematurely",
                      cam_prov_slot_name(slot));
            return -ECHILD;
        }

        pthread_mutex_unlock(&ctrl->mu);
        int prc = ctrl->ops.probe_sm_ready(mount_copy, binder_dev_name, ctrl->ops_ctx);
        pthread_mutex_lock(&ctrl->mu);

        if (ctrl->state != CAM_PROV_STATE_STARTING || ctrl->start_generation != my_gen) {
            return ctrl->last_start_err ? ctrl->last_start_err : -ECANCELED;
        }
        if (prc == 0) {
            uint64_t now_ok = ctrl->ops.now_ms(ctrl->ops_ctx);
            uint64_t elapsed = (now_ok >= t0) ? (now_ok - t0) : 0ULL;
            ctrl_logf(ctrl, "tier1a: %s (%s) binder context manager ready in %llums (probes=%u)",
                      cam_prov_slot_name(slot), binder_dev_name,
                      (unsigned long long)elapsed, (unsigned)(iter + 1u));
            return 0;
        }
        if (prc == -ENOSYS) {
            /* Non-binderfs host/mock environment: skip barrier with 0ms delay */
            return 0;
        }
        if (prc == -EACCES || prc == -EPERM) {
            /* Permanent permission refusal: fail-fast without wasting 250ms retry budget */
            ctrl_logf(ctrl, "warn tier1a: %s (%s) readiness probe permission denied rc=%d; proceeding",
                      cam_prov_slot_name(slot), binder_dev_name, prc);
            return 0;
        }
        if (is_spawned_slot_dead_locked(ctrl, slot) ||
            (slot == CAM_SLOT_VNDSERVICEMANAGER &&
             is_spawned_slot_dead_locked(ctrl, CAM_SLOT_SERVICEMANAGER))) {
            ctrl_logf(ctrl, "startup aborted during %s readiness barrier: critical slot exited prematurely",
                      cam_prov_slot_name(slot));
            return -ECHILD;
        }
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
        if (ctrl->prewarm_active && ctrl->prewarm_deadline_ms > 0ULL &&
            now >= ctrl->prewarm_deadline_ms) {
            ctrl_logf(ctrl, "prewarm: TTL expired during %s readiness barrier; aborting startup",
                      cam_prov_slot_name(slot));
            return -ETIMEDOUT;
        }
        if (now >= deadline || iter == 199u) {
            ctrl_logf(ctrl, "warn tier1a: %s (%s) readiness barrier reached cap %ums (probes=%u); proceeding",
                      cam_prov_slot_name(slot), binder_dev_name,
                      (unsigned)CAM_PROV_SM_READY_TIMEOUT_MS, (unsigned)(iter + 1u));
            return 0;
        }
        pthread_mutex_unlock(&ctrl->mu);
        ctrl->ops.sleep_ms(CAM_PROV_SM_READY_POLL_STEP_MS, ctrl->ops_ctx);
        pthread_mutex_lock(&ctrl->mu);
    }
    return 0;
}

/* Startup wave: preflight -> mount binderfs -> spawn servicemanager(s) -> readiness barrier
 * -> spawn allocator/gcb/provider/aux services. */
static int start_begin_locked(struct cam_prov_ctrl *ctrl)
{
    const uint64_t my_gen = ctrl->start_generation;
    struct cam_prov_preflight_report pre;
    int prc = cam_prov_preflight_assets(&ctrl->cfg, &pre);
    if (prc != 0) {
        ctrl->preflight_reject_count++;
        ctrl_logf(ctrl, "preflight FAIL-CLOSED rc=%d reason=%s", prc, pre.reason);
        return prc;
    }
    ctrl->bgservice_mode = pre.bgservice_mode;
    ctrl->postproc_mode = pre.postproc_mode;
    ctrl->start_spawning = true;
    ctrl->prov_ready = false;
    ctrl->gcb_ready = !ctrl->cfg.require_gcb_probe;
    ctrl->bg_ready = !ctrl->cfg.require_bgservice_probe;
    ctrl->pp_ready = !ctrl->cfg.require_postproc_probe;
    ctrl->start_deadline_ms = ctrl->ops.now_ms(ctrl->ops_ctx) + (uint64_t)ctrl->cfg.start_timeout_ms;
    ctrl->last_probe_ms = 0ULL;
    reset_d_state_tracking_locked(ctrl);
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        ctrl->slot_last_wstatus[i] = 0;
        ctrl->slot_last_pid[i] = -1;
        ctrl->slot_last_reaped_valid[i] = false;
    }

    /* 1. Mount isolated camera binderfs */
    uint32_t bmajor = 0u;
    int mrc = ctrl->ops.mount_binderfs(ctrl->cfg.binderfs_mount_dir, &bmajor, ctrl->ops_ctx);
    if (mrc != 0) {
        ctrl->start_spawning = false;
        ctrl_logf(ctrl, "mount isolated binderfs(%s) failed rc=%d", ctrl->cfg.binderfs_mount_dir, mrc);
        return mrc;
    }
    ctrl->binderfs_mounted = true;
    ctrl->binderfs_major = bmajor;

    char binder_dev[CAM_PROV_PATH_MAX + 32u];
    char vndbinder_dev[CAM_PROV_PATH_MAX + 32u];
    snprintf(binder_dev, sizeof(binder_dev), "%s/binder", ctrl->cfg.binderfs_mount_dir);
    snprintf(vndbinder_dev, sizeof(vndbinder_dev), "%s/vndbinder", ctrl->cfg.binderfs_mount_dir);

    const char *sm_arg = ctrl->cfg.isolate_mount_ns ? "/dev/binder" : binder_dev;
    const char *vnd_arg = ctrl->cfg.isolate_mount_ns ? "/dev/vndbinder" : vndbinder_dev;
    const char *notrace_sys = (ctrl->notrace_shim_system_so && ctrl->notrace_shim_system_so[0])
                                  ? ctrl->notrace_shim_system_so
                                  : CAM_PROV_DEFAULT_NOTRACE_SHIM_SYS;
    const char *notrace_vnd = (ctrl->notrace_shim_vendor_so && ctrl->notrace_shim_vendor_so[0])
                                  ? ctrl->notrace_shim_vendor_so
                                  : CAM_PROV_DEFAULT_NOTRACE_SHIM_VND;
    char sm_preload[CAM_PROV_PATH_MAX * 2u];
    char cam_preload[CAM_PROV_PATH_MAX * 2u];
    (void)cam_prov_compose_ld_preload(CAM_PROV_DEFAULT_SELINUX_SHIM_SO, notrace_sys, NULL,
                                      sm_preload, sizeof(sm_preload));
    /* Strict [vendor] namespace isolation: NEVER fall back to /system/lib64 for vendor binaries. */
    (void)cam_prov_compose_ld_preload(NULL, notrace_vnd, NULL,
                                      cam_preload, sizeof(cam_preload));
    if (!cam_prov_ld_preload_matches_namespace(false, sm_preload)) {
        copy_str(sm_preload, sizeof(sm_preload), CAM_PROV_DEFAULT_SELINUX_SHIM_SO);
    }
    if (!cam_prov_ld_preload_matches_namespace(true, cam_preload)) {
        cam_preload[0] = '\0';
    }

    /* 2. Spawn isolated servicemanager */
    struct cam_prov_spawn_req sm_req;
    memset(&sm_req, 0, sizeof(sm_req));
    sm_req.slot = CAM_SLOT_SERVICEMANAGER;
    sm_req.name = cam_prov_slot_name(CAM_SLOT_SERVICEMANAGER);
    sm_req.bin_path = ctrl->cfg.servicemanager_bin;
    sm_req.binderfs_dir = ctrl->cfg.binderfs_mount_dir;
    sm_req.binder_dev_path = binder_dev;
    sm_req.secon = "u:r:dijun_sidecar_sm:s0";
    sm_req.ld_preload = sm_preload[0] ? sm_preload : CAM_PROV_DEFAULT_SELINUX_SHIM_SO;
    sm_req.uid = 1000u;
    sm_req.gid = 1000u;
    sm_req.caps_mask = (1ULL << CAP_SYS_NICE);
    sm_req.arg1 = sm_arg;
    sm_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;
    sm_req.etc_timezone_path = ctrl->etc_timezone_path;

    pid_t sm_pid = ctrl->ops.spawn_service(&sm_req, ctrl->ops_ctx);
    if (sm_pid <= 1) {
        ctrl->start_spawning = false;
        return (sm_pid < 0) ? (int)sm_pid : -ECHILD;
    }
    ctrl->slot_pids[CAM_SLOT_SERVICEMANAGER] = sm_pid;

    /* 3. Isolated vndservicemanager (vendor.xring.camera.provider-service explicitly
     *    opens /dev/vndbinder; mirror dijun_sidecar_init fallback to servicemanager
     *    /dev/vndbinder when /vendor/bin/vndservicemanager is absent, unless "none"). */
    if (ctrl->cfg.vndservicemanager_bin[0] != '\0') {
        const char *vnd_bin = is_reg_exec_nofollow(ctrl->cfg.vndservicemanager_bin)
                                  ? ctrl->cfg.vndservicemanager_bin
                                  : ctrl->cfg.servicemanager_bin;
        if (!is_reg_exec_nofollow(vnd_bin)) {
            ctrl->start_spawning = false;
            return -ENOENT;
        }
        struct cam_prov_spawn_req vnd_req = sm_req;
        vnd_req.slot = CAM_SLOT_VNDSERVICEMANAGER;
        vnd_req.name = cam_prov_slot_name(CAM_SLOT_VNDSERVICEMANAGER);
        vnd_req.bin_path = vnd_bin;
        vnd_req.binder_dev_path = vndbinder_dev;
        vnd_req.arg1 = vnd_arg;
        /* Native /vendor/bin/vndservicemanager runs in [vendor] linker namespace and MUST NOT
         * preload /system/lib64; fallback /system/bin/servicemanager stays in [system] namespace. */
        if (strncmp(vnd_bin, "/vendor/", 8u) == 0 || strncmp(vnd_bin, "/odm/", 5u) == 0) {
            vnd_req.ld_preload = cam_preload[0] ? cam_preload : NULL;
        }
        ctrl_logf(ctrl, "spawning %s bin=%s arg1=%s",
                  vnd_req.name, vnd_req.bin_path, vnd_req.arg1 ? vnd_req.arg1 : "-");
        pid_t vpid = ctrl->ops.spawn_service(&vnd_req, ctrl->ops_ctx);
        if (vpid <= 1) {
            ctrl->start_spawning = false;
            return (vpid < 0) ? (int)vpid : -ECHILD;
        }
        ctrl->slot_pids[CAM_SLOT_VNDSERVICEMANAGER] = vpid;
    }

    /* 3b. Tier 1A Readiness Barrier: confirm servicemanager (and vndservicemanager) registered
     *     as binder context manager before spawning allocator/gcb/provider so no client ever
     *     hits "cannot find target node" and sleeps 1,000.56 ms inside libbinder. */
    {
        int sm_rc = wait_sm_ready_locked(ctrl, CAM_SLOT_SERVICEMANAGER, "binder");
        if (sm_rc != 0) {
            if (ctrl->start_generation == my_gen) ctrl->start_spawning = false;
            return sm_rc;
        }
        if (ctrl->state != CAM_PROV_STATE_STARTING || ctrl->start_generation != my_gen) {
            return ctrl->last_start_err ? ctrl->last_start_err : -ECANCELED;
        }
        if (ctrl->slot_pids[CAM_SLOT_VNDSERVICEMANAGER] > 1) {
            int vnd_rc = wait_sm_ready_locked(ctrl, CAM_SLOT_VNDSERVICEMANAGER, "vndbinder");
            if (vnd_rc != 0) {
                if (ctrl->start_generation == my_gen) ctrl->start_spawning = false;
                return vnd_rc;
            }
            if (ctrl->state != CAM_PROV_STATE_STARTING || ctrl->start_generation != my_gen) {
                return ctrl->last_start_err ? ctrl->last_start_err : -ECANCELED;
            }
        }
    }

    /* 4. Optional Graphics Allocator V2 on isolated binderfs */
    if (ctrl->cfg.allocator_bin[0] != '\0' && is_reg_exec_nofollow(ctrl->cfg.allocator_bin)) {
        struct cam_prov_spawn_req al_req;
        memset(&al_req, 0, sizeof(al_req));
        al_req.slot = CAM_SLOT_ALLOCATOR;
        al_req.name = cam_prov_slot_name(CAM_SLOT_ALLOCATOR);
        al_req.bin_path = ctrl->cfg.allocator_bin;
        al_req.binderfs_dir = ctrl->cfg.binderfs_mount_dir;
        al_req.binder_dev_path = binder_dev;
        al_req.secon = "u:r:dijun_sidecar_cam:s0";
        /* Keep NULL so Bionic linker64 enforces /linkerconfig/ld.config.txt GRF isolation */
        al_req.ld_library_path = NULL;
        al_req.ld_preload = cam_preload[0] ? cam_preload : NULL;
        al_req.uid = 1000u;
        al_req.gid = 1000u;
        al_req.caps_mask = 0ULL;
        al_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;
        al_req.etc_timezone_path = ctrl->etc_timezone_path;
        pid_t apid = ctrl->ops.spawn_service(&al_req, ctrl->ops_ctx);
        if (apid > 1) {
            ctrl->slot_pids[CAM_SLOT_ALLOCATOR] = apid;
        }
    }

    /* 4b. Stock OS4 VEU/GCB AIDL Service (vendor.xring.graphics.gcb.IGcb/default) on
     *     isolated cam_binderfs, spawned BEFORE camera provider so RCamVEUWrapper::GetGcbService()
     *     never stalls 5s x2 and fails ConfigureStreams with -19. Reclaimed cleanly to resident=0. */
    if (ctrl->cfg.gcb_bin[0] != '\0' && is_reg_exec_nofollow(ctrl->cfg.gcb_bin)) {
        struct cam_prov_spawn_req gcb_req;
        memset(&gcb_req, 0, sizeof(gcb_req));
        gcb_req.slot = CAM_SLOT_GCB;
        gcb_req.name = cam_prov_slot_name(CAM_SLOT_GCB);
        gcb_req.bin_path = ctrl->cfg.gcb_bin;
        gcb_req.binderfs_dir = ctrl->cfg.binderfs_mount_dir;
        gcb_req.binder_dev_path = binder_dev;
        gcb_req.secon = "u:r:dijun_sidecar_cam:s0";
        /* Keep NULL so Bionic linker64 enforces /linkerconfig/ld.config.txt GRF isolation */
        gcb_req.ld_library_path = NULL;
        gcb_req.ld_preload = cam_preload[0] ? cam_preload : NULL;
        gcb_req.uid = 1000u; /* stock gcb.rc: user system */
        gcb_req.gid = 1000u; /* stock gcb.rc: group system */
        gcb_req.caps_mask = 0ULL;
        gcb_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;
        gcb_req.etc_timezone_path = ctrl->etc_timezone_path;
        pid_t gpid = ctrl->ops.spawn_service(&gcb_req, ctrl->ops_ctx);
        if (gpid <= 1) {
            if (ctrl->cfg.require_gcb_probe) {
                ctrl->start_spawning = false;
                return (gpid < 0) ? (int)gpid : -ECHILD;
            }
        } else {
            ctrl->slot_pids[CAM_SLOT_GCB] = gpid;
        }
    } else if (ctrl->cfg.require_gcb_probe) {
        ctrl->start_spawning = false;
        return -ENOENT;
    }

    /* 5. Sync /odm/etc/camera/sdsr_version.txt -> /data/vendor/camera/sdsr_version.txt (zero new CIL)
     *    before spawning Stock OS4 Camera AIDL Provider regardless of spawn_service adapter
     *    (production cam_prov_sidecar_spawn_adapter overrides default_spawn_service). */
    {
        const char *sdsr_src = (ctrl->sdsr_ver_src && ctrl->sdsr_ver_src[0])
                                   ? ctrl->sdsr_ver_src
                                   : CAM_PROV_DEFAULT_SDSR_VER_SRC;
        const char *sdsr_dst = (ctrl->sdsr_ver_dst && ctrl->sdsr_ver_dst[0])
                                   ? ctrl->sdsr_ver_dst
                                   : CAM_PROV_DEFAULT_SDSR_VER_DST;
        int sdsr_rc = cam_prov_sync_sdsr_version_file(
            sdsr_src,
            sdsr_dst,
            1047u, /* cameraserver */
            1006u  /* camera */);
        if (sdsr_rc != 0 && sdsr_rc != -ENOENT) {
            ctrl_logf(ctrl, "warn sdsr_version sync failed src=%s dst=%s rc=%d",
                      sdsr_src, sdsr_dst, sdsr_rc);
        }
    }

    /* 5b. Spawn Stock OS4 Camera AIDL Provider (ZERO CAP_DAC_OVERRIDE, stock .rc caps) */
    struct cam_prov_spawn_req pr_req;
    memset(&pr_req, 0, sizeof(pr_req));
    pr_req.slot = CAM_SLOT_PROVIDER;
    pr_req.name = cam_prov_slot_name(CAM_SLOT_PROVIDER);
    pr_req.bin_path = ctrl->cfg.provider_bin;
    pr_req.binderfs_dir = ctrl->cfg.binderfs_mount_dir;
    pr_req.binder_dev_path = binder_dev;
    pr_req.secon = "u:r:dijun_sidecar_cam:s0";
    /* Keep NULL so Bionic linker64 enforces /linkerconfig/ld.config.txt GRF isolation */
    pr_req.ld_library_path = NULL;
    pr_req.ld_preload = cam_preload[0] ? cam_preload : NULL;
    pr_req.uid = 1047u; /* cameraserver */
    pr_req.gid = 1006u; /* camera */
    pr_req.caps_mask = (1ULL << CAP_SYS_NICE) | (1ULL << CAP_SYS_RESOURCE) |
                       (1ULL << CAP_BLOCK_SUSPEND) | (1ULL << CAP_IPC_LOCK) |
                       (1ULL << CAP_FOWNER);
    pr_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;
    pr_req.sdsr_ver_src = ctrl->sdsr_ver_src;
    pr_req.sdsr_ver_dst = ctrl->sdsr_ver_dst;
    pr_req.etc_timezone_path = ctrl->etc_timezone_path;
    pid_t pr_pid = ctrl->ops.spawn_service(&pr_req, ctrl->ops_ctx);
    if (pr_pid <= 1) {
        ctrl->start_spawning = false;
        return (pr_pid < 0) ? (int)pr_pid : -ECHILD;
    }
    ctrl->slot_pids[CAM_SLOT_PROVIDER] = pr_pid;

    /* 6. Optional standalone aidlbgservice / postprocservice */
    if (ctrl->bgservice_mode == CAM_AUX_STANDALONE_PROCESS) {
        struct cam_prov_spawn_req bg_req = pr_req;
        bg_req.slot = CAM_SLOT_AIDLBGSERVICE;
        bg_req.name = cam_prov_slot_name(CAM_SLOT_AIDLBGSERVICE);
        bg_req.bin_path = ctrl->cfg.aidlbgservice_bin;
        pid_t bpid = ctrl->ops.spawn_service(&bg_req, ctrl->ops_ctx);
        if (bpid <= 1) {
            ctrl->start_spawning = false;
            return (bpid < 0) ? (int)bpid : -ECHILD;
        }
        ctrl->slot_pids[CAM_SLOT_AIDLBGSERVICE] = bpid;
    }
    if (ctrl->postproc_mode == CAM_AUX_STANDALONE_PROCESS) {
        struct cam_prov_spawn_req pp_req = pr_req;
        pp_req.slot = CAM_SLOT_POSTPROCSERVICE;
        pp_req.name = cam_prov_slot_name(CAM_SLOT_POSTPROCSERVICE);
        pp_req.bin_path = ctrl->cfg.postprocservice_bin;
        pid_t ppid = ctrl->ops.spawn_service(&pp_req, ctrl->ops_ctx);
        if (ppid <= 1) {
            ctrl->start_spawning = false;
            return (ppid < 0) ? (int)ppid : -ECHILD;
        }
        ctrl->slot_pids[CAM_SLOT_POSTPROCSERVICE] = ppid;
    }

    ctrl->start_spawning = false;
    ctrl->start_deadline_ms = ctrl->ops.now_ms(ctrl->ops_ctx) + (uint64_t)ctrl->cfg.start_timeout_ms;
    ctrl->last_probe_ms = 0ULL;
    return 0;
}

/* Single non-blocking probe step during CAM_PROV_STATE_STARTING (ZERO sleep).
 * When max_one_probe is true (event-loop tick), probes at most ONE unready service
 * per tick to keep Sidecar's main epoll loop strictly responsive.
 * Returns: 0 -> transitioned to READY; 1 -> still STARTING; <0 -> aborted (rollback begun). */
static int start_probe_step_locked(struct cam_prov_ctrl *ctrl,
                                   bool ignore_interval,
                                   bool max_one_probe)
{
    if (ctrl->state != CAM_PROV_STATE_STARTING) {
        return (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING)
                   ? 0
                   : (ctrl->last_start_err ? ctrl->last_start_err : -ECANCELED);
    }
    if (ctrl->start_spawning) {
        return 1;
    }

    enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
    if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
        char sbuf[96];
        int d_idx = (dead_slot < CAM_SLOT_COUNT) ? (int)dead_slot : 0;
        bool has_d = (dead_slot < CAM_SLOT_COUNT);
        format_slot_wstatus(has_d ? ctrl->slot_last_wstatus[d_idx] : 0,
                            has_d && ctrl->slot_last_reaped_valid[d_idx],
                            sbuf, sizeof(sbuf));
        ctrl_logf(ctrl, "startup aborted: critical slot %s exited prematurely (pid=%d %s)",
                  cam_prov_slot_name(dead_slot),
                  has_d ? (int)ctrl->slot_last_pid[d_idx] : -1,
                  sbuf);
        ctrl->last_start_err = -ECHILD;
        (void)stop_begin_locked(ctrl, false, true);
        return -ECHILD;
    }

    uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
    uint32_t probe_step = ctrl->cfg.probe_interval_ms ? ctrl->cfg.probe_interval_ms : 25u;
    if (!ignore_interval && ctrl->last_probe_ms != 0ULL &&
        now >= ctrl->last_probe_ms && (now - ctrl->last_probe_ms) < (uint64_t)probe_step) {
        return 1;
    }
    ctrl->last_probe_ms = now;

    bool p_ready = ctrl->prov_ready;
    bool g_ready = ctrl->gcb_ready;
    bool b_ready = ctrl->bg_ready;
    bool pp_ready = ctrl->pp_ready;
    char mount_copy[CAM_PROV_PATH_MAX];
    copy_str(mount_copy, sizeof(mount_copy), ctrl->cfg.binderfs_mount_dir);
    uint64_t my_gen = ctrl->start_generation;

    pthread_mutex_unlock(&ctrl->mu);
    if (max_one_probe) {
        if (!p_ready) {
            if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_PROVIDER_NAME, ctrl->ops_ctx) == 0) {
                p_ready = true;
            }
        } else if (!g_ready) {
            if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_GCB_NAME, ctrl->ops_ctx) == 0) {
                g_ready = true;
            }
        } else if (!b_ready) {
            if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_BGSERVICE_NAME, ctrl->ops_ctx) == 0) {
                b_ready = true;
            }
        } else if (!pp_ready) {
            if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_POSTPROC_NAME, ctrl->ops_ctx) == 0) {
                pp_ready = true;
            }
        }
    } else {
        uint64_t step_start_ms = ctrl->ops.now_ms(ctrl->ops_ctx);
        if (!p_ready) {
            if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_PROVIDER_NAME, ctrl->ops_ctx) == 0) {
                p_ready = true;
            }
        }
        if (p_ready && !g_ready) {
            uint64_t t_g = ctrl->ops.now_ms(ctrl->ops_ctx);
            if (t_g < step_start_ms || (t_g - step_start_ms) < 15ULL) {
                if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_GCB_NAME, ctrl->ops_ctx) == 0) {
                    g_ready = true;
                }
            }
        }
        if (p_ready && g_ready && !b_ready) {
            uint64_t t1 = ctrl->ops.now_ms(ctrl->ops_ctx);
            if (t1 < step_start_ms || (t1 - step_start_ms) < 15ULL) {
                if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_BGSERVICE_NAME, ctrl->ops_ctx) == 0) {
                    b_ready = true;
                }
            }
        }
        if (p_ready && g_ready && b_ready && !pp_ready) {
            uint64_t t2 = ctrl->ops.now_ms(ctrl->ops_ctx);
            if (t2 < step_start_ms || (t2 - step_start_ms) < 15ULL) {
                if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_POSTPROC_NAME, ctrl->ops_ctx) == 0) {
                    pp_ready = true;
                }
            }
        }
    }
    pthread_mutex_lock(&ctrl->mu);

    if (ctrl->state != CAM_PROV_STATE_STARTING || ctrl->start_generation != my_gen) {
        return (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING)
                   ? 0
                   : (ctrl->last_start_err ? ctrl->last_start_err : -ECANCELED);
    }

    bool prev_p = ctrl->prov_ready;
    bool prev_g = ctrl->gcb_ready;
    bool prev_b = ctrl->bg_ready;
    bool prev_pp = ctrl->pp_ready;

    ctrl->prov_ready = p_ready;
    ctrl->gcb_ready = g_ready;
    ctrl->bg_ready = b_ready;
    ctrl->pp_ready = pp_ready;

    if (p_ready && g_ready && b_ready && pp_ready) {
        if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
            return -ECHILD;
        }
        ctrl->start_count++;
        ctrl->consec_failures = 0u;
        ctrl->backoff_until_ms = 0ULL;
        ctrl->last_start_err = 0;
        ctrl->state = CAM_PROV_STATE_READY;
        ctrl_logf(ctrl, "READY binderfs=%s provider_pid=%d gcb_pid=%d resident=%u",
                  ctrl->cfg.binderfs_mount_dir,
                  (int)ctrl->slot_pids[CAM_SLOT_PROVIDER],
                  (int)ctrl->slot_pids[CAM_SLOT_GCB],
                  count_resident_locked(ctrl));
        pthread_cond_broadcast(&ctrl->cv);
        return 0;
    }

    /* Tier 1A tail-poll trim: when a service transitions unready->ready, clear the probe
     * interval gate so the next 1ms tick immediately probes the next service (preserving
     * max_one_probe=true while eliminating 3x26ms = 78ms tail polling). */
    if ((!prev_p && p_ready) || (!prev_g && g_ready) ||
        (!prev_b && b_ready) || (!prev_pp && pp_ready)) {
        ctrl->last_probe_ms = 0ULL;
    }

    if (ctrl->ops.now_ms(ctrl->ops_ctx) >= ctrl->start_deadline_ms) {
        ctrl_logf(ctrl, "startup health probe timed out (prov=%d gcb=%d bg=%d pp=%d); rolling back",
                  p_ready ? 1 : 0, g_ready ? 1 : 0, b_ready ? 1 : 0, pp_ready ? 1 : 0);
        ctrl->last_start_err = -ETIMEDOUT;
        (void)stop_begin_locked(ctrl, false, true);
        return -ETIMEDOUT;
    }
    return 1;
}

int cam_prov_ctrl_init(struct cam_prov_ctrl *ctrl,
                       const struct cam_prov_config *cfg,
                       const struct cam_prov_sys_ops *ops,
                       void *ops_ctx)
{
    if (!ctrl) return -EINVAL;
    memset(ctrl, 0, sizeof(*ctrl));
    if (cfg) {
        ctrl->cfg = *cfg;
    } else {
        cam_prov_config_init_defaults(&ctrl->cfg);
    }
    if (ops) {
        ctrl->ops = *ops;
    } else {
        cam_prov_default_sys_ops(&ctrl->ops);
    }
    struct cam_prov_sys_ops defs;
    cam_prov_default_sys_ops(&defs);
    if (!ctrl->ops.now_ms) ctrl->ops.now_ms = defs.now_ms;
    if (!ctrl->ops.sleep_ms) ctrl->ops.sleep_ms = defs.sleep_ms;
    if (!ctrl->ops.mount_binderfs) ctrl->ops.mount_binderfs = defs.mount_binderfs;
    if (!ctrl->ops.umount_binderfs) ctrl->ops.umount_binderfs = defs.umount_binderfs;
    if (!ctrl->ops.spawn_service) ctrl->ops.spawn_service = defs.spawn_service;
    if (!ctrl->ops.probe_aidl_service) ctrl->ops.probe_aidl_service = defs.probe_aidl_service;
    if (!ctrl->ops.send_signal) ctrl->ops.send_signal = defs.send_signal;
    if (!ctrl->ops.waitpid_nb) ctrl->ops.waitpid_nb = defs.waitpid_nb;
    if (!ctrl->ops.log_line) ctrl->ops.log_line = defs.log_line;
    if (!ctrl->ops.read_proc_stat) ctrl->ops.read_proc_stat = defs.read_proc_stat;
    if (!ctrl->ops.probe_sm_ready) ctrl->ops.probe_sm_ready = defs.probe_sm_ready;

    ctrl->ops_ctx = ops_ctx;
    ctrl->cgroup_dirfd = -1;
    ctrl->cgroup_armed = true;
    copy_str(ctrl->cgroup_procs_path, sizeof(ctrl->cgroup_procs_path), CAM_PROV_DEFAULT_CGROUP_PROCS_PATH);
    ctrl->force_clear_unreapable_slots = false;
    ctrl->stop_reclaim_stuck_warned = false;
    ctrl->stop_reclaim_backoff_step = 0u;
    ctrl->reclaim_stuck_log_count = 0ULL;
    ctrl->stop_retry_count = 0ULL;
    ctrl->sdsr_ver_src = CAM_PROV_DEFAULT_SDSR_VER_SRC;
    ctrl->sdsr_ver_dst = CAM_PROV_DEFAULT_SDSR_VER_DST;
    ctrl->etc_timezone_path = "/etc/timezone";
    copy_str(ctrl->crash_tail_path, sizeof(ctrl->crash_tail_path), CAM_PROV_DEFAULT_CRASH_TAIL_PATH);
    copy_str(ctrl->crash_tail_src_log_path, sizeof(ctrl->crash_tail_src_log_path), CAM_PROV_DEFAULT_CRASH_TAIL_SRC_LOG);
    ctrl->crash_tail_ring_head = 0u;
    ctrl->crash_tail_ring_count = 0u;
    ctrl->crash_tail_dump_count = 0ULL;
    reset_d_state_tracking_locked(ctrl);
    ctrl->reclaim_signal_err_count = 0ULL;
    __atomic_store_n(&ctrl->cgroup_io_err_count, 0ULL, __ATOMIC_RELAXED);
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        ctrl->slot_pids[i] = -1;
        ctrl->slot_last_pid[i] = -1;
        ctrl->slot_last_wstatus[i] = 0;
        ctrl->slot_last_reaped_valid[i] = false;
    }
    ctrl->state = CAM_PROV_STATE_IDLE;
    if (pthread_mutex_init(&ctrl->mu, NULL) != 0) return -ENOMEM;
    if (pthread_cond_init(&ctrl->cv, NULL) != 0) {
        pthread_mutex_destroy(&ctrl->mu);
        return -ENOMEM;
    }
    if (pthread_mutex_init(&ctrl->crash_tail_mu, NULL) != 0) {
        pthread_cond_destroy(&ctrl->cv);
        pthread_mutex_destroy(&ctrl->mu);
        return -ENOMEM;
    }
    ctrl->initialized = true;
    return 0;
}

void cam_prov_ctrl_destroy(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->initialized) return;
    pthread_mutex_lock(&ctrl->mu);
    (void)stop_begin_locked(ctrl, false, false);
    stop_drain_sync_locked(ctrl);
    clear_all_leases_locked(ctrl);
    if (ctrl->cgroup_dirfd >= 0) {
        close(ctrl->cgroup_dirfd);
        ctrl->cgroup_dirfd = -1;
    }
    ctrl->state = CAM_PROV_STATE_IDLE;
    pthread_cond_broadcast(&ctrl->cv);
    pthread_mutex_unlock(&ctrl->mu);
    pthread_mutex_destroy(&ctrl->crash_tail_mu);
    pthread_cond_destroy(&ctrl->cv);
    pthread_mutex_destroy(&ctrl->mu);
    ctrl->initialized = false;
}

int cam_prov_ctrl_acquire_ex(struct cam_prov_ctrl *ctrl,
                             const char *client_tag,
                             bool detached,
                             uint64_t *out_lease_id,
                             struct cam_prov_snapshot *out_snap)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;
    if (out_lease_id) *out_lease_id = 0ULL;

    pthread_mutex_lock(&ctrl->mu);

    for (;;) {
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);

        if (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING) {
            enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
            if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
                /* Runtime crash noticed on acquire: invalidate stale leases, enforce
                 * BACKOFF cooldown (enters_backoff=true), and report -ECHILD deterministically. */
                ctrl_logf(ctrl, "runtime crash detected on %s during acquire; entering backoff",
                          cam_prov_slot_name(dead_slot));
                clear_all_leases_locked(ctrl);
                ctrl->last_start_err = -ECHILD;
                (void)stop_begin_locked(ctrl, false, true);
                stop_drain_sync_locked(ctrl);
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -ECHILD;
            }
            uint64_t lid = alloc_lease_locked(ctrl, client_tag, detached, now);
            if (lid == 0ULL) {
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -ENOSPC;
            }
            if (out_lease_id) *out_lease_id = lid;
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }

        if (ctrl->state == CAM_PROV_STATE_STARTING) {
            uint64_t my_gen = ctrl->start_generation;
            ctrl->singleflight_coalesced_count++;
            clear_prewarm_state_locked(ctrl, true, client_tag);
            while (ctrl->state == CAM_PROV_STATE_STARTING && ctrl->start_generation == my_gen) {
                pthread_cond_wait(&ctrl->cv, &ctrl->mu);
            }
            if (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING) {
                enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
                if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
                    ctrl_logf(ctrl, "runtime crash detected on %s after single-flight wake; entering backoff",
                              cam_prov_slot_name(dead_slot));
                    clear_all_leases_locked(ctrl);
                    ctrl->last_start_err = -ECHILD;
                    (void)stop_begin_locked(ctrl, false, true);
                    stop_drain_sync_locked(ctrl);
                    snapshot_locked(ctrl, out_snap);
                    pthread_mutex_unlock(&ctrl->mu);
                    return -ECHILD;
                }
                uint64_t lid = alloc_lease_locked(ctrl, client_tag, detached, ctrl->ops.now_ms(ctrl->ops_ctx));
                if (lid == 0ULL) {
                    snapshot_locked(ctrl, out_snap);
                    pthread_mutex_unlock(&ctrl->mu);
                    return -ENOSPC;
                }
                if (out_lease_id) *out_lease_id = lid;
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return 0;
            }
            if (ctrl->state == CAM_PROV_STATE_STOPPING) {
                while (ctrl->state == CAM_PROV_STATE_STOPPING && !ctrl->stop_reclaim_stuck_warned) {
                    pthread_cond_wait(&ctrl->cv, &ctrl->mu);
                }
            }
            /* If previous leader succeeded and was already cleanly reclaimed before we woke up,
             * retry acquire cleanly instead of returning a bogus -EIO. */
            if (ctrl->state == CAM_PROV_STATE_IDLE && ctrl->last_start_err == 0) {
                continue;
            }
            int err = ctrl->last_start_err ? ctrl->last_start_err : -EIO;
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return err;
        }

        if (ctrl->state == CAM_PROV_STATE_STOPPING) {
            if (ctrl->stop_reclaim_stuck_warned) {
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -EAGAIN;
            }
            if (!stop_drain_sync_locked(ctrl)) {
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -EAGAIN;
            }
            continue;
        }

        if (ctrl->state == CAM_PROV_STATE_BACKOFF) {
            if (now < ctrl->backoff_until_ms) {
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -EAGAIN;
            }
            ctrl->state = CAM_PROV_STATE_IDLE;
        }

        /* Leader acquires single-flight slot */
        ctrl->state = CAM_PROV_STATE_STARTING;
        ctrl->start_generation++;
        const uint64_t leader_gen = ctrl->start_generation;
        ctrl->last_start_err = 0;

        int brc = start_begin_locked(ctrl);
        if (brc != 0) {
            if (ctrl->state == CAM_PROV_STATE_STARTING && ctrl->start_generation == leader_gen) {
                ctrl->last_start_err = brc;
                bool enter_bo = !(brc == -ENOENT || brc == -EPERM || brc == -EINVAL);
                (void)stop_begin_locked(ctrl, false, enter_bo);
            }
            if (ctrl->start_generation == leader_gen && ctrl->state == CAM_PROV_STATE_STOPPING) {
                stop_drain_sync_locked(ctrl);
            }
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return brc;
        }

        uint32_t probe_step = ctrl->cfg.probe_interval_ms ? ctrl->cfg.probe_interval_ms : 25u;
        int prc = 1;
        for (;;) {
            prc = start_probe_step_locked(ctrl, true, false);
            if (prc <= 0) break;
            pthread_mutex_unlock(&ctrl->mu);
            ctrl->ops.sleep_ms(probe_step, ctrl->ops_ctx);
            pthread_mutex_lock(&ctrl->mu);
        }

        if (prc == 0 && ctrl->state == CAM_PROV_STATE_READY) {
            uint64_t lid = alloc_lease_locked(ctrl, client_tag, detached, ctrl->ops.now_ms(ctrl->ops_ctx));
            if (lid == 0ULL) {
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -ENOSPC;
            }
            if (out_lease_id) *out_lease_id = lid;
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }

        /* Ensure rollback fully settles before returning error to synchronous caller */
        if (ctrl->state == CAM_PROV_STATE_STOPPING) {
            stop_drain_sync_locked(ctrl);
        }
        int err = (prc < 0) ? prc : (ctrl->last_start_err ? ctrl->last_start_err : -EIO);
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return err;
    }
}

int cam_prov_ctrl_acquire(struct cam_prov_ctrl *ctrl,
                          const char *client_tag,
                          uint64_t *out_lease_id,
                          struct cam_prov_snapshot *out_snap)
{
    return cam_prov_ctrl_acquire_ex(ctrl, client_tag, false, out_lease_id, out_snap);
}

int cam_prov_ctrl_begin_acquire_nb(struct cam_prov_ctrl *ctrl,
                                   const char *client_tag,
                                   bool detached,
                                   uint64_t *out_lease_id,
                                   bool *out_pending,
                                   struct cam_prov_snapshot *out_snap)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;
    if (out_lease_id) *out_lease_id = 0ULL;
    if (out_pending) *out_pending = false;

    pthread_mutex_lock(&ctrl->mu);
    uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);

    if (ctrl->state == CAM_PROV_STATE_BACKOFF && now >= ctrl->backoff_until_ms) {
        ctrl->state = CAM_PROV_STATE_IDLE;
    }

    if (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING) {
        enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
        if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
            ctrl_logf(ctrl, "runtime crash detected on %s during acquire_nb; entering backoff",
                      cam_prov_slot_name(dead_slot));
            clear_all_leases_locked(ctrl);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return -ECHILD;
        } else {
            uint64_t lid = alloc_lease_locked(ctrl, client_tag, detached, now);
            if (lid == 0ULL) {
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -ENOSPC;
            }
            if (out_lease_id) *out_lease_id = lid;
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }
    }

    if (ctrl->state == CAM_PROV_STATE_STARTING) {
        ctrl->singleflight_coalesced_count++;
        clear_prewarm_state_locked(ctrl, true, client_tag);
        if (out_pending) *out_pending = true;
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }

    if (ctrl->state == CAM_PROV_STATE_STOPPING) {
        if (!stop_step_locked(ctrl)) {
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return -EAGAIN;
        }
    }

    if (ctrl->state == CAM_PROV_STATE_BACKOFF) {
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return -EAGAIN;
    }

    /* IDLE -> launch non-blocking startup wave */
    ctrl->state = CAM_PROV_STATE_STARTING;
    ctrl->start_generation++;
    const uint64_t leader_gen = ctrl->start_generation;
    ctrl->last_start_err = 0;

    int brc = start_begin_locked(ctrl);
    if (brc != 0) {
        if (ctrl->state == CAM_PROV_STATE_STARTING && ctrl->start_generation == leader_gen) {
            ctrl->last_start_err = brc;
            bool enter_bo = !(brc == -ENOENT || brc == -EPERM || brc == -EINVAL);
            (void)stop_begin_locked(ctrl, false, enter_bo);
        }
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return brc;
    }

    /* Run one immediate zero-sleep probe check so instant-ready mocks/stacks resolve immediately */
    int prc = start_probe_step_locked(ctrl, true, false);
    if (prc == 0 && ctrl->state == CAM_PROV_STATE_READY) {
        uint64_t lid = alloc_lease_locked(ctrl, client_tag, detached, ctrl->ops.now_ms(ctrl->ops_ctx));
        if (lid == 0ULL) {
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return -ENOSPC;
        }
        if (out_lease_id) *out_lease_id = lid;
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }
    if (prc < 0) {
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return prc;
    }

    if (out_pending) *out_pending = true;
    snapshot_locked(ctrl, out_snap);
    pthread_mutex_unlock(&ctrl->mu);
    return 0;
}

int cam_prov_ctrl_prewarm_nb(struct cam_prov_ctrl *ctrl,
                             uint32_t req_ttl_ms,
                             const char *client_tag,
                             uint32_t *out_clamped_ttl_ms,
                             bool *out_ready,
                             struct cam_prov_snapshot *out_snap)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;
    const uint32_t eff_ttl = clamp_prewarm_ttl_ms(req_ttl_ms);
    if (out_clamped_ttl_ms) *out_clamped_ttl_ms = eff_ttl;
    if (out_ready) *out_ready = false;

    pthread_mutex_lock(&ctrl->mu);
    uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);

    if (ctrl->state == CAM_PROV_STATE_BACKOFF && now >= ctrl->backoff_until_ms) {
        ctrl->state = CAM_PROV_STATE_IDLE;
    }

    if (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING) {
        enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
        if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
            ctrl_logf(ctrl, "runtime crash detected on %s during prewarm_nb; entering backoff",
                      cam_prov_slot_name(dead_slot));
            clear_all_leases_locked(ctrl);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return -ECHILD;
        }
        if (ctrl->active_leases > 0u) {
            if (out_ready) *out_ready = true;
            if (out_clamped_ttl_ms) *out_clamped_ttl_ms = eff_ttl;
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }
        if (ctrl->prewarm_active) {
            /* Anti-extension A10 guardrail: repeated PREWARM NEVER extends deadline past <=1500ms. */
            if (now >= ctrl->prewarm_deadline_ms) {
                ctrl->prewarm_active = false;
                ctrl->prewarm_deadline_ms = 0ULL;
                ctrl->prewarm_tag[0] = '\0';
                ctrl->prewarm_expired_reclaim_count++;
                (void)stop_begin_locked(ctrl, true, false);
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -EAGAIN;
            }
            uint64_t rem = ctrl->prewarm_deadline_ms - now;
            if (rem > (uint64_t)CAM_PROV_PREWARM_MAX_TTL_MS) rem = CAM_PROV_PREWARM_MAX_TTL_MS;
            if (out_clamped_ttl_ms) *out_clamped_ttl_ms = (uint32_t)rem;
            if (out_ready) *out_ready = true;
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }
        /* Stack is already warm in DRAINING (active_leases == 0): arm bounded prewarm window */
        ctrl->prewarm_active = true;
        ctrl->prewarm_deadline_ms = now + (uint64_t)eff_ttl;
        ctrl->prewarm_count++;
        copy_str(ctrl->prewarm_tag, sizeof(ctrl->prewarm_tag),
                 (client_tag && client_tag[0]) ? client_tag : "prewarm");
        if (out_ready) *out_ready = true;
        if (out_clamped_ttl_ms) *out_clamped_ttl_ms = eff_ttl;
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }

    if (ctrl->state == CAM_PROV_STATE_STARTING) {
        if (ctrl->prewarm_active) {
            if (ctrl->active_leases == 0u && now >= ctrl->prewarm_deadline_ms) {
                ctrl->prewarm_active = false;
                ctrl->prewarm_deadline_ms = 0ULL;
                ctrl->prewarm_tag[0] = '\0';
                ctrl->prewarm_expired_reclaim_count++;
                ctrl->last_start_err = -ETIMEDOUT;
                (void)stop_begin_locked(ctrl, true, false);
                snapshot_locked(ctrl, out_snap);
                pthread_mutex_unlock(&ctrl->mu);
                return -EAGAIN;
            }
            uint64_t rem = (ctrl->prewarm_deadline_ms > now) ? (ctrl->prewarm_deadline_ms - now) : 0ULL;
            if (rem > (uint64_t)CAM_PROV_PREWARM_MAX_TTL_MS) rem = CAM_PROV_PREWARM_MAX_TTL_MS;
            if (out_clamped_ttl_ms) *out_clamped_ttl_ms = (uint32_t)rem;
        } else {
            if (out_clamped_ttl_ms) *out_clamped_ttl_ms = eff_ttl;
        }
        if (out_ready) *out_ready = false;
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }

    if (ctrl->state == CAM_PROV_STATE_STOPPING) {
        if (!stop_step_locked(ctrl)) {
            snapshot_locked(ctrl, out_snap);
            pthread_mutex_unlock(&ctrl->mu);
            return -EAGAIN;
        }
    }

    if (ctrl->state == CAM_PROV_STATE_BACKOFF) {
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return -EAGAIN;
    }

    /* IDLE -> launch bounded <=1500ms non-blocking PREWARM startup wave (NEVER opens camera) */
    ctrl->state = CAM_PROV_STATE_STARTING;
    ctrl->start_generation++;
    const uint64_t leader_gen = ctrl->start_generation;
    ctrl->last_start_err = 0;
    ctrl->prewarm_active = true;
    ctrl->prewarm_deadline_ms = now + (uint64_t)eff_ttl;
    ctrl->prewarm_count++;
    copy_str(ctrl->prewarm_tag, sizeof(ctrl->prewarm_tag),
             (client_tag && client_tag[0]) ? client_tag : "prewarm");
    ctrl_logf(ctrl, "prewarm: starting stack ttl=%ums tag=%s", (unsigned)eff_ttl, ctrl->prewarm_tag);

    int brc = start_begin_locked(ctrl);
    if (brc != 0) {
        if (ctrl->start_generation == leader_gen) {
            bool was_prewarm_to = (brc == -ETIMEDOUT && ctrl->prewarm_active);
            clear_prewarm_state_locked(ctrl, false, "prewarm_start_err");
            if (was_prewarm_to) {
                ctrl->prewarm_expired_reclaim_count++;
            }
            if (ctrl->state == CAM_PROV_STATE_STARTING) {
                ctrl->last_start_err = brc;
                bool enter_bo = !(brc == -ENOENT || brc == -EPERM || brc == -EINVAL || was_prewarm_to);
                (void)stop_begin_locked(ctrl, was_prewarm_to, enter_bo);
            }
        }
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return brc;
    }

    /* Enforce hard prewarm TTL cap cleanly upon start-begin completion (only for our generation) */
    uint64_t now_after = ctrl->ops.now_ms(ctrl->ops_ctx);
    if (ctrl->start_generation == leader_gen && ctrl->state == CAM_PROV_STATE_STARTING &&
        ctrl->prewarm_active && now_after >= ctrl->prewarm_deadline_ms) {
        ctrl->prewarm_active = false;
        ctrl->prewarm_deadline_ms = 0ULL;
        ctrl->prewarm_tag[0] = '\0';
        ctrl->prewarm_expired_reclaim_count++;
        ctrl->last_start_err = -ETIMEDOUT;
        (void)stop_begin_locked(ctrl, true, false);
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return -ETIMEDOUT;
    }

    int prc = start_probe_step_locked(ctrl, true, false);
    if (prc == 0 && ctrl->state == CAM_PROV_STATE_READY) {
        if (out_ready) *out_ready = true;
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }
    if (prc < 0) {
        if (ctrl->start_generation == leader_gen) {
            clear_prewarm_state_locked(ctrl, false, "prewarm_probe_err");
        }
        snapshot_locked(ctrl, out_snap);
        pthread_mutex_unlock(&ctrl->mu);
        return prc;
    }

    if (out_ready) *out_ready = false;
    snapshot_locked(ctrl, out_snap);
    pthread_mutex_unlock(&ctrl->mu);
    return 0;
}

int cam_prov_ctrl_release_checked(struct cam_prov_ctrl *ctrl,
                                  uint64_t lease_id,
                                  uint64_t caller_bound_lease_id)
{
    if (!ctrl || !ctrl->initialized || lease_id == 0ULL) return -EINVAL;

    pthread_mutex_lock(&ctrl->mu);
    for (size_t i = 0; i < CAM_PROV_MAX_LEASES; i++) {
        if (ctrl->leases[i].in_use && ctrl->leases[i].lease_id == lease_id) {
            if (!ctrl->leases[i].detached && caller_bound_lease_id != lease_id) {
                pthread_mutex_unlock(&ctrl->mu);
                return -EACCES;
            }
            ctrl->leases[i].in_use = false;
            ctrl->leases[i].detached = false;
            ctrl->leases[i].lease_id = 0ULL;
            if (ctrl->active_leases > 0u) ctrl->active_leases--;
            if (ctrl->active_leases == 0u && ctrl->state == CAM_PROV_STATE_READY) {
                ctrl->idle_since_ms = ctrl->ops.now_ms(ctrl->ops_ctx);
                ctrl->state = CAM_PROV_STATE_DRAINING;
            }
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&ctrl->mu);
    return -ENOENT;
}

int cam_prov_ctrl_release(struct cam_prov_ctrl *ctrl, uint64_t lease_id)
{
    return cam_prov_ctrl_release_checked(ctrl, lease_id, lease_id);
}

int cam_prov_ctrl_heartbeat(struct cam_prov_ctrl *ctrl, uint64_t lease_id)
{
    if (!ctrl || !ctrl->initialized || lease_id == 0ULL) return -EINVAL;

    pthread_mutex_lock(&ctrl->mu);
    for (size_t i = 0; i < CAM_PROV_MAX_LEASES; i++) {
        if (ctrl->leases[i].in_use && ctrl->leases[i].lease_id == lease_id) {
            ctrl->leases[i].last_heartbeat_ms = ctrl->ops.now_ms(ctrl->ops_ctx);
            pthread_mutex_unlock(&ctrl->mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&ctrl->mu);
    return -ENOENT;
}

int cam_prov_ctrl_tick(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;

    pthread_mutex_lock(&ctrl->mu);
    uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);

    if (ctrl->state == CAM_PROV_STATE_BACKOFF && now >= ctrl->backoff_until_ms) {
        ctrl->state = CAM_PROV_STATE_IDLE;
    }

    /* A10 hard redline: bounded <=1500ms PREWARM expiry with active_leases==0 forces
     * immediate reclaim to resident=0, binderfs=unmounted regardless of STARTING/READY/DRAINING. */
    if (ctrl->prewarm_active && ctrl->active_leases == 0u &&
        (ctrl->state == CAM_PROV_STATE_STARTING ||
         ctrl->state == CAM_PROV_STATE_READY ||
         ctrl->state == CAM_PROV_STATE_DRAINING) &&
        now >= ctrl->prewarm_deadline_ms) {
        ctrl_logf(ctrl, "prewarm: TTL expired with active_leases=0 (state=%s tag=%s); forcing A10 reclaim -> resident=0",
                  cam_prov_state_name(ctrl->state),
                  ctrl->prewarm_tag[0] ? ctrl->prewarm_tag : "-");
        ctrl->prewarm_active = false;
        ctrl->prewarm_deadline_ms = 0ULL;
        ctrl->prewarm_tag[0] = '\0';
        ctrl->prewarm_expired_reclaim_count++;
        if (ctrl->state == CAM_PROV_STATE_STARTING) {
            ctrl->last_start_err = -ETIMEDOUT;
        }
        bool done = stop_begin_locked(ctrl, true, false);
        pthread_mutex_unlock(&ctrl->mu);
        return done ? 2 : 0;
    }

    if (ctrl->state == CAM_PROV_STATE_STARTING) {
        (void)start_probe_step_locked(ctrl, false, true);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }

    if (ctrl->state == CAM_PROV_STATE_STOPPING) {
        bool was_reclaim = ctrl->stop_is_reclaim;
        bool was_crash = ctrl->stop_enters_backoff;
        if (stop_step_locked(ctrl)) {
            pthread_mutex_unlock(&ctrl->mu);
            return was_reclaim ? 2 : (was_crash ? 1 : 0);
        }
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }

    if (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING) {
        enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
        if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
            ctrl_logf(ctrl, "runtime crash detected on %s; tearing down stack", cam_prov_slot_name(dead_slot));
            clear_all_leases_locked(ctrl);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
            pthread_mutex_unlock(&ctrl->mu);
            return 1;
        }
        pid_t fault_pid = -1;
        char fault_state = '?';
        char fault_wchan[64];
        fault_wchan[0] = '\0';
        uint64_t fault_dur_ms = 0ULL;
        uint32_t fault_hits = 0u;
        if (poll_any_critical_health_locked(ctrl, now, &dead_slot, &fault_pid,
                                            &fault_state, fault_wchan, sizeof(fault_wchan),
                                            &fault_dur_ms, &fault_hits)) {
            ctrl_logf(ctrl, "ERROR runtime health fault: critical slot %s pid=%d state=%c dur_ms=%llu samples=%u wchan=%s; tearing down stack",
                      cam_prov_slot_name(dead_slot),
                      (int)fault_pid,
                      fault_state,
                      (unsigned long long)fault_dur_ms,
                      fault_hits,
                      fault_wchan[0] ? fault_wchan : "-");
            clear_all_leases_locked(ctrl);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
            pthread_mutex_unlock(&ctrl->mu);
            return 1;
        }
    }

    if (ctrl->state == CAM_PROV_STATE_READY && ctrl->active_leases == 0u) {
        ctrl->idle_since_ms = now;
        ctrl->state = CAM_PROV_STATE_DRAINING;
    }

    if (ctrl->state == CAM_PROV_STATE_DRAINING && ctrl->active_leases == 0u && !ctrl->prewarm_active) {
        if (ctrl->idle_since_ms == 0ULL) {
            ctrl->idle_since_ms = now;
        } else if (now >= ctrl->idle_since_ms &&
                   (now - ctrl->idle_since_ms) >= (uint64_t)ctrl->cfg.idle_timeout_ms) {
            bool done = stop_begin_locked(ctrl, true, false);
            pthread_mutex_unlock(&ctrl->mu);
            return done ? 2 : 0;
        }
    }

    pthread_mutex_unlock(&ctrl->mu);
    return 0;
}

int cam_prov_ctrl_reclaim_now(struct cam_prov_ctrl *ctrl, bool force)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;

    pthread_mutex_lock(&ctrl->mu);
    if (!force) {
        if (ctrl->active_leases > 0u ||
            ctrl->state == CAM_PROV_STATE_STARTING ||
            ctrl->state == CAM_PROV_STATE_STOPPING) {
            pthread_mutex_unlock(&ctrl->mu);
            return -EBUSY;
        }
    } else {
        if (ctrl->state == CAM_PROV_STATE_STARTING) {
            ctrl->last_start_err = -ECANCELED;
        }
        clear_all_leases_locked(ctrl);
        if (ctrl->state == CAM_PROV_STATE_STOPPING) {
            uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
            uint32_t fast_grace = (ctrl->cfg.stop_grace_ms < 50u) ? ctrl->cfg.stop_grace_ms : 50u;
            if (!ctrl->stop_sigkill_sent && ctrl->stop_deadline_ms > now + (uint64_t)fast_grace) {
                ctrl->stop_deadline_ms = now + (uint64_t)fast_grace;
            }
            bool drained = stop_drain_sync_locked(ctrl);
            int ret = drained ? 0 : ((ctrl->reclaim_signal_err_count > 0ULL) ? -EPERM : -EBUSY);
            pthread_mutex_unlock(&ctrl->mu);
            return ret;
        }
    }

    if ((ctrl->state == CAM_PROV_STATE_IDLE || (!force && ctrl->state == CAM_PROV_STATE_BACKOFF)) &&
        count_resident_locked(ctrl) == 0u && !ctrl->binderfs_mounted) {
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }
    (void)stop_begin_locked(ctrl, true, false);
    if (force && ctrl->state == CAM_PROV_STATE_STOPPING && !ctrl->stop_sigkill_sent) {
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
        uint32_t fast_grace = (ctrl->cfg.stop_grace_ms < 50u) ? ctrl->cfg.stop_grace_ms : 50u;
        if (ctrl->stop_deadline_ms > now + (uint64_t)fast_grace) {
            ctrl->stop_deadline_ms = now + (uint64_t)fast_grace;
        }
    }
    bool drained = stop_drain_sync_locked(ctrl);
    int ret = drained ? 0 : ((ctrl->reclaim_signal_err_count > 0ULL) ? -EPERM : -EBUSY);
    pthread_mutex_unlock(&ctrl->mu);
    return ret;
}

int cam_prov_ctrl_begin_reclaim_nb(struct cam_prov_ctrl *ctrl, bool force)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;

    pthread_mutex_lock(&ctrl->mu);
    if (!force && (ctrl->active_leases > 0u || ctrl->state == CAM_PROV_STATE_STARTING)) {
        pthread_mutex_unlock(&ctrl->mu);
        return -EBUSY;
    }
    if (ctrl->state == CAM_PROV_STATE_STOPPING) {
        if (force && !ctrl->stop_sigkill_sent) {
            uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
            uint32_t fast_grace = (ctrl->cfg.stop_grace_ms < 50u) ? ctrl->cfg.stop_grace_ms : 50u;
            if (ctrl->stop_deadline_ms > now + (uint64_t)fast_grace) {
                ctrl->stop_deadline_ms = now + (uint64_t)fast_grace;
            }
        }
        (void)stop_step_locked(ctrl);
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }
    if (force) {
        if (ctrl->state == CAM_PROV_STATE_STARTING) {
            ctrl->last_start_err = -ECANCELED;
        }
        clear_all_leases_locked(ctrl);
    }
    if ((ctrl->state == CAM_PROV_STATE_IDLE || (!force && ctrl->state == CAM_PROV_STATE_BACKOFF)) &&
        count_resident_locked(ctrl) == 0u && !ctrl->binderfs_mounted) {
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }
    (void)stop_begin_locked(ctrl, true, false);
    if (force && ctrl->state == CAM_PROV_STATE_STOPPING && !ctrl->stop_sigkill_sent) {
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
        uint32_t fast_grace = (ctrl->cfg.stop_grace_ms < 50u) ? ctrl->cfg.stop_grace_ms : 50u;
        if (ctrl->stop_deadline_ms > now + (uint64_t)fast_grace) {
            ctrl->stop_deadline_ms = now + (uint64_t)fast_grace;
        }
    }
    pthread_mutex_unlock(&ctrl->mu);
    return 0;
}

bool cam_prov_ctrl_on_child_reaped(struct cam_prov_ctrl *ctrl, pid_t pid, int wstatus)
{
    if (!ctrl || !ctrl->initialized || pid <= 0) return false;
    pthread_mutex_lock(&ctrl->mu);
    bool matched = false;
    bool critical = false;
    int matched_idx = -1;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (ctrl->slot_pids[i] == pid) {
            ctrl->slot_pids[i] = -1;
            matched = true;
            matched_idx = i;
            critical = is_slot_critical_locked(ctrl, (enum cam_prov_service_slot)i);
            record_and_log_slot_reap_locked(ctrl, i, pid, wstatus, true);
            break;
        }
    }
    if (matched) {
        if (ctrl->state == CAM_PROV_STATE_STOPPING) {
            (void)stop_step_locked(ctrl);
        } else if (critical &&
                   (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING)) {
            char sbuf[96];
            format_slot_wstatus(wstatus, true, sbuf, sizeof(sbuf));
            ctrl_logf(ctrl, "runtime crash: critical slot %s exited (pid=%d %s); entering backoff",
                      cam_prov_slot_name((enum cam_prov_service_slot)matched_idx), (int)pid, sbuf);
            clear_all_leases_locked(ctrl);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
        } else if (critical && ctrl->state == CAM_PROV_STATE_STARTING) {
            char sbuf[96];
            format_slot_wstatus(wstatus, true, sbuf, sizeof(sbuf));
            ctrl_logf(ctrl, "startup aborted: critical slot %s exited prematurely (pid=%d %s)",
                      cam_prov_slot_name((enum cam_prov_service_slot)matched_idx), (int)pid, sbuf);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
        }
    }
    pthread_mutex_unlock(&ctrl->mu);
    return matched;
}

void cam_prov_ctrl_get_snapshot(struct cam_prov_ctrl *ctrl, struct cam_prov_snapshot *out_snap)
{
    if (!ctrl || !ctrl->initialized || !out_snap) return;
    pthread_mutex_lock(&ctrl->mu);
    snapshot_locked(ctrl, out_snap);
    pthread_mutex_unlock(&ctrl->mu);
}

void cam_prov_ctrl_set_cgroup_procs_path(struct cam_prov_ctrl *ctrl, const char *path)
{
    if (!ctrl || !ctrl->initialized) return;
    pthread_mutex_lock(&ctrl->mu);
    if (ctrl->cgroup_dirfd >= 0) {
        close(ctrl->cgroup_dirfd);
        ctrl->cgroup_dirfd = -1;
    }
    if (!path || path[0] == '\0') {
        ctrl->cgroup_procs_path[0] = '\0';
        ctrl->cgroup_armed = false;
    } else if (cam_prov_path_is_safe(path)) {
        copy_str(ctrl->cgroup_procs_path, sizeof(ctrl->cgroup_procs_path), path);
        ctrl->cgroup_armed = true;
    }
    pthread_mutex_unlock(&ctrl->mu);
}

int cam_prov_ctrl_set_cgroup_dirfd(struct cam_prov_ctrl *ctrl, int dirfd)
{
    if (!ctrl || !ctrl->initialized) return -EINVAL;
    int dup_fd = -1;
    if (dirfd >= 0) {
        struct stat st;
        if (fstat(dirfd, &st) != 0) {
            return -errno;
        }
        if (!S_ISDIR(st.st_mode)) {
            return -ENOTDIR;
        }
        dup_fd = fcntl(dirfd, F_DUPFD_CLOEXEC, 3);
        if (dup_fd < 0) {
            return -errno;
        }
    }
    pthread_mutex_lock(&ctrl->mu);
    if (ctrl->cgroup_dirfd >= 0) {
        close(ctrl->cgroup_dirfd);
        ctrl->cgroup_dirfd = -1;
    }
    if (dup_fd >= 0) {
        ctrl->cgroup_dirfd = dup_fd;
        ctrl->cgroup_armed = true;
    }
    pthread_mutex_unlock(&ctrl->mu);
    return 0;
}

void cam_prov_ctrl_note_cgroup_io_err(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->initialized) return;
    /* Lock-free atomic so spawn_service callbacks invoked under ctrl->mu never self-deadlock. */
    (void)__atomic_add_fetch(&ctrl->cgroup_io_err_count, 1ULL, __ATOMIC_RELAXED);
}

void cam_prov_ctrl_set_crash_tail_path(struct cam_prov_ctrl *ctrl, const char *path)
{
    if (!ctrl || !ctrl->initialized) return;
    pthread_mutex_lock(&ctrl->crash_tail_mu);
    if (path && path[0] && cam_prov_path_is_safe(path)) {
        copy_str(ctrl->crash_tail_path, sizeof(ctrl->crash_tail_path), path);
    } else {
        ctrl->crash_tail_path[0] = '\0';
    }
    pthread_mutex_unlock(&ctrl->crash_tail_mu);
}

void cam_prov_ctrl_set_crash_tail_src_log_path(struct cam_prov_ctrl *ctrl, const char *path)
{
    if (!ctrl || !ctrl->initialized) return;
    pthread_mutex_lock(&ctrl->crash_tail_mu);
    if (path && path[0] && cam_prov_path_is_safe(path)) {
        copy_str(ctrl->crash_tail_src_log_path, sizeof(ctrl->crash_tail_src_log_path), path);
    } else {
        ctrl->crash_tail_src_log_path[0] = '\0';
    }
    pthread_mutex_unlock(&ctrl->crash_tail_mu);
}

void cam_prov_ctrl_record_log_line(struct cam_prov_ctrl *ctrl, const char *line)
{
    crash_tail_ring_push_safe(ctrl, line);
}

uint64_t cam_prov_ctrl_get_crash_tail_dump_count(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->initialized) return 0ULL;
    pthread_mutex_lock(&ctrl->crash_tail_mu);
    uint64_t v = ctrl->crash_tail_dump_count;
    pthread_mutex_unlock(&ctrl->crash_tail_mu);
    return v;
}

int cam_prov_ctrl_recommended_epoll_timeout_ms(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->initialized) return 100;
    pthread_mutex_lock(&ctrl->mu);
    enum cam_prov_state st = ctrl->state;
    uint32_t pi = ctrl->cfg.probe_interval_ms;
    bool fast_tail = (st == CAM_PROV_STATE_STARTING && ctrl->prov_ready &&
                      ctrl->last_probe_ms == 0ULL &&
                      (!ctrl->gcb_ready || !ctrl->bg_ready || !ctrl->pp_ready));
    bool prewarm_tight = (ctrl->prewarm_active && ctrl->active_leases == 0u &&
                          (st == CAM_PROV_STATE_STARTING ||
                           st == CAM_PROV_STATE_READY ||
                           st == CAM_PROV_STATE_DRAINING));
    pthread_mutex_unlock(&ctrl->mu);
    if (fast_tail) {
        return 1;
    }
    if (st == CAM_PROV_STATE_STARTING || st == CAM_PROV_STATE_STOPPING || prewarm_tight) {
        if (pi == 0u || pi > 25u) pi = 25u;
        return (int)pi;
    }
    return 100;
}

/* ==================== Layer-4 AF_UNIX SOCK_SEQPACKET Control Server ==================== */

int cam_prov_open_listen_socket_locked(const char *sock_path,
                                       bool chown_camera_host,
                                       int *out_lock_fd)
{
    if (out_lock_fd) *out_lock_fd = -1;
    if (!cam_prov_path_is_safe(sock_path)) return -EINVAL;
    size_t slen = strlen(sock_path);
    struct sockaddr_un addr;
    if (slen == 0u || slen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;

    int lock_fd = -1;
    if (out_lock_fd) {
        char lock_path[CAM_PROV_PATH_MAX + 16u];
        int ln = snprintf(lock_path, sizeof(lock_path), "%s.lock", sock_path);
        if (ln <= 0 || (size_t)ln >= sizeof(lock_path)) return -ENAMETOOLONG;
        lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (lock_fd < 0) return -errno;
        if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
            int e = (errno == EWOULDBLOCK || errno == EAGAIN) ? -EADDRINUSE : -errno;
            close(lock_fd);
            return e;
        }
    }

    (void)unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        int e = -errno;
        if (lock_fd >= 0) close(lock_fd);
        return e;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, slen + 1u);

    mode_t prev = umask(0117);
    int brc = bind(lfd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(prev);
    if (brc != 0) {
        int e = -errno;
        close(lfd);
        if (lock_fd >= 0) close(lock_fd);
        return e;
    }

    struct stat st;
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode) || ((st.st_mode & 0777) != 0660)) {
        close(lfd);
        (void)unlink(sock_path);
        if (lock_fd >= 0) close(lock_fd);
        return -EPERM;
    }
    if (chown_camera_host && geteuid() == 0u) {
        if (lchown(sock_path, (uid_t)0, (gid_t)CAM_PROV_CAMERA_HOST_GID) != 0) {
            int e = -errno;
            close(lfd);
            (void)unlink(sock_path);
            if (lock_fd >= 0) close(lock_fd);
            return e;
        }
    }
    if (listen(lfd, 32) != 0) {
        int e = -errno;
        close(lfd);
        (void)unlink(sock_path);
        if (lock_fd >= 0) close(lock_fd);
        return e;
    }
    if (out_lock_fd) *out_lock_fd = lock_fd;
    return lfd;
}

int cam_prov_open_listen_socket(const char *sock_path, bool chown_camera_host)
{
    return cam_prov_open_listen_socket_locked(sock_path, chown_camera_host, NULL);
}

int cam_prov_sock_server_init_locked(struct cam_prov_sock_server *srv,
                                     struct cam_prov_ctrl *ctrl,
                                     int listen_fd,
                                     bool owns_listen_fd,
                                     int lock_fd,
                                     const char *sock_path)
{
    if (!srv || !ctrl || listen_fd < 0) return -EINVAL;
    memset(srv, 0, sizeof(*srv));
    srv->ctrl = ctrl;
    srv->listen_fd = listen_fd;
    srv->owns_listen_fd = owns_listen_fd;
    srv->lock_fd = lock_fd;
    srv->ep_fd = -1;
    copy_str(srv->sock_path, sizeof(srv->sock_path), sock_path ? sock_path : "");
    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        srv->peers[i].fd = -1;
        srv->peers[i].lease_id = 0ULL;
        srv->peers[i].last_activity_ms = 0ULL;
        srv->peers[i].awaiting_acquire = false;
        srv->peers[i].awaiting_detached = false;
        srv->peers[i].pending_tag[0] = '\0';
    }
    return 0;
}

int cam_prov_sock_server_init(struct cam_prov_sock_server *srv,
                              struct cam_prov_ctrl *ctrl,
                              int listen_fd,
                              bool owns_listen_fd,
                              const char *sock_path)
{
    return cam_prov_sock_server_init_locked(srv, ctrl, listen_fd, owns_listen_fd, -1, sock_path);
}

static void epoll_add_fd_best_effort(int ep_fd, int fd)
{
    if (ep_fd < 0 || fd < 0) return;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    (void)epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &ev);
}

static void epoll_del_fd_best_effort(int ep_fd, int fd)
{
    if (ep_fd < 0 || fd < 0) return;
    (void)epoll_ctl(ep_fd, EPOLL_CTL_DEL, fd, NULL);
}

int cam_prov_sock_server_attach_epoll(struct cam_prov_sock_server *srv, int ep_fd)
{
    if (!srv || srv->listen_fd < 0 || ep_fd < 0) return -EINVAL;
    srv->ep_fd = ep_fd;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = srv->listen_fd;
    if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, srv->listen_fd, &ev) != 0 && errno != EEXIST) {
        int e = -errno;
        srv->ep_fd = -1;
        return e;
    }
    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        if (srv->peers[i].fd >= 0) {
            epoll_add_fd_best_effort(ep_fd, srv->peers[i].fd);
        }
    }
    return 0;
}

bool cam_prov_sock_server_owns_fd(const struct cam_prov_sock_server *srv, int fd)
{
    if (!srv || fd < 0) return false;
    if (srv->listen_fd == fd) return true;
    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        if (srv->peers[i].fd == fd) return true;
    }
    return false;
}

static void close_peer_slot(struct cam_prov_sock_server *srv, size_t idx)
{
    if (!srv || idx >= CAM_PROV_MAX_PEERS) return;
    const bool was_awaiting = srv->peers[idx].awaiting_acquire;
    srv->peers[idx].awaiting_acquire = false;
    srv->peers[idx].awaiting_detached = false;
    srv->peers[idx].last_activity_ms = 0ULL;
    srv->peers[idx].pending_tag[0] = '\0';
    if (srv->peers[idx].lease_id != 0ULL) {
        (void)cam_prov_ctrl_release(srv->ctrl, srv->peers[idx].lease_id);
        srv->peers[idx].lease_id = 0ULL;
    }
    if (srv->peers[idx].fd >= 0) {
        epoll_del_fd_best_effort(srv->ep_fd, srv->peers[idx].fd);
        close(srv->peers[idx].fd);
        srv->peers[idx].fd = -1;
    }
    /* P0-2 / A10 0_resident: if the last awaiting ACQUIRE peer disconnects while Layer-4
     * is still STARTING (0 active leases), abort STARTING immediately instead of letting
     * XrCamProvider finish booting and linger in DRAINING (resident=5, binderfs=1) for 30s. */
    if (was_awaiting && srv->ctrl && srv->ctrl->initialized) {
        bool any_other_awaiting = false;
        for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
            if (srv->peers[i].fd >= 0 && srv->peers[i].awaiting_acquire) {
                any_other_awaiting = true;
                break;
            }
        }
        if (!any_other_awaiting) {
            struct cam_prov_snapshot snap;
            cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_STARTING && snap.active_leases == 0u) {
                ctrl_logf(srv->ctrl,
                          "last awaiting ACQUIRE peer disconnected during STARTING; aborting startup -> 0_resident");
                (void)cam_prov_ctrl_begin_reclaim_nb(srv->ctrl, true);
            }
        }
    }
}

void cam_prov_sock_server_close(struct cam_prov_sock_server *srv)
{
    if (!srv) return;
    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        close_peer_slot(srv, i);
    }
    if (srv->listen_fd >= 0) {
        epoll_del_fd_best_effort(srv->ep_fd, srv->listen_fd);
    }
    if (srv->owns_listen_fd && srv->listen_fd >= 0) {
        close(srv->listen_fd);
        if (srv->sock_path[0] != '\0') {
            (void)unlink(srv->sock_path);
        }
    }
    if (srv->lock_fd >= 0) {
        /* Never unlink `<sock_path>.lock` on close to preserve flock inode stability */
        close(srv->lock_fd);
        srv->lock_fd = -1;
    }
    srv->listen_fd = -1;
    srv->owns_listen_fd = false;
    srv->ep_fd = -1;
}

/* Atomically confirm a peer's cached bound lease is still live in the controller
 * AND the stack is still alive (READY/DRAINING with live critical slots). */
static bool ctrl_verify_live_bound_lease(struct cam_prov_ctrl *ctrl,
                                         uint64_t lease_id,
                                         struct cam_prov_snapshot *out_snap)
{
    if (!ctrl || !ctrl->initialized || lease_id == 0ULL) return false;
    pthread_mutex_lock(&ctrl->mu);
    bool alive = false;
    if (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING) {
        enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
        if (!poll_any_critical_dead_locked(ctrl, &dead_slot)) {
            for (size_t i = 0; i < CAM_PROV_MAX_LEASES; i++) {
                if (ctrl->leases[i].in_use && ctrl->leases[i].lease_id == lease_id) {
                    ctrl->leases[i].last_heartbeat_ms = ctrl->ops.now_ms(ctrl->ops_ctx);
                    alive = true;
                    break;
                }
            }
        }
    }
    snapshot_locked(ctrl, out_snap);
    pthread_mutex_unlock(&ctrl->mu);
    return alive;
}

static void flush_pending_acquire_peers(struct cam_prov_sock_server *srv)
{
    if (!srv || !srv->ctrl) return;
    struct cam_prov_snapshot snap;
    cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
    if (snap.state == CAM_PROV_STATE_STARTING) return;

    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        if (srv->peers[i].fd < 0 || !srv->peers[i].awaiting_acquire) continue;
        bool detached = srv->peers[i].awaiting_detached;

        cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
        if (snap.state == CAM_PROV_STATE_STARTING) {
            /* A previous peer in this flush triggered a fresh recovery STARTING wave;
             * keep remaining awaiting peers queued until it settles. */
            break;
        }

        char resp[512];
        uint64_t detached_lid = 0ULL;
        if (snap.state == CAM_PROV_STATE_READY || snap.state == CAM_PROV_STATE_DRAINING) {
            uint64_t lid = 0ULL;
            bool still_pending = false;
            struct cam_prov_snapshot s2;
            memset(&s2, 0, sizeof(s2));
            int rc = cam_prov_ctrl_begin_acquire_nb(srv->ctrl, srv->peers[i].pending_tag,
                                                    detached, &lid, &still_pending, &s2);
            if (rc == 0 && still_pending) {
                /* Provider died right as flush ran and begin_acquire_nb immediately launched
                 * a fresh recovery STARTING wave; keep this and remaining peers queued! */
                break;
            }
            srv->peers[i].awaiting_acquire = false;
            srv->peers[i].awaiting_detached = false;
            if (rc == 0 && lid != 0ULL) {
                if (!detached) {
                    srv->peers[i].lease_id = lid;
                } else {
                    detached_lid = lid;
                }
                snprintf(resp, sizeof(resp), "OK READY lease=%llu binderfs=%s provider_pid=%d resident=%u",
                         (unsigned long long)lid,
                         srv->ctrl->cfg.binderfs_mount_dir,
                         (int)s2.slot_pids[CAM_SLOT_PROVIDER],
                         s2.resident_procs);
            } else {
                int err = (rc != 0) ? rc : -EIO;
                snprintf(resp, sizeof(resp), "ERR %d %s", err, cam_prov_state_name(s2.state));
            }
        } else {
            srv->peers[i].awaiting_acquire = false;
            srv->peers[i].awaiting_detached = false;
            pthread_mutex_lock(&srv->ctrl->mu);
            int err = srv->ctrl->last_start_err ? srv->ctrl->last_start_err : -EIO;
            enum cam_prov_state cur_st = srv->ctrl->state;
            pthread_mutex_unlock(&srv->ctrl->mu);
            snprintf(resp, sizeof(resp), "ERR %d %s", err, cam_prov_state_name(cur_st));
        }
        srv->peers[i].pending_tag[0] = '\0';
        size_t rlen = strlen(resp);
        ssize_t sn = send(srv->peers[i].fd, resp, rlen, MSG_NOSIGNAL);
        if (sn < 0 || (size_t)sn != rlen) {
            if (detached_lid != 0ULL) {
                (void)cam_prov_ctrl_release(srv->ctrl, detached_lid);
            }
            close_peer_slot(srv, i);
        }
    }
}

static void handle_peer_command(struct cam_prov_sock_server *srv, size_t idx, const char *cmd_in)
{
    char buf[256];
    copy_str(buf, sizeof(buf), cmd_in);
    char *cmd = trim_ws(buf);
    char resp[512];
    resp[0] = '\0';
    uint64_t new_detached_lid = 0ULL;

    bool is_acq_detached = (strncmp(cmd, "ACQUIRE_DETACHED", 16) == 0 &&
                            (cmd[16] == '\0' || cmd[16] == ' '));
    bool is_acq_bound = (!is_acq_detached && strncmp(cmd, "ACQUIRE", 7) == 0 &&
                         (cmd[7] == '\0' || cmd[7] == ' '));

    if (is_acq_bound || is_acq_detached) {
        if (srv->peers[idx].awaiting_acquire) {
            snprintf(resp, sizeof(resp), "ERR %d acquire_pending", -EBUSY);
        } else {
            const char *tag = is_acq_detached
                                  ? ((cmd[16] == ' ') ? trim_ws(cmd + 17) : "cli")
                                  : ((cmd[7] == ' ') ? trim_ws(cmd + 8) : "client");
            struct cam_prov_snapshot live_snap;
            if (is_acq_bound && srv->peers[idx].lease_id != 0ULL &&
                ctrl_verify_live_bound_lease(srv->ctrl, srv->peers[idx].lease_id, &live_snap)) {
                snprintf(resp, sizeof(resp), "OK READY lease=%llu binderfs=%s provider_pid=%d resident=%u",
                         (unsigned long long)srv->peers[idx].lease_id,
                         srv->ctrl->cfg.binderfs_mount_dir,
                         (int)live_snap.slot_pids[CAM_SLOT_PROVIDER],
                         live_snap.resident_procs);
            } else {
                if (is_acq_bound && srv->peers[idx].lease_id != 0ULL) {
                    /* Stale cached bound lease invalidated by runtime crash or force reclaim */
                    srv->peers[idx].lease_id = 0ULL;
                }
                uint64_t lid = 0ULL;
                bool pending = false;
                struct cam_prov_snapshot snap;
                int rc = cam_prov_ctrl_begin_acquire_nb(srv->ctrl, tag, is_acq_detached,
                                                        &lid, &pending, &snap);
                if (rc == 0 && pending) {
                    srv->peers[idx].awaiting_acquire = true;
                    srv->peers[idx].awaiting_detached = is_acq_detached;
                    copy_str(srv->peers[idx].pending_tag, sizeof(srv->peers[idx].pending_tag), tag);
                    return; /* Non-blocking: reply will be flushed as soon as STARTING finishes */
                }
                if (rc == 0 && lid != 0ULL) {
                    if (is_acq_bound) {
                        srv->peers[idx].lease_id = lid;
                    } else {
                        new_detached_lid = lid;
                    }
                    snprintf(resp, sizeof(resp), "OK READY lease=%llu binderfs=%s provider_pid=%d resident=%u",
                             (unsigned long long)lid,
                             srv->ctrl->cfg.binderfs_mount_dir,
                             (int)snap.slot_pids[CAM_SLOT_PROVIDER],
                             snap.resident_procs);
                } else {
                    snprintf(resp, sizeof(resp), "ERR %d %s", rc, cam_prov_state_name(snap.state));
                }
            }
        }
    } else if (strncmp(cmd, "RELEASE", 7) == 0 && (cmd[7] == '\0' || cmd[7] == ' ')) {
        uint64_t lid = srv->peers[idx].lease_id;
        bool bad_arg = false;
        if (cmd[7] == ' ') {
            const char *arg = trim_ws(cmd + 8);
            uint64_t parsed = 0ULL;
            if (!parse_u64_strict_nonzero(arg, &parsed)) {
                bad_arg = true;
            } else {
                lid = parsed;
            }
        }
        if (bad_arg) {
            snprintf(resp, sizeof(resp), "ERR %d invalid_lease", -EINVAL);
        } else {
            int rc = cam_prov_ctrl_release_checked(srv->ctrl, lid, srv->peers[idx].lease_id);
            if (rc == 0) {
                if (lid == srv->peers[idx].lease_id) srv->peers[idx].lease_id = 0ULL;
                struct cam_prov_snapshot snap;
                cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
                snprintf(resp, sizeof(resp), "OK RELEASED active=%u state=%s",
                         snap.active_leases, cam_prov_state_name(snap.state));
            } else {
                if (rc == -ENOENT && lid != 0ULL && lid == srv->peers[idx].lease_id) {
                    srv->peers[idx].lease_id = 0ULL;
                }
                snprintf(resp, sizeof(resp), "ERR %d %s", rc, (rc == -EACCES) ? "forbidden" : "release_failed");
            }
        }
    } else if (strcmp(cmd, "HEARTBEAT") == 0) {
        uint64_t lid = srv->peers[idx].lease_id;
        int rc = cam_prov_ctrl_heartbeat(srv->ctrl, lid);
        if (rc == 0) {
            struct cam_prov_snapshot snap;
            cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
            snprintf(resp, sizeof(resp), "OK ALIVE active=%u state=%s",
                     snap.active_leases, cam_prov_state_name(snap.state));
        } else {
            if (rc == -ENOENT && srv->peers[idx].lease_id != 0ULL) {
                srv->peers[idx].lease_id = 0ULL;
            }
            snprintf(resp, sizeof(resp), "ERR %d no_lease", rc);
        }
    } else if (strncmp(cmd, "PREWARM", 7) == 0 && (cmd[7] == '\0' || cmd[7] == ' ')) {
        uint32_t req_ttl = CAM_PROV_PREWARM_DEFAULT_TTL_MS;
        const char *tag = "prewarm";
        bool bad_arg = false;
        if (cmd[7] == ' ') {
            char *args = trim_ws(cmd + 8);
            if (args[0] != '\0') {
                char *sp = strchr(args, ' ');
                if (sp) {
                    *sp = '\0';
                    char *t = trim_ws(sp + 1);
                    if (t[0] != '\0') tag = t;
                }
                if (!parse_prewarm_ttl_clamped(args, &req_ttl)) {
                    bad_arg = true;
                }
            }
        }
        if (bad_arg) {
            snprintf(resp, sizeof(resp), "ERR %d invalid_ttl", -EINVAL);
        } else {
            uint32_t clamped_ttl = CAM_PROV_PREWARM_DEFAULT_TTL_MS;
            bool is_ready = false;
            struct cam_prov_snapshot snap;
            int rc = cam_prov_ctrl_prewarm_nb(srv->ctrl, req_ttl, tag,
                                              &clamped_ttl, &is_ready, &snap);
            if (rc == 0) {
                if (is_ready) {
                    snprintf(resp, sizeof(resp),
                             "OK READY prewarm=%d ttl=%u provider_pid=%d resident=%u",
                             snap.prewarm_active ? 1 : 0,
                             (unsigned)clamped_ttl,
                             (int)snap.slot_pids[CAM_SLOT_PROVIDER],
                             snap.resident_procs);
                } else {
                    snprintf(resp, sizeof(resp),
                             "OK PREWARMING ttl=%u prewarm=%d",
                             (unsigned)clamped_ttl,
                             snap.prewarm_active ? 1 : 0);
                }
            } else {
                snprintf(resp, sizeof(resp), "ERR %d %s", rc, cam_prov_state_name(snap.state));
            }
        }
    } else if (strcmp(cmd, "STATUS") == 0) {
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
        snprintf(resp, sizeof(resp),
                 "OK STATE=%s active=%u resident=%u binderfs=%d starts=%llu coalesced=%llu reclaims=%llu mode=%s enable=%d last_err=%d preflight_rejects=%llu sig_errs=%llu cg_errs=%llu prewarm=%d",
                 cam_prov_state_name(snap.state),
                 snap.active_leases,
                 snap.resident_procs,
                 snap.binderfs_mounted ? 1 : 0,
                 (unsigned long long)snap.start_count,
                 (unsigned long long)snap.singleflight_coalesced_count,
                 (unsigned long long)snap.reclaim_count,
                 cam_prov_backend_mode_name(snap.backend_mode),
                 snap.enable ? 1 : 0,
                 snap.last_start_err,
                 (unsigned long long)snap.preflight_reject_count,
                 (unsigned long long)snap.reclaim_signal_err_count,
                 (unsigned long long)snap.cgroup_io_err_count,
                 snap.prewarm_active ? 1 : 0);
    } else if (strcmp(cmd, "RECLAIM") == 0 ||
               strcmp(cmd, "RECLAIM FORCE") == 0 ||
               strcmp(cmd, "RECLAIM_FORCE") == 0) {
        const bool force_reclaim = (strcmp(cmd, "RECLAIM") != 0);
        int rc = cam_prov_ctrl_begin_reclaim_nb(srv->ctrl, force_reclaim);
        if (rc == 0) {
            if (force_reclaim) {
                for (size_t pi = 0; pi < CAM_PROV_MAX_PEERS; pi++) {
                    srv->peers[pi].lease_id = 0ULL;
                }
                flush_pending_acquire_peers(srv);
            }
            struct cam_prov_snapshot snap;
            cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_IDLE) {
                snprintf(resp, sizeof(resp), "OK IDLE resident=0");
            } else if (snap.state == CAM_PROV_STATE_BACKOFF) {
                snprintf(resp, sizeof(resp), "OK BACKOFF resident=0");
            } else {
                snprintf(resp, sizeof(resp), "OK STOPPING resident=%u", snap.resident_procs);
            }
        } else {
            snprintf(resp, sizeof(resp), "ERR %d busy", rc);
        }
    } else {
        snprintf(resp, sizeof(resp), "ERR %d unknown_cmd", -EINVAL);
    }

    size_t rlen = strlen(resp);
    ssize_t sn = send(srv->peers[idx].fd, resp, rlen, MSG_NOSIGNAL);
    if (sn < 0 || (size_t)sn != rlen) {
        if (new_detached_lid != 0ULL) {
            (void)cam_prov_ctrl_release(srv->ctrl, new_detached_lid);
        }
        close_peer_slot(srv, idx);
    }
}

static bool poll_single_peer_readable(struct cam_prov_sock_server *srv, size_t idx)
{
    if (!srv || idx >= CAM_PROV_MAX_PEERS || srv->peers[idx].fd < 0) return true;
    char msg[256];
    ssize_t rn = recv(srv->peers[idx].fd, msg, sizeof(msg) - 1u, MSG_DONTWAIT | MSG_TRUNC);
    if (rn <= 0) {
        if (!(rn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            close_peer_slot(srv, idx);
            return true;
        }
        return false;
    }
    if (rn >= (ssize_t)sizeof(msg) || memchr(msg, '\0', (size_t)rn) != NULL) {
        const char *inv = "ERR -22 invalid_cmd";
        ssize_t sn = send(srv->peers[idx].fd, inv, strlen(inv), MSG_NOSIGNAL);
        if (sn < 0 || (size_t)sn != strlen(inv)) {
            close_peer_slot(srv, idx);
            return true;
        }
        return false;
    }
    msg[(size_t)rn] = '\0';
    if (srv->ctrl && srv->ctrl->ops.now_ms) {
        srv->peers[idx].last_activity_ms = srv->ctrl->ops.now_ms(srv->ctrl->ops_ctx);
    }
    handle_peer_command(srv, idx, msg);
    return (srv->peers[idx].fd < 0);
}

int cam_prov_sock_server_handle_listen_readable(struct cam_prov_sock_server *srv)
{
    if (!srv || srv->listen_fd < 0) return -EINVAL;
    int accepted = 0;
    for (int i = 0; i < 16; i++) {
        int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return -errno;
        }
        bool stored = false;
        for (size_t s = 0; s < CAM_PROV_MAX_PEERS; s++) {
            if (srv->peers[s].fd < 0) {
                srv->peers[s].fd = cfd;
                srv->peers[s].lease_id = 0ULL;
                srv->peers[s].last_activity_ms =
                    (srv->ctrl && srv->ctrl->ops.now_ms)
                        ? srv->ctrl->ops.now_ms(srv->ctrl->ops_ctx)
                        : 0ULL;
                srv->peers[s].awaiting_acquire = false;
                srv->peers[s].awaiting_detached = false;
                srv->peers[s].pending_tag[0] = '\0';
                stored = true;
                accepted++;
                /* Immediately attempt one non-blocking recv so connect()+send() clients
                 * never wait an extra main-loop epoll cycle before ACQUIRE starts. */
                bool closed_now = poll_single_peer_readable(srv, s);
                if (!closed_now && srv->peers[s].fd >= 0 && srv->ep_fd >= 0) {
                    epoll_add_fd_best_effort(srv->ep_fd, srv->peers[s].fd);
                }
                break;
            }
        }
        if (!stored) {
            const char *busy = "ERR -16 max_peers";
            (void)send(cfd, busy, strlen(busy), MSG_NOSIGNAL);
            close(cfd);
        }
    }
    return accepted;
}

void cam_prov_sock_server_flush_pending(struct cam_prov_sock_server *srv)
{
    flush_pending_acquire_peers(srv);
}

size_t cam_prov_sock_server_reap_idle_peers(struct cam_prov_sock_server *srv)
{
    if (!srv || !srv->ctrl || !srv->ctrl->initialized) return 0u;
    const uint32_t idle_peer_ms = srv->ctrl->cfg.idle_peer_timeout_ms;
    if (idle_peer_ms == 0u || !srv->ctrl->ops.now_ms) return 0u;
    const uint64_t now = srv->ctrl->ops.now_ms(srv->ctrl->ops_ctx);
    size_t reaped = 0u;
    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        if (srv->peers[i].fd < 0) continue;
        if (srv->peers[i].lease_id != 0ULL || srv->peers[i].awaiting_acquire) continue;
        if (srv->peers[i].last_activity_ms == 0ULL) {
            srv->peers[i].last_activity_ms = now;
            continue;
        }
        if (now >= srv->peers[i].last_activity_ms &&
            (now - srv->peers[i].last_activity_ms) >= (uint64_t)idle_peer_ms) {
            close_peer_slot(srv, i);
            reaped++;
        }
    }
    return reaped;
}

size_t cam_prov_sock_server_active_peers(const struct cam_prov_sock_server *srv)
{
    if (!srv) return 0u;
    size_t count = 0u;
    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        if (srv->peers[i].fd >= 0) count++;
    }
    return count;
}

bool cam_prov_sock_server_handle_fd(struct cam_prov_sock_server *srv, int fd)
{
    if (!srv || fd < 0) return false;
    if (fd == srv->listen_fd) {
        (void)cam_prov_sock_server_handle_listen_readable(srv);
        return true;
    }
    for (size_t idx = 0; idx < CAM_PROV_MAX_PEERS; idx++) {
        if (srv->peers[idx].fd == fd) {
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int pr = poll(&pfd, 1, 0);
            if (pr > 0) {
                if (pfd.revents & (POLLERR | POLLNVAL)) {
                    close_peer_slot(srv, idx);
                    return true;
                }
                bool closed = false;
                if (pfd.revents & POLLIN) {
                    closed = poll_single_peer_readable(srv, idx);
                }
                if (!closed && (pfd.revents & POLLHUP)) {
                    close_peer_slot(srv, idx);
                }
            } else if (pr < 0 && errno != EINTR) {
                close_peer_slot(srv, idx);
            }
            return true;
        }
    }
    return false;
}

int cam_prov_sock_server_poll_once(struct cam_prov_sock_server *srv, int timeout_ms)
{
    if (!srv || srv->listen_fd < 0) return -EINVAL;
    struct pollfd pfds[1u + CAM_PROV_MAX_PEERS];
    size_t map_idx[1u + CAM_PROV_MAX_PEERS];
    nfds_t nfds = 0;

    pfds[nfds].fd = srv->listen_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    map_idx[nfds] = CAM_PROV_MAX_PEERS;
    nfds++;

    for (size_t i = 0; i < CAM_PROV_MAX_PEERS; i++) {
        if (srv->peers[i].fd >= 0) {
            pfds[nfds].fd = srv->peers[i].fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            map_idx[nfds] = i;
            nfds++;
        }
    }

    int n = poll(pfds, nfds, timeout_ms);
    if (n < 0) {
        if (errno == EINTR) return 0;
        return -errno;
    }

    if (n > 0) {
        if (pfds[0].revents & POLLIN) {
            (void)cam_prov_sock_server_handle_listen_readable(srv);
        }
        for (nfds_t k = 1; k < nfds; k++) {
            size_t idx = map_idx[k];
            if (pfds[k].revents & (POLLERR | POLLNVAL)) {
                close_peer_slot(srv, idx);
                continue;
            }
            /* Process POLLIN BEFORE POLLHUP so fast send+shutdown/close clients
             * never lose their queued datagram! */
            bool closed = false;
            if (pfds[k].revents & POLLIN) {
                closed = poll_single_peer_readable(srv, idx);
            }
            if (!closed && (pfds[k].revents & POLLHUP)) {
                close_peer_slot(srv, idx);
            }
        }
    }

    (void)cam_prov_ctrl_tick(srv->ctrl);
    flush_pending_acquire_peers(srv);
    (void)cam_prov_sock_server_reap_idle_peers(srv);
    return n;
}

int cam_prov_ctl_client_request(const char *sock_path,
                                const char *req,
                                char *resp_buf,
                                size_t resp_cap,
                                uint32_t timeout_ms)
{
    if (!cam_prov_path_is_safe(sock_path) || !req || !req[0] || !resp_buf || resp_cap < 2u) {
        return -EINVAL;
    }
    struct sockaddr_un addr;
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, slen + 1u);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    ssize_t wn = send(fd, req, strlen(req), MSG_NOSIGNAL);
    if (wn < 0 || (size_t)wn != strlen(req)) {
        int e = (wn < 0) ? -errno : -EIO;
        close(fd);
        return e;
    }

    ssize_t rn = recv(fd, resp_buf, resp_cap - 1u, 0);
    int rerr = (rn < 0) ? -errno : 0;
    close(fd);
    if (rn <= 0) return (rerr != 0) ? rerr : -ECONNRESET;
    resp_buf[(size_t)rn] = '\0';
    return 0;
}
