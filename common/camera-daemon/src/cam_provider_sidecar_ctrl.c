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
#define CAM_BC_RELEASE         ((uint32_t)_IOW('c', 6, uint32_t))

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
    cfg->enable = false;
    cfg->legacy_os4_bridge_keep = true;
    cfg->backend_mode = CAM_PROV_MODE_LEGACY_RCI;
    cfg->isolate_mount_ns = true;
    cfg->require_mivi_plugins = true;
    cfg->require_bgservice_probe = true;
    cfg->require_postproc_probe = false;
    cfg->min_mivi_plugin_count = 20u;
    cfg->min_suite_count = 15u;
    cfg->idle_timeout_ms = CAM_PROV_DEFAULT_IDLE_TIMEOUT_MS;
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
            } else if (strcmp(key, "legacy_os4_bridge_keep") == 0) {
                if (!parse_bool01(val, &tmp.legacy_os4_bridge_keep)) return -EINVAL;
            } else if (strcmp(key, "backend_mode") == 0) {
                if (strcmp(val, "legacy_rci") == 0) tmp.backend_mode = CAM_PROV_MODE_LEGACY_RCI;
                else if (strcmp(val, "aidl_dual") == 0) tmp.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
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
            } else if (strcmp(key, "min_mivi_plugin_count") == 0) {
                if (!parse_u32_strict(val, 0u, 256u, &tmp.min_mivi_plugin_count)) return -EINVAL;
            } else if (strcmp(key, "min_suite_count") == 0) {
                if (!parse_u32_strict(val, 0u, 64u, &tmp.min_suite_count)) return -EINVAL;
            } else if (strcmp(key, "idle_timeout_ms") == 0) {
                if (!parse_u32_strict(val, CAM_PROV_MIN_IDLE_TIMEOUT_MS, CAM_PROV_MAX_IDLE_TIMEOUT_MS, &tmp.idle_timeout_ms)) return -EINVAL;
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
        case CAM_SLOT_PROVIDER:          return "vendor.xring.camera.provider-service";
        case CAM_SLOT_AIDLBGSERVICE:     return "aidlbgservice";
        case CAM_SLOT_POSTPROCSERVICE:   return "postprocservice";
        default:                         return "unknown";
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

static pid_t default_spawn_service(const struct cam_prov_spawn_req *req, void *ctx)
{
    (void)ctx;
    if (!req || !req->bin_path || !req->bin_path[0]) return -EINVAL;

    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid > 0) {
        (void)setpgid(pid, pid);
        return pid;
    }

    /* Child: place in isolated process group to prevent orphan leaks on reclaim */
    (void)setpgid(0, 0);
    (void)prctl(PR_SET_PDEATHSIG, SIGTERM);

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
            static const gid_t cam_gids[] = {
                1000, /* system */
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
            if (setgroups(sizeof(cam_gids) / sizeof(cam_gids[0]), cam_gids) != 0) {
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

    char *argv_exec[3];
    argv_exec[0] = (char *)req->bin_path;
    argv_exec[1] = (char *)req->arg1;
    argv_exec[2] = NULL;
    execve(req->bin_path, argv_exec, environ);
    _exit(127);
}

static void binder_send_cleanup_cmds(int fd, uint64_t reply_buf, bool has_handle, uint32_t handle)
{
    uint8_t wbuf[32];
    size_t wlen = 0u;
    if (has_handle) {
        uint32_t cmd_rel = CAM_BC_RELEASE;
        memcpy(wbuf + wlen, &cmd_rel, 4u);
        wlen += 4u;
        memcpy(wbuf + wlen, &handle, 4u);
        wlen += 4u;
    }
    if (reply_buf != 0ULL) {
        uint32_t cmd_free = CAM_BC_FREE_BUFFER;
        memcpy(wbuf + wlen, &cmd_free, 4u);
        wlen += 4u;
        memcpy(wbuf + wlen, &reply_buf, 8u);
        wlen += 8u;
    }
    if (wlen > 0u) {
        struct cam_binder_write_read bwr;
        memset(&bwr, 0, sizeof(bwr));
        bwr.write_size = (int64_t)wlen;
        bwr.write_buffer = (uint64_t)(uintptr_t)wbuf;
        (void)ioctl(fd, CAM_BINDER_WRITE_READ, &bwr);
    }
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
                bool has_handle = false;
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
                    if (rc == 0 && handle != 0u) has_handle = true;
                }
                binder_send_cleanup_cmds(fd, rtr.data.ptr.buffer, has_handle, handle);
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

static int default_send_signal(pid_t pid, int sig, void *ctx)
{
    (void)ctx;
    if (pid <= 1) return -EINVAL;
    /* Signal whole process group first if possible, fall back to single pid */
    if (kill(-pid, sig) == 0) return 0;
    if (kill(pid, sig) == 0) return 0;
    return -errno;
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
}

/* ==================== Lifecycle Controller State Machine ==================== */

static void ctrl_logf(struct cam_prov_ctrl *ctrl, const char *fmt, ...)
{
    if (!ctrl || !ctrl->ops.log_line) return;
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    ctrl->ops.log_line(msg, ctrl->ops_ctx);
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
    out->preflight_reject_count = ctrl->preflight_reject_count;
    out->idle_since_ms = ctrl->idle_since_ms;
    out->backoff_until_ms = ctrl->backoff_until_ms;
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
    if (slot == CAM_SLOT_AIDLBGSERVICE) {
        return ctrl->bgservice_mode == CAM_AUX_STANDALONE_PROCESS;
    }
    return false;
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
            (void)kill(-pid, SIGKILL);
            int wst = 0;
            pid_t r = waitpid(pid, &wst, WNOHANG);
            if (r == pid || (r < 0 && errno == ECHILD)) {
                ctrl->slot_pids[idx] = -1;
                return true;
            }
            return false;
        }
        if (errno == ECHILD) {
            ctrl->slot_pids[idx] = -1;
            return true;
        }
        return false;
    }

    int wst = 0;
    pid_t r = ctrl->ops.waitpid_nb(pid, &wst, ctrl->ops_ctx);
    if (r == pid || (r < 0 && errno == ECHILD)) {
        ctrl->slot_pids[idx] = -1;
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

/* Non-blocking single reap pass; returns true once resident==0 & binderfs unmounted. */
static bool stop_step_locked(struct cam_prov_ctrl *ctrl)
{
    bool any_alive = false;
    for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
        if (ctrl->slot_pids[i] <= 0) continue;
        if (!reap_slot_reclaim_locked(ctrl, i)) {
            any_alive = true;
        }
    }

    if (any_alive) {
        uint64_t now = ctrl->ops.now_ms(ctrl->ops_ctx);
        if (now >= ctrl->stop_deadline_ms) {
            if (!ctrl->stop_sigkill_sent) {
                for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
                    if (ctrl->slot_pids[i] > 0) {
                        (void)ctrl->ops.send_signal(ctrl->slot_pids[i], SIGKILL, ctrl->ops_ctx);
                    }
                }
                ctrl->stop_sigkill_sent = true;
                ctrl->stop_deadline_ms = now + 500ULL;
                /* Immediate zero-sleep reap check after SIGKILL */
                any_alive = false;
                for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
                    if (ctrl->slot_pids[i] <= 0) continue;
                    if (!reap_slot_reclaim_locked(ctrl, i)) {
                        any_alive = true;
                    }
                }
            } else {
                /* Force-clear table slots if custom mock ignores SIGKILL past deadline */
                for (int i = 0; i < CAM_SLOT_COUNT; i++) {
                    ctrl->slot_pids[i] = -1;
                }
                any_alive = false;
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
    pthread_cond_broadcast(&ctrl->cv);
    return true;
}

/* Initiate non-blocking reverse-order SIGTERM teardown (ZERO sleep). Returns true if already done. */
static bool stop_begin_locked(struct cam_prov_ctrl *ctrl, bool is_reclaim, bool enters_backoff)
{
    bool had_any = (count_resident_locked(ctrl) > 0u);
    ctrl->state = CAM_PROV_STATE_STOPPING;
    ctrl->stop_is_reclaim = (is_reclaim && had_any);
    ctrl->stop_enters_backoff = enters_backoff;
    ctrl->stop_sigkill_sent = false;
    ctrl->stop_deadline_ms = ctrl->ops.now_ms(ctrl->ops_ctx) + (uint64_t)ctrl->cfg.stop_grace_ms;

    if (had_any) {
        for (int i = CAM_SLOT_COUNT - 1; i >= 0; i--) {
            if (ctrl->slot_pids[i] > 0) {
                (void)ctrl->ops.send_signal(ctrl->slot_pids[i], SIGTERM, ctrl->ops_ctx);
            }
        }
    }
    return stop_step_locked(ctrl);
}

/* Drain an in-progress STOPPING state synchronously (for sync callers / destroy). */
static void stop_drain_sync_locked(struct cam_prov_ctrl *ctrl)
{
    while (ctrl->state == CAM_PROV_STATE_STOPPING) {
        if (stop_step_locked(ctrl)) break;
        uint32_t step = ctrl->stop_sigkill_sent ? 5u : 10u;
        pthread_mutex_unlock(&ctrl->mu);
        ctrl->ops.sleep_ms(step, ctrl->ops_ctx);
        pthread_mutex_lock(&ctrl->mu);
    }
}

/* Non-blocking startup wave: preflight -> mount binderfs -> spawn services (ZERO sleep). */
static int start_begin_locked(struct cam_prov_ctrl *ctrl)
{
    struct cam_prov_preflight_report pre;
    int prc = cam_prov_preflight_assets(&ctrl->cfg, &pre);
    if (prc != 0) {
        ctrl->preflight_reject_count++;
        ctrl_logf(ctrl, "preflight FAIL-CLOSED rc=%d reason=%s", prc, pre.reason);
        return prc;
    }
    ctrl->bgservice_mode = pre.bgservice_mode;
    ctrl->postproc_mode = pre.postproc_mode;

    /* 1. Mount isolated camera binderfs */
    uint32_t bmajor = 0u;
    int mrc = ctrl->ops.mount_binderfs(ctrl->cfg.binderfs_mount_dir, &bmajor, ctrl->ops_ctx);
    if (mrc != 0) {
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

    /* 2. Spawn isolated servicemanager */
    struct cam_prov_spawn_req sm_req;
    memset(&sm_req, 0, sizeof(sm_req));
    sm_req.slot = CAM_SLOT_SERVICEMANAGER;
    sm_req.name = cam_prov_slot_name(CAM_SLOT_SERVICEMANAGER);
    sm_req.bin_path = ctrl->cfg.servicemanager_bin;
    sm_req.binderfs_dir = ctrl->cfg.binderfs_mount_dir;
    sm_req.binder_dev_path = binder_dev;
    sm_req.secon = "u:r:dijun_sidecar_sm:s0";
    sm_req.ld_preload = "/system/lib64/libsidecar_selinux_shim.so";
    sm_req.uid = 1000u;
    sm_req.gid = 1000u;
    sm_req.caps_mask = (1ULL << CAP_SYS_NICE);
    sm_req.arg1 = sm_arg;
    sm_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;

    pid_t sm_pid = ctrl->ops.spawn_service(&sm_req, ctrl->ops_ctx);
    if (sm_pid <= 1) {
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
            return -ENOENT;
        }
        struct cam_prov_spawn_req vnd_req = sm_req;
        vnd_req.slot = CAM_SLOT_VNDSERVICEMANAGER;
        vnd_req.name = cam_prov_slot_name(CAM_SLOT_VNDSERVICEMANAGER);
        vnd_req.bin_path = vnd_bin;
        vnd_req.binder_dev_path = vndbinder_dev;
        vnd_req.arg1 = vnd_arg;
        pid_t vpid = ctrl->ops.spawn_service(&vnd_req, ctrl->ops_ctx);
        if (vpid <= 1) {
            return (vpid < 0) ? (int)vpid : -ECHILD;
        }
        ctrl->slot_pids[CAM_SLOT_VNDSERVICEMANAGER] = vpid;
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
        al_req.uid = 1000u;
        al_req.gid = 1000u;
        al_req.caps_mask = 0ULL;
        al_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;
        pid_t apid = ctrl->ops.spawn_service(&al_req, ctrl->ops_ctx);
        if (apid > 1) {
            ctrl->slot_pids[CAM_SLOT_ALLOCATOR] = apid;
        }
    }

    /* 5. Spawn Stock OS4 Camera AIDL Provider (ZERO CAP_DAC_OVERRIDE, stock .rc caps) */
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
    pr_req.uid = 1047u; /* cameraserver */
    pr_req.gid = 1006u; /* camera */
    pr_req.caps_mask = (1ULL << CAP_SYS_NICE) | (1ULL << CAP_SYS_RESOURCE) |
                       (1ULL << CAP_BLOCK_SUSPEND) | (1ULL << CAP_IPC_LOCK) |
                       (1ULL << CAP_FOWNER);
    pr_req.isolate_mount_ns = ctrl->cfg.isolate_mount_ns;
    pid_t pr_pid = ctrl->ops.spawn_service(&pr_req, ctrl->ops_ctx);
    if (pr_pid <= 1) {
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
            return (ppid < 0) ? (int)ppid : -ECHILD;
        }
        ctrl->slot_pids[CAM_SLOT_POSTPROCSERVICE] = ppid;
    }

    ctrl->prov_ready = false;
    ctrl->bg_ready = !ctrl->cfg.require_bgservice_probe;
    ctrl->pp_ready = !ctrl->cfg.require_postproc_probe;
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

    enum cam_prov_service_slot dead_slot = CAM_SLOT_COUNT;
    if (poll_any_critical_dead_locked(ctrl, &dead_slot)) {
        ctrl_logf(ctrl, "startup aborted: critical slot %s exited prematurely", cam_prov_slot_name(dead_slot));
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
        if (p_ready && !b_ready) {
            uint64_t t1 = ctrl->ops.now_ms(ctrl->ops_ctx);
            if (t1 < step_start_ms || (t1 - step_start_ms) < 15ULL) {
                if (ctrl->ops.probe_aidl_service(mount_copy, CAM_PROV_AIDL_BGSERVICE_NAME, ctrl->ops_ctx) == 0) {
                    b_ready = true;
                }
            }
        }
        if (p_ready && b_ready && !pp_ready) {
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

    ctrl->prov_ready = p_ready;
    ctrl->bg_ready = b_ready;
    ctrl->pp_ready = pp_ready;

    if (p_ready && b_ready && pp_ready) {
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
        ctrl_logf(ctrl, "READY binderfs=%s provider_pid=%d resident=%u",
                  ctrl->cfg.binderfs_mount_dir,
                  (int)ctrl->slot_pids[CAM_SLOT_PROVIDER],
                  count_resident_locked(ctrl));
        pthread_cond_broadcast(&ctrl->cv);
        return 0;
    }

    if (ctrl->ops.now_ms(ctrl->ops_ctx) >= ctrl->start_deadline_ms) {
        ctrl_logf(ctrl, "startup health probe timed out (prov=%d bg=%d pp=%d); rolling back",
                  p_ready ? 1 : 0, b_ready ? 1 : 0, pp_ready ? 1 : 0);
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

    ctrl->ops_ctx = ops_ctx;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        ctrl->slot_pids[i] = -1;
    }
    ctrl->state = CAM_PROV_STATE_IDLE;
    if (pthread_mutex_init(&ctrl->mu, NULL) != 0) return -ENOMEM;
    if (pthread_cond_init(&ctrl->cv, NULL) != 0) {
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
    ctrl->state = CAM_PROV_STATE_IDLE;
    pthread_cond_broadcast(&ctrl->cv);
    pthread_mutex_unlock(&ctrl->mu);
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
                while (ctrl->state == CAM_PROV_STATE_STOPPING) {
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
            while (ctrl->state == CAM_PROV_STATE_STOPPING) {
                pthread_cond_wait(&ctrl->cv, &ctrl->mu);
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
        ctrl->last_start_err = 0;

        int brc = start_begin_locked(ctrl);
        if (brc != 0) {
            ctrl->last_start_err = brc;
            bool enter_bo = !(brc == -ENOENT || brc == -EPERM || brc == -EINVAL);
            (void)stop_begin_locked(ctrl, false, enter_bo);
            stop_drain_sync_locked(ctrl);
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

    /* IDLE -> launch non-blocking startup wave (ZERO sleep!) */
    ctrl->state = CAM_PROV_STATE_STARTING;
    ctrl->start_generation++;
    ctrl->last_start_err = 0;

    int brc = start_begin_locked(ctrl);
    if (brc != 0) {
        ctrl->last_start_err = brc;
        bool enter_bo = !(brc == -ENOENT || brc == -EPERM || brc == -EINVAL);
        (void)stop_begin_locked(ctrl, false, enter_bo);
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
    }

    if (ctrl->state == CAM_PROV_STATE_READY && ctrl->active_leases == 0u) {
        ctrl->idle_since_ms = now;
        ctrl->state = CAM_PROV_STATE_DRAINING;
    }

    if (ctrl->state == CAM_PROV_STATE_DRAINING && ctrl->active_leases == 0u) {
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
        while (ctrl->state == CAM_PROV_STATE_STARTING || ctrl->state == CAM_PROV_STATE_STOPPING) {
            pthread_cond_wait(&ctrl->cv, &ctrl->mu);
        }
        clear_all_leases_locked(ctrl);
    }

    if ((ctrl->state == CAM_PROV_STATE_IDLE || (!force && ctrl->state == CAM_PROV_STATE_BACKOFF)) &&
        count_resident_locked(ctrl) == 0u && !ctrl->binderfs_mounted) {
        pthread_mutex_unlock(&ctrl->mu);
        return 0;
    }
    (void)stop_begin_locked(ctrl, true, false);
    stop_drain_sync_locked(ctrl);
    pthread_mutex_unlock(&ctrl->mu);
    return 0;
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
    pthread_mutex_unlock(&ctrl->mu);
    return 0;
}

bool cam_prov_ctrl_on_child_reaped(struct cam_prov_ctrl *ctrl, pid_t pid, int wstatus)
{
    if (!ctrl || !ctrl->initialized || pid <= 0) return false;
    (void)wstatus;
    pthread_mutex_lock(&ctrl->mu);
    bool matched = false;
    bool critical = false;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (ctrl->slot_pids[i] == pid) {
            ctrl->slot_pids[i] = -1;
            matched = true;
            critical = is_slot_critical_locked(ctrl, (enum cam_prov_service_slot)i);
            break;
        }
    }
    if (matched) {
        if (ctrl->state == CAM_PROV_STATE_STOPPING) {
            (void)stop_step_locked(ctrl);
        } else if (critical &&
                   (ctrl->state == CAM_PROV_STATE_READY || ctrl->state == CAM_PROV_STATE_DRAINING)) {
            clear_all_leases_locked(ctrl);
            ctrl->last_start_err = -ECHILD;
            (void)stop_begin_locked(ctrl, false, true);
        } else if (critical && ctrl->state == CAM_PROV_STATE_STARTING) {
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

int cam_prov_ctrl_recommended_epoll_timeout_ms(struct cam_prov_ctrl *ctrl)
{
    if (!ctrl || !ctrl->initialized) return 100;
    pthread_mutex_lock(&ctrl->mu);
    enum cam_prov_state st = ctrl->state;
    uint32_t pi = ctrl->cfg.probe_interval_ms;
    pthread_mutex_unlock(&ctrl->mu);
    if (st == CAM_PROV_STATE_STARTING || st == CAM_PROV_STATE_STOPPING) {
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
    srv->peers[idx].awaiting_acquire = false;
    srv->peers[idx].awaiting_detached = false;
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

        char resp[256];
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
    char resp[256];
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
    } else if (strcmp(cmd, "STATUS") == 0) {
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(srv->ctrl, &snap);
        snprintf(resp, sizeof(resp),
                 "OK STATE=%s active=%u resident=%u binderfs=%d starts=%llu coalesced=%llu reclaims=%llu",
                 cam_prov_state_name(snap.state),
                 snap.active_leases,
                 snap.resident_procs,
                 snap.binderfs_mounted ? 1 : 0,
                 (unsigned long long)snap.start_count,
                 (unsigned long long)snap.singleflight_coalesced_count,
                 (unsigned long long)snap.reclaim_count);
    } else if (strcmp(cmd, "RECLAIM") == 0) {
        int rc = cam_prov_ctrl_begin_reclaim_nb(srv->ctrl, false);
        if (rc == 0) {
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
