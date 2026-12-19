/* SPDX-License-Identifier: Apache-2.0 */
/* Controlled Sidecar HW TEE HAL manager (start-hals / stop-hals / status / run-in-sidecar).
 * Runs from host PID 1 namespace:
 *  - Creates sibling cgroup2 /dijun_sidecar_tee allowing ONLY 501:0 (/dev/rpmb0) for unique tee-supplicant
 *  - Binds host /dev/rpmb0 via O_PATH (zero chrdev_open) into Sidecar /dev/rpmb0
 *  - Sets /dev/tee0 to 0:1000 0660 and injects public ro.product.* / ro.boot.* props
 *  - Launches keymint@3.0-service.mitee & gatekeeper-service.mitee at uid=1000 under u:r:dijun_sidecar_tee:s0
 *    while keeping them strictly inside /dijun_sidecar cgroup (no /dev/rpmb0 access)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bpf_devcg.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/bpf.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270u
#endif
#ifndef BPF_DEVCG_DEV_BLOCK
#define BPF_DEVCG_DEV_BLOCK 1
#endif
#ifndef BPF_DEVCG_DEV_CHAR
#define BPF_DEVCG_DEV_CHAR 2
#endif

#define KM_HAL_BIN "/vendor/bin/hw/android.hardware.security.keymint@3.0-service.mitee"
#define GK_HAL_BIN "/vendor/bin/hw/android.hardware.gatekeeper-service.mitee"
#define KM_HAL_BASE "android.hardware.security.keymint@3.0-service.mitee"
#define GK_HAL_BASE "android.hardware.gatekeeper-service.mitee"
#define HAL_LOG_PATH "/data/vendor/mitee/km_gk_hal.log"
#define PROBE_BIN_IN_SIDECAR "/data/vendor/.hw_probe/km3_hw_probe"
#define PROP_SOCK_PATH "/dev/socket/property_service"
#define DIJUN_PROP_MSG_SETPROP2 0x00020001u
#define TEMP_CG2_MNT_PRIMARY  "/data/vendor/dijun/.cg2_hwctl"
#define TEMP_CG2_MNT_FALLBACK "/data/local/tmp/.cg2_hwctl"

#define SC_MAX_CG_PIDS 256u
#define SC_HAL_SETTLE_STEP_MS 25u
#define SC_HAL_SETTLE_MIN_TICKS 6u   /* 150ms post-exec liveness settle */
#define SC_HAL_SETTLE_MAX_TICKS 28u  /* 700ms max startup wait */

struct sidecar_pids {
    pid_t scp_pid;
    pid_t tee_supplicant_pid;
    pid_t keymint_pid;
    pid_t gatekeeper_pid;
    pid_t bridge_pid;
};

/* Write to existing cgroup/kernel pseudofile: strictly ZERO O_CREAT and ZERO O_TRUNC. */
static int write_text_file(const char *path, const char *text) {
    if (!path || !path[0] || !text) return -EINVAL;
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    size_t off = 0u;
    int err = 0;
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            err = -errno;
            break;
        }
        if (w == 0) {
            err = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && err == 0) err = -errno;
    return err;
}

static void sleep_ms_eintr(unsigned ms) {
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

static int read_small_file(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2u) return -EINVAL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n;
    do {
        n = read(fd, buf, cap - 1u);
    } while (n < 0 && errno == EINTR);
    int err = errno;
    close(fd);
    if (n < 0) return -err;
    buf[n] = '\0';
    return (int)n;
}

static void sc_join_sysroot(char *dst, size_t cap, const char *rel) {
#ifdef DIJUN_HOST_TEST_BUILD
    const char *root = getenv("DIJUN_SC_HW_CTL_SYSROOT");
    if (root && root[0] && strcmp(root, "/") != 0) {
        size_t rlen = strlen(root);
        while (rlen > 0u && root[rlen - 1u] == '/') rlen--;
        (void)snprintf(dst, cap, "%.*s%s", (int)rlen, root, rel);
        return;
    }
#endif
    (void)snprintf(dst, cap, "%s", rel);
}

/* Verify PID liveness strictly via /proc/<pid>/stat without kill(pid, 0):
 * init.dijun.sidecar.cfg launches dijun_tee_ready_wait/dijun_sidecar_wait without
 * CAP_KILL and SELinux denies dijun_sidecar_init self:capability {kill}, so
 * kill(uid_1000_pid, 0) always fails with EPERM even when HALs are healthy. */
static bool proc_pid_is_live(pid_t pid) {
    if (pid <= 1) return false;
    char rel[64], spath[320], sbuf[512];
    (void)snprintf(rel, sizeof(rel), "/proc/%d/stat", (int)pid);
    sc_join_sysroot(spath, sizeof(spath), rel);
    int n = read_small_file(spath, sbuf, sizeof(sbuf));
    if (n <= 0) return false;
    const char *rp = strrchr(sbuf, ')');
    if (!rp || rp[1] != ' ' || rp[2] == '\0') return false;
    char st = rp[2];
    return (st != 'Z' && st != 'X' && st != 'x');
}

static bool proc_pid_matches_hal(pid_t pid, const char *full_bin, const char *base_name) {
    if (!proc_pid_is_live(pid)) return false;
    char rel[64], cpath[320], cmd[512];
    (void)snprintf(rel, sizeof(rel), "/proc/%d/cmdline", (int)pid);
    sc_join_sysroot(cpath, sizeof(cpath), rel);
    int n = read_small_file(cpath, cmd, sizeof(cmd));
    if (n <= 0 || cmd[0] == '\0') return false;
    const char *base = strrchr(cmd, '/');
    base = base ? (base + 1) : cmd;
    return (strcmp(cmd, full_bin) == 0 || strcmp(base, base_name) == 0);
}

static int mkdir_p(const char *path, mode_t mode) {
    if (!path || !path[0]) {
        errno = EINVAL;
        return -EINVAL;
    }
    char tmp[384];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -ENAMETOOLONG;
    }
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            struct stat st;
            if (!(stat(tmp, &st) == 0 && S_ISDIR(st.st_mode))) {
                if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
            }
            *p = '/';
        }
    }
    struct stat st;
    if (!(stat(tmp, &st) == 0 && S_ISDIR(st.st_mode))) {
        if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    }
    return 0;
}

static bool pid_seen_add(pid_t *seen, size_t *seen_cnt, pid_t pid) {
    for (size_t i = 0; i < *seen_cnt; i++) {
        if (seen[i] == pid) return false;
    }
    if (*seen_cnt < SC_MAX_CG_PIDS) {
        seen[(*seen_cnt)++] = pid;
    }
    return true;
}

static void inspect_sidecar_pid(pid_t pid, struct sidecar_pids *out) {
    if (pid <= 1 || pid == getpid()) return;
    if (!proc_pid_is_live(pid)) return;
    char rel[64], cpath[320], cmd[512];
    (void)snprintf(rel, sizeof(rel), "/proc/%d/cmdline", (int)pid);
    sc_join_sysroot(cpath, sizeof(cpath), rel);
    int n = read_small_file(cpath, cmd, sizeof(cmd));
    if (n <= 0 || cmd[0] == '\0') return;
    const char *base = strrchr(cmd, '/');
    base = base ? (base + 1) : cmd;
    if (strcmp(base, "dijun_sidecar_init") == 0 && out->scp_pid <= 0) {
        out->scp_pid = pid;
    } else if (strcmp(base, "tee-supplicant") == 0 && out->tee_supplicant_pid <= 0) {
        out->tee_supplicant_pid = pid;
    } else if (strcmp(cmd, KM_HAL_BIN) == 0 || strcmp(base, KM_HAL_BASE) == 0) {
        out->keymint_pid = pid;
    } else if (strcmp(cmd, GK_HAL_BIN) == 0 || strcmp(base, GK_HAL_BASE) == 0) {
        out->gatekeeper_pid = pid;
    } else if (strcmp(base, "dijun_sec_fp_bridge") == 0 && out->bridge_pid <= 0) {
        out->bridge_pid = pid;
    }
}

static bool scan_cgroup_procs_file(const char *rel_cg_path,
                                   pid_t *seen,
                                   size_t *seen_cnt,
                                   struct sidecar_pids *out) {
    char cgpath[384];
    sc_join_sysroot(cgpath, sizeof(cgpath), rel_cg_path);
    int fd = open(cgpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return false;
    }
    char line[64];
    while (fgets(line, sizeof(line), fp) != NULL) {
        const char *p = line;
        while (*p != '\0' && (*p == ' ' || *p == '\t')) p++;
        if (!isdigit((unsigned char)*p)) continue;
        char *ep = NULL;
        long val = strtol(p, &ep, 10);
        if (ep == p || val <= 1L || val > 4194304L) continue;
        while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
        if (*ep != '\0') continue;
        pid_t pid = (pid_t)val;
        if (pid_seen_add(seen, seen_cnt, pid)) {
            inspect_sidecar_pid(pid, out);
        }
    }
    fclose(fp);
    return true;
}

static bool parse_pid_from_file(const char *path, pid_t *out_pid) {
    if (!path || !path[0] || !out_pid) return false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    char buf[64];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1u);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p)) return false;
    errno = 0;
    char *ep = NULL;
    long val = strtol(p, &ep, 10);
    if (errno != 0 || ep == p || val <= 1L || val > 4194304L) return false;
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
    if (*ep != '\0') return false;
    *out_pid = (pid_t)val;
    return true;
}

static pid_t lookup_verified_pidfile(const char *pid_name,
                                     const char *full_bin,
                                     const char *base_name) {
    static const char *const k_pid_dirs[] = {
        "/dev/dijun_sidecar_runtime",
        "/dev/unix/socket/dijun",
        "/data/vendor/dijun",
        "/data/dijun-sidecar/data_vendor/dijun",
    };
    const pid_t self_pid = getpid();
    for (size_t i = 0u; i < sizeof(k_pid_dirs) / sizeof(k_pid_dirs[0]); i++) {
        char rel[256], full[384];
        int rn = snprintf(rel, sizeof(rel), "%s/%s", k_pid_dirs[i], pid_name);
        if (rn <= 0 || (size_t)rn >= sizeof(rel)) continue;
        sc_join_sysroot(full, sizeof(full), rel);
        pid_t cand = 0;
        if (!parse_pid_from_file(full, &cand)) continue;
        if (cand <= 1 || cand == self_pid) continue;
        if (proc_pid_matches_hal(cand, full_bin ? full_bin : base_name, base_name)) {
            return cand;
        }
    }
    return 0;
}

static int write_hal_pidfile_atomic_0644(const char *rel_dir, const char *name, pid_t pid) {
    if (!rel_dir || !rel_dir[0] || !name || !name[0] || pid <= 1) return -EINVAL;
    char dir[320], dst[384], tmp[448], buf[32];
    sc_join_sysroot(dir, sizeof(dir), rel_dir);
    int dn = snprintf(dst, sizeof(dst), "%s/%s", dir, name);
    if (dn <= 0 || (size_t)dn >= sizeof(dst)) return -ENAMETOOLONG;

    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) return -EPERM;

    static unsigned s_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s/.%s.tmp.%ld.%u", dir, name, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return -ENAMETOOLONG;
    (void)unlink(tmp);

    int n = snprintf(buf, sizeof(buf), "%d\n", (int)pid);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -EINVAL;

    mode_t old_um = umask(0022);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int oerr = (fd < 0) ? errno : 0;
    (void)umask(old_um);
    if (fd < 0) return -oerr;

    int werr = 0;
    size_t off = 0u;
    while (off < (size_t)n) {
        ssize_t w = write(fd, buf + off, (size_t)n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && werr == 0) werr = -errno;
    if (werr != 0) {
        (void)unlink(tmp);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp);
        return -EPERM;
    }
    if (rename(tmp, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp);
        return rerr;
    }
    return 0;
}

static void publish_hal_pidfile(const char *name, pid_t pid) {
    if (!name || !name[0] || pid <= 1) return;
    (void)write_hal_pidfile_atomic_0644("/dev/dijun_sidecar_runtime", name, pid);
    (void)write_hal_pidfile_atomic_0644("/dev/unix/socket/dijun", name, pid);
    (void)write_hal_pidfile_atomic_0644("/data/vendor/dijun", name, pid);
}

static void unlink_hal_pidfile(const char *name) {
    if (!name || !name[0]) return;
    static const char *const k_dirs[] = {
        "/dev/dijun_sidecar_runtime",
        "/dev/unix/socket/dijun",
        "/data/vendor/dijun",
        "/data/dijun-sidecar/data_vendor/dijun",
    };
    for (size_t i = 0u; i < sizeof(k_dirs) / sizeof(k_dirs[0]); i++) {
        char rel[256], full[384];
        if (snprintf(rel, sizeof(rel), "%s/%s", k_dirs[i], name) >= (int)sizeof(rel)) continue;
        sc_join_sysroot(full, sizeof(full), rel);
        (void)unlink(full);
    }
}

/* Bounded Sidecar PID discovery:
 *  1) Primary: Sidecar cgroup.procs membership list (zero global opendir("/proc")).
 *  2) Fallback: deterministic controlled pidfiles (/dev/dijun_sidecar_runtime,
 *     /dev/unix/socket/dijun, /data/vendor/dijun, /data/dijun-sidecar/data_vendor/dijun)
 *     strictly verified via /proc/<pid>/{stat,cmdline} (zero CAP_KILL, zero /proc scan). */
static void scan_sidecar_pids(struct sidecar_pids *out) {
    memset(out, 0, sizeof(*out));
    static const char *const k_sidecar_cg_files[] = {
        "/sys/fs/cgroup/dijun_sidecar/cgroup.procs",
        "/sys/fs/cgroup/dijun_sidecar_tee/cgroup.procs",
        "/dev/cg2_bpf/dijun_sidecar/cgroup.procs",
        "/dev/cg2_bpf/dijun_sidecar_tee/cgroup.procs",
        "/dev/frz/dijun_sidecar/cgroup.procs",
        "/dev/pids/dijun_sidecar/cgroup.procs",
    };
    pid_t seen[SC_MAX_CG_PIDS];
    size_t seen_cnt = 0u;
    for (size_t i = 0; i < sizeof(k_sidecar_cg_files) / sizeof(k_sidecar_cg_files[0]); i++) {
        (void)scan_cgroup_procs_file(k_sidecar_cg_files[i], seen, &seen_cnt, out);
    }
    if (out->scp_pid <= 0) {
        out->scp_pid = lookup_verified_pidfile("sidecar_init.pid", NULL, "dijun_sidecar_init");
    }
    if (out->tee_supplicant_pid <= 0) {
        out->tee_supplicant_pid = lookup_verified_pidfile("tee_supplicant.pid", NULL, "tee-supplicant");
    }
    if (out->keymint_pid <= 0) {
        out->keymint_pid = lookup_verified_pidfile("keymint.pid", KM_HAL_BIN, KM_HAL_BASE);
    }
    if (out->gatekeeper_pid <= 0) {
        out->gatekeeper_pid = lookup_verified_pidfile("gatekeeper.pid", GK_HAL_BIN, GK_HAL_BASE);
    }
    if (out->bridge_pid <= 0) {
        out->bridge_pid = lookup_verified_pidfile("sec_fp_bridge.pid", NULL, "dijun_sec_fp_bridge");
    }
    if (out->scp_pid <= 0) out->scp_pid = out->bridge_pid;
}

#ifdef DIJUN_HOST_TEST_BUILD
typedef int (*sc_test_mount_cg2_fn)(const char *mp);
typedef int (*sc_test_umount_cg2_fn)(const char *mp);
static sc_test_mount_cg2_fn g_test_mount_cg2_fn = NULL;
static sc_test_umount_cg2_fn g_test_umount_cg2_fn = NULL;
#endif

static int try_mount_temp_cg2_at(const char *mp, char *cg2_root, size_t cap, bool *mounted_temp) {
    struct statfs sfs;
    if (statfs(mp, &sfs) == 0 && (uint32_t)sfs.f_type == CGROUP2_SUPER_MAGIC) {
        char probe[256];
        int pn = snprintf(probe, sizeof(probe), "%s/dijun_sidecar/cgroup.procs", mp);
        if (pn > 0 && (size_t)pn < sizeof(probe) && access(probe, F_OK) == 0) {
            *mounted_temp = false;
            snprintf(cg2_root, cap, "%s", mp);
            return 0;
        }
    }
    int mkrc = mkdir_p(mp, 0755);
    if (mkrc != 0) return mkrc;

    int mrc = -1;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_test_mount_cg2_fn != NULL) {
        mrc = g_test_mount_cg2_fn(mp);
    } else
#endif
    {
        mrc = mount("cgroup2", mp, "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    }
    if (mrc != 0) {
        int e = errno ? errno : EIO;
        if (e == EBUSY && statfs(mp, &sfs) == 0 && (uint32_t)sfs.f_type == CGROUP2_SUPER_MAGIC) {
            *mounted_temp = false;
            snprintf(cg2_root, cap, "%s", mp);
            return 0;
        }
        (void)rmdir(mp);
        errno = e;
        return -e;
    }
    *mounted_temp = true;
    snprintf(cg2_root, cap, "%s", mp);
    return 0;
}

static int find_or_mount_cg2(char *cg2_root, size_t cap, bool *mounted_temp) {
    *mounted_temp = false;
    static const char *const cands[] = { "/sys/fs/cgroup", "/dev/cg2_bpf" };
    for (size_t i = 0; i < 2; i++) {
        struct statfs sfs;
        if (statfs(cands[i], &sfs) == 0 && (uint32_t)sfs.f_type == CGROUP2_SUPER_MAGIC) {
            char probe[128];
            snprintf(probe, sizeof(probe), "%s/dijun_sidecar/cgroup.procs", cands[i]);
            if (access(probe, F_OK) == 0) {
                snprintf(cg2_root, cap, "%s", cands[i]);
                return 0;
            }
        }
    }

    /* During fs stage before netsysnative mounts /sys/fs/cgroup, prefer /data/vendor/dijun/.cg2_hwctl
     * (dijun_sidecar_data_file / data_vendor: both 100% ALLOW for dijun_sidecar_init) to stay immune
     * to /data/local/tmp stale-EEXIST label inheritance (data_local DENY) on Day-0 clean /data. */
    const char *temp_cands[2] = { TEMP_CG2_MNT_PRIMARY, TEMP_CG2_MNT_FALLBACK };
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov_pri = getenv("DIJUN_SC_HW_CTL_CG2_PRIMARY");
    const char *ov_fb = getenv("DIJUN_SC_HW_CTL_CG2_FALLBACK");
    if (ov_pri && ov_pri[0]) temp_cands[0] = ov_pri;
    if (ov_fb && ov_fb[0]) temp_cands[1] = ov_fb;
#endif
    int last_rc = -EACCES;
    for (size_t i = 0; i < 2; i++) {
        int rc = try_mount_temp_cg2_at(temp_cands[i], cg2_root, cap, mounted_temp);
        if (rc == 0) return 0;
        last_rc = rc;
    }
    fprintf(stderr, "find_or_mount_cg2 failed primary=%s fallback=%s rc=%d\n",
            temp_cands[0], temp_cands[1], last_rc);
    errno = (last_rc < 0) ? -last_rc : EIO;
    return last_rc;
}

static void cleanup_temp_cg2(const char *cg2_root, bool mounted_temp) {
    if (mounted_temp && cg2_root && cg2_root[0]) {
#ifdef DIJUN_HOST_TEST_BUILD
        if (g_test_umount_cg2_fn != NULL) {
            (void)g_test_umount_cg2_fn(cg2_root);
        } else
#endif
        {
            (void)umount2(cg2_root, MNT_DETACH);
        }
        (void)rmdir(cg2_root);
    }
}

static bool parse_major_minor_file(const char *path, dev_t *out_rdev) {
    if (!path || !out_rdev) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p)) return false;
    errno = 0;
    char *colon = NULL;
    unsigned long maj = strtoul(p, &colon, 10);
    if (errno != 0 || !colon || *colon != ':' || maj == 0UL || maj > 0xFFFFFUL) return false;
    const char *mp = colon + 1;
    if (!isdigit((unsigned char)*mp)) return false;
    errno = 0;
    char *ep = NULL;
    unsigned long min = strtoul(mp, &ep, 10);
    if (errno != 0 || !ep || ep == mp || min > 0xFFFFFUL) return false;
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
    if (*ep != '\0') return false;
    *out_rdev = makedev((unsigned int)maj, (unsigned int)min);
    return true;
}

static bool uevent_matches_rpmb0(const char *uevent_path) {
    int fd = open(uevent_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *cur = buf;
    while (*cur) {
        const char *nl = strchr(cur, '\n');
        size_t len = nl ? (size_t)(nl - cur) : strlen(cur);
        while (len > 0u && cur[len - 1u] == '\r') len--;
        if ((len == 13u && memcmp(cur, "DEVNAME=rpmb0", 13u) == 0) ||
            (len == 18u && memcmp(cur, "DEVNAME=rpmb/rpmb0", 18u) == 0)) {
            return true;
        }
        if (!nl) break;
        cur = nl + 1;
    }
    return false;
}

/* Resolve host rpmb0 major:minor strictly from sysfs (sys_file ALLOW) without ever
 * calling stat/chown/chmod on host /dev/rpmb0 (dev_rpmb_file DENY under Enforcing=1). */
static bool resolve_rpmb0_dev_t(dev_t *out_rdev) {
    if (!out_rdev) return false;
    static const char *const k_sys_cands[] = {
        "/sys/class/rpmb/rpmb0/dev",
        "/sys/bus/rpmb/devices/rpmb0/dev",
        "/sys/class/misc/rpmb0/dev",
        "/sys/devices/virtual/rpmb/rpmb0/dev",
        "/sys/devices/virtual/misc/rpmb0/dev",
    };
    char p[384];
    for (size_t i = 0; i < sizeof(k_sys_cands) / sizeof(k_sys_cands[0]); i++) {
        sc_join_sysroot(p, sizeof(p), k_sys_cands[i]);
        if (parse_major_minor_file(p, out_rdev)) return true;
    }

    char char_dir[384];
    sc_join_sysroot(char_dir, sizeof(char_dir), "/sys/dev/char");
    DIR *dir = opendir(char_dir);
    if (!dir) {
        errno = ENOENT;
        return false;
    }
    bool found = false;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (!isdigit((unsigned char)name[0])) continue;
        errno = 0;
        char *colon = NULL;
        unsigned long maj = strtoul(name, &colon, 10);
        if (errno != 0 || !colon || *colon != ':' || maj == 0UL || maj > 0xFFFFFUL) continue;
        const char *mp = colon + 1;
        if (!isdigit((unsigned char)*mp)) continue;
        errno = 0;
        char *ep = NULL;
        unsigned long min = strtoul(mp, &ep, 10);
        if (errno != 0 || !ep || ep == mp || *ep != '\0' || min > 0xFFFFFUL) continue;

        char upath[512];
        int un = snprintf(upath, sizeof(upath), "%s/%lu:%lu/uevent", char_dir, maj, min);
        if (un <= 0 || (size_t)un >= sizeof(upath)) continue;
        if (uevent_matches_rpmb0(upath)) {
            *out_rdev = makedev((unsigned int)maj, (unsigned int)min);
            found = true;
            break;
        }
    }
    closedir(dir);
    if (!found) errno = ENOENT;
    return found;
}

static void add_pair_if_dev(struct dijun_bpf_devcg_cfg *cfg, const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISCHR(st.st_mode)) return;
    uint32_t maj = major(st.st_rdev);
    uint32_t min = minor(st.st_rdev);
    if (maj == 226 && min == 0) return; /* NEVER /dev/dri/card0 */
    if (cfg->allow_char_pair_cnt >= DIJUN_BPF_MAX_CHAR_PAIRS) return;
    cfg->allow_char_pairs[cfg->allow_char_pair_cnt].major = maj;
    cfg->allow_char_pairs[cfg->allow_char_pair_cnt].minor = min;
    cfg->allow_char_pair_cnt++;
}

static int setup_tee_sibling_cgroup(pid_t scp_pid, pid_t ts_pid, const char *cg2_root) {
    char dir_path[256];
    snprintf(dir_path, sizeof(dir_path), "%s/dijun_sidecar_tee", cg2_root);
    if (mkdir(dir_path, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir %s failed errno=%d\n", dir_path, errno);
        return -errno;
    }

    struct dijun_bpf_devcg_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));

    static const char *const host_binders[] = { "/dev/binder", "/dev/hwbinder", "/dev/vndbinder" };
    for (size_t i = 0; i < 3; i++) {
        struct stat st;
        if (stat(host_binders[i], &st) == 0 && S_ISCHR(st.st_mode)) {
            cfg.deny_host_binder[cfg.deny_host_binder_cnt].major = major(st.st_rdev);
            cfg.deny_host_binder[cfg.deny_host_binder_cnt].minor = minor(st.st_rdev);
            cfg.deny_host_binder_cnt++;
        }
    }

    char sc_binder[128];
    snprintf(sc_binder, sizeof(sc_binder), "/proc/%d/root/dev/binder", (int)scp_pid);
    struct stat bst;
    if (stat(sc_binder, &bst) == 0 && S_ISCHR(bst.st_mode)) {
        cfg.allow_char_majors[cfg.allow_char_major_cnt++] = major(bst.st_rdev);
    }

    static const char *const tee_devs[] = {
        "/dev/tee0", "/dev/teepriv0", "/dev/ufs-bsg0",
        "/dev/hwrng", "/dev/ashmem", "/dev/timestamp"
    };
    for (size_t i = 0; i < sizeof(tee_devs) / sizeof(tee_devs[0]); i++) {
        add_pair_if_dev(&cfg, tee_devs[i]);
    }

    dev_t rpmb_rdev = 0;
    if (!resolve_rpmb0_dev_t(&rpmb_rdev)) {
        fprintf(stderr, "rpmb0 missing in sysfs\n");
        return -ENOENT;
    }
    if (cfg.allow_char_pair_cnt < DIJUN_BPF_MAX_CHAR_PAIRS) {
        cfg.allow_char_pairs[cfg.allow_char_pair_cnt].major = major(rpmb_rdev);
        cfg.allow_char_pairs[cfg.allow_char_pair_cnt].minor = minor(rpmb_rdev);
        cfg.allow_char_pair_cnt++;
    }

    struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
    size_t cnt = dijun_bpf_devcg_build(&cfg, insns, DIJUN_BPF_MAX_INSNS);
    if (cnt == 0) return -EINVAL;

    if (dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR, 226, 0, 2) != 0 ||
        dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_BLOCK, 8, 0, 1) != 0 ||
        dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR,
                             major(rpmb_rdev), minor(rpmb_rdev), 2) != 1) {
        fprintf(stderr, "BPF self-check failed for dijun_sidecar_tee\n");
        return -EPERM;
    }

    union bpf_attr load_attr;
    memset(&load_attr, 0, sizeof(load_attr));
    load_attr.prog_type = BPF_PROG_TYPE_CGROUP_DEVICE;
    load_attr.insn_cnt = (uint32_t)cnt;
    load_attr.insns = (uint64_t)(uintptr_t)insns;
    load_attr.license = (uint64_t)(uintptr_t)"GPL";

    int prog_fd = (int)syscall(SYS_bpf, BPF_PROG_LOAD, &load_attr, sizeof(load_attr));
    if (prog_fd < 0) {
        fprintf(stderr, "BPF_PROG_LOAD failed errno=%d\n", errno);
        return -errno;
    }

    int cg_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cg_fd < 0) {
        int e = -errno;
        close(prog_fd);
        return e;
    }

    union bpf_attr att_attr;
    memset(&att_attr, 0, sizeof(att_attr));
    att_attr.target_fd = (uint32_t)cg_fd;
    att_attr.attach_bpf_fd = (uint32_t)prog_fd;
    att_attr.attach_type = BPF_CGROUP_DEVICE;

    int rc = (int)syscall(SYS_bpf, BPF_PROG_ATTACH, &att_attr, sizeof(att_attr));
    int serr = errno;
    close(cg_fd);
    close(prog_fd);
    if (rc != 0) {
        fprintf(stderr, "BPF_PROG_ATTACH(%s) failed errno=%d\n", dir_path, serr);
        return -serr;
    }

    char procs_path[300], pid_str[32];
    snprintf(procs_path, sizeof(procs_path), "%s/cgroup.procs", dir_path);
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)ts_pid);
    int wrc = write_text_file(procs_path, pid_str);
    if (wrc != 0) {
        fprintf(stderr, "write %s failed rc=%d\n", procs_path, wrc);
        return wrc;
    }
    return 0;
}

struct host_cg_fds {
    int frz_fd;
    int pids_fd;
    int cg2_fd;
};

static void open_sidecar_cg_fds(const char *cg2_root, struct host_cg_fds *cg) {
    char p[256];
    cg->frz_fd = open("/dev/frz/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    cg->pids_fd = open("/dev/pids/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    snprintf(p, sizeof(p), "%s/dijun_sidecar/cgroup.procs", cg2_root);
    cg->cg2_fd = open(p, O_WRONLY | O_CLOEXEC);
}

static void enroll_sidecar_cg_fds(const struct host_cg_fds *cg, pid_t pid) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%d\n", (int)pid);
    if (cg->frz_fd >= 0) (void)write(cg->frz_fd, buf, strlen(buf));
    if (cg->pids_fd >= 0) (void)write(cg->pids_fd, buf, strlen(buf));
    if (cg->cg2_fd >= 0) (void)write(cg->cg2_fd, buf, strlen(buf));
}

static void close_sidecar_cg_fds(struct host_cg_fds *cg) {
    if (cg->frz_fd >= 0) { close(cg->frz_fd); cg->frz_fd = -1; }
    if (cg->pids_fd >= 0) { close(cg->pids_fd); cg->pids_fd = -1; }
    if (cg->cg2_fd >= 0) { close(cg->cg2_fd); cg->cg2_fd = -1; }
}

static int enter_sidecar_mnt_ns(pid_t scp_pid) {
    (void)chdir("/");
    char nspath[96];
    snprintf(nspath, sizeof(nspath), "/proc/%d/ns/mnt", (int)scp_pid);
    int fd = open(nspath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "open %s failed errno=%d\n", nspath, errno);
        return -errno;
    }
    if (setns(fd, CLONE_NEWNS) != 0) {
        int e = -errno;
        close(fd);
        fprintf(stderr, "setns failed errno=%d\n", -e);
        return e;
    }
    close(fd);
    if (chdir("/") != 0) return -errno;
    return 0;
}

static int is_path_mounted(const char *mp) {
    FILE *fp = fopen("/proc/self/mounts", "r");
    if (!fp) return -1;
    char line[1024], needle[256];
    snprintf(needle, sizeof(needle), " %s ", mp);
    int found = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strstr(line, needle) != NULL) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        sent += (size_t)n;
    }
    return 0;
}

#define SC_PROP_SOCK_TIMEOUT_MS 1000u

static int sidecar_setprop(const char *name, const char *val) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    unsigned timeo_ms = SC_PROP_SOCK_TIMEOUT_MS;
    const char *sock_path = PROP_SOCK_PATH;
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov_sock = getenv("DIJUN_SC_HW_CTL_PROP_SOCK");
    if (ov_sock && ov_sock[0]) sock_path = ov_sock;
    const char *ov_to = getenv("DIJUN_SC_HW_CTL_PROP_TIMEO_MS");
    if (ov_to && ov_to[0]) {
        unsigned long tv = strtoul(ov_to, NULL, 10);
        if (tv > 0UL && tv <= 10000UL) timeo_ms = (unsigned)tv;
    }
#endif
    struct timeval tv;
    tv.tv_sec = (time_t)(timeo_ms / 1000u);
    tv.tv_usec = (suseconds_t)(timeo_ms % 1000u) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path) >= (int)sizeof(sa.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    int crc;
    do {
        crc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    } while (crc != 0 && errno == EINTR);
    if (crc != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint32_t cmd = DIJUN_PROP_MSG_SETPROP2;
    uint32_t nlen = (uint32_t)strlen(name);
    uint32_t vlen = (uint32_t)strlen(val);
    int rc = 0;
    if (send_all(fd, &cmd, sizeof(cmd)) != 0 ||
        send_all(fd, &nlen, sizeof(nlen)) != 0 ||
        send_all(fd, name, nlen) != 0 ||
        send_all(fd, &vlen, sizeof(vlen)) != 0 ||
        (vlen > 0 && send_all(fd, val, vlen) != 0)) {
        rc = -EIO;
    } else {
        int32_t st = -1;
        ssize_t r;
        do {
            r = recv(fd, &st, sizeof(st), 0);
        } while (r < 0 && errno == EINTR);
        if (r != (ssize_t)sizeof(st) || st != 0) rc = (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? -ETIMEDOUT : -EIO;
    }
    close(fd);
    return rc;
}

static void extract_boot_kv(const char *buf, const char *key, const char *defval,
                            char *out, size_t cap) {
    snprintf(out, cap, "%s", defval);
    size_t klen = strlen(key);
    const char *p = strstr(buf, key);
    if (!p) return;
    p += klen;
    while (*p == ' ' || *p == '\t' || *p == '=') p++;
    bool quoted = (*p == '"');
    if (quoted) p++;
    size_t j = 0;
    while (*p != '\0' && j + 1 < cap) {
        if (quoted ? (*p == '"') : (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) break;
        out[j++] = *p++;
    }
    out[j] = '\0';
}

static void inject_required_props(const char *cmdline_buf) {
    char vboot[32], vdev[32];
    extract_boot_kv(cmdline_buf, "androidboot.verifiedbootstate", "orange", vboot, sizeof(vboot));
    extract_boot_kv(cmdline_buf, "androidboot.vbmeta.device_state", "unlocked", vdev, sizeof(vdev));

    static const char *const pairs[][2] = {
        { "ro.product.brand", "Xiaomi" },
        { "ro.product.manufacturer", "Xiaomi" },
        { "ro.product.device", "dijun" },
        { "ro.product.name", "dijun" },
        { "ro.product.model", "25042PN24C" },
        { "ro.arch", "arm64" },
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        (void)sidecar_setprop(pairs[i][0], pairs[i][1]);
    }
    (void)sidecar_setprop("ro.boot.verifiedbootstate", vboot);
    (void)sidecar_setprop("ro.boot.vbmeta.device_state", vdev);
}

static void set_secon_exec(const char *secon, const char *fallback) {
    int fd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t w = write(fd, secon, strlen(secon));
        close(fd);
        if (w < 0 && fallback) {
            fd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                (void)write(fd, fallback, strlen(fallback));
                close(fd);
            }
        }
    }
}

static pid_t spawn_sidecar_hal(const struct host_cg_fds *cg, const char *bin_path,
                               uid_t uid, gid_t gid, const char *secon, const char *fallback) {
    int sync_pipe[2] = { -1, -1 };
    if (pipe2(sync_pipe, O_CLOEXEC) != 0) return -errno;

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return e;
    }

    if (pid == 0) {
        close(sync_pipe[1]);
        char go = 0;
        ssize_t rr = read(sync_pipe[0], &go, 1);
        close(sync_pipe[0]);
        if (rr != 1 || go != 'G') _exit(125);

        (void)setsid();
        static const gid_t gids[] = { 1000, 1001, 1005, 1006, 1041, 6696, 3070, 3090, 3011, 3010 };
        (void)setgroups(sizeof(gids) / sizeof(gids[0]), gids);
        set_secon_exec(secon, fallback);

        int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nfd >= 0) {
            (void)dup2(nfd, STDIN_FILENO);
            if (nfd > 2) close(nfd);
        }
        int lfd = open(HAL_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
        if (lfd >= 0) {
            (void)chmod(HAL_LOG_PATH, 0666);
            (void)dup2(lfd, STDOUT_FILENO);
            (void)dup2(lfd, STDERR_FILENO);
            if (lfd > 2) close(lfd);
        }

        if (gid != 0 && setresgid(gid, gid, gid) != 0) _exit(126);
        if (uid != 0 && setresuid(uid, uid, uid) != 0) _exit(126);

        char *const argv[] = { (char *)bin_path, NULL };
        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(bin_path, argv, envp);
        _exit(127);
    }

    close(sync_pipe[0]);
    enroll_sidecar_cg_fds(cg, pid);
    const char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -EIO;
    }
    close(sync_pipe[1]);
    return pid;
}

static int stop_pid(pid_t pid) {
    if (pid <= 1) return 0;
    if (!proc_pid_is_live(pid)) return 0;
    (void)kill(pid, SIGTERM);
    for (int i = 0; i < 40; i++) {
        if (!proc_pid_is_live(pid)) return 0;
        sleep_ms_eintr(50u);
    }
    (void)kill(pid, SIGKILL);
    for (int i = 0; i < 20; i++) {
        if (!proc_pid_is_live(pid)) return 0;
        sleep_ms_eintr(50u);
    }
    return -1;
}

/* Return: 1 = verified live HAL, 0 = freshly spawned child still exec'ing,
 *        -2 = freshly spawned child exited prematurely (*out_st populated),
 *        -1 = dead or mismatched. Zero CAP_KILL / kill(pid, 0) dependency. */
static int check_hal_liveness(pid_t pid,
                              bool spawned_here,
                              const char *full_bin,
                              const char *base_name,
                              int *out_st) {
    if (pid <= 1) return -1;
    if (spawned_here) {
        int st = 0;
        pid_t wr;
        do {
            wr = waitpid(pid, &st, WNOHANG);
        } while (wr < 0 && errno == EINTR);
        if (wr == pid) {
            if (out_st) *out_st = st;
            return -2;
        }
    }
    if (proc_pid_matches_hal(pid, full_bin, base_name)) {
        return 1;
    }
    if (spawned_here && proc_pid_is_live(pid)) {
        return 0;
    }
    return -1;
}

static void dump_tail_log(const char *path, int max_bytes) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        off_t off = (st.st_size > max_bytes) ? (st.st_size - max_bytes) : 0;
        (void)lseek(fd, off, SEEK_SET);
        char buf[2049];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            fprintf(stderr, "--- tail %s ---\n%s\n", path, buf);
        }
    }
    close(fd);
}

static int cmd_start_hals(void) {
    struct sidecar_pids sp;
    scan_sidecar_pids(&sp);
    if (sp.scp_pid <= 1) {
        fprintf(stderr, "Sidecar init/bridge PID not found\n");
        return 2;
    }
    if (sp.tee_supplicant_pid <= 1) {
        fprintf(stderr, "tee-supplicant PID not found\n");
        return 2;
    }

    char cmdline[8192];
    cmdline[0] = '\0';
    if (read_small_file("/proc/bootconfig", cmdline, sizeof(cmdline)) <= 0) {
        (void)read_small_file("/proc/cmdline", cmdline, sizeof(cmdline));
    }

    char cg2_root[128];
    bool mounted_temp = false;
    if (find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp) != 0) {
        return 3;
    }

    int trc = setup_tee_sibling_cgroup(sp.scp_pid, sp.tee_supplicant_pid, cg2_root);
    struct host_cg_fds cg;
    open_sidecar_cg_fds(cg2_root, &cg);
    cleanup_temp_cg2(cg2_root, mounted_temp);
    if (trc != 0) {
        close_sidecar_cg_fds(&cg);
        return 4;
    }

    /* Resolve rpmb0 major:minor via sysfs (zero stat/chown/chmod on host /dev/rpmb0
     * so Enforcing=1 never hits dev_rpmb_file) + /dev/tee0 0:1000 0660 */
    dev_t rpmb_rdev = 0;
    if (!resolve_rpmb0_dev_t(&rpmb_rdev)) {
        fprintf(stderr, "resolve_rpmb0_dev_t(sysfs) failed errno=%d\n", errno);
        close_sidecar_cg_fds(&cg);
        return 5;
    }
    (void)chown("/dev/tee0", 0, 1000);
    (void)chmod("/dev/tee0", 0660);

    if (enter_sidecar_mnt_ns(sp.scp_pid) != 0) {
        close_sidecar_cg_fds(&cg);
        return 6;
    }

    struct stat dst_rpmb;
    if (lstat("/dev/rpmb0", &dst_rpmb) == 0) {
        if (!S_ISCHR(dst_rpmb.st_mode) || dst_rpmb.st_rdev != rpmb_rdev) {
            if (is_path_mounted("/dev/rpmb0") == 1) {
                (void)umount2("/dev/rpmb0", MNT_DETACH);
            }
            (void)unlink("/dev/rpmb0");
        }
    }
    if (lstat("/dev/rpmb0", &dst_rpmb) != 0) {
        if (mknod("/dev/rpmb0", S_IFCHR | 0600, rpmb_rdev) != 0) {
            fprintf(stderr, "mknod(/dev/rpmb0) failed errno=%d\n", errno);
            close_sidecar_cg_fds(&cg);
            return 7;
        }
    }
    (void)chown("/dev/rpmb0", 0, 0);
    (void)chmod("/dev/rpmb0", 0600);
    static const char k_rpmb_ctx[] = "u:object_r:dev_file:s0";
    if (setxattr("/dev/rpmb0", "security.selinux", k_rpmb_ctx, sizeof(k_rpmb_ctx), 0) != 0) {
        fprintf(stderr, "WARN setxattr(/dev/rpmb0) errno=%d\n", errno);
    }

    (void)chown("/dev/tee0", 0, 1000);
    (void)chmod("/dev/tee0", 0660);
    (void)mkdir_p("/data/vendor/mitee", 0775);
    (void)chown("/data/vendor/mitee", 0, 1000);
    (void)chmod("/data/vendor/mitee", 0775);
    (void)mkdir_p("/data/vendor/mitee/sfs_data", 0775);
    (void)chown("/data/vendor/mitee/sfs_data", 0, 1000);
    (void)chmod("/data/vendor/mitee/sfs_data", 0775);
    int lfd = open(HAL_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (lfd >= 0) { (void)chmod(HAL_LOG_PATH, 0666); close(lfd); }

    inject_required_props(cmdline);

    pid_t km_spawned = -1, gk_spawned = -1;
    if (sp.keymint_pid <= 0) {
        km_spawned = spawn_sidecar_hal(&cg, KM_HAL_BIN, 1000, 1000,
                                       "u:r:dijun_sidecar_tee:s0", "u:r:dijun_sidecar_bridge:s0");
        if (km_spawned <= 0) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "spawn keymint failed rc=%d\n", (int)km_spawned);
            return 8;
        }
    } else {
        km_spawned = sp.keymint_pid;
    }

    if (sp.gatekeeper_pid <= 0) {
        gk_spawned = spawn_sidecar_hal(&cg, GK_HAL_BIN, 1000, 1000,
                                       "u:r:dijun_sidecar_tee:s0", "u:r:dijun_sidecar_bridge:s0");
        if (gk_spawned <= 0) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "spawn gatekeeper failed rc=%d\n", (int)gk_spawned);
            return 8;
        }
    } else {
        gk_spawned = sp.gatekeeper_pid;
    }
    close_sidecar_cg_fds(&cg);

    /* Wait after fork() via external Bionic probe so static sc_hw_ctl uses zero dlopen */
    bool km_ok = false, gk_ok = false;
    int hst = 0;
    if (access(PROBE_BIN_IN_SIDECAR, X_OK) == 0) {
        pid_t wpid = fork();
        if (wpid == 0) {
            set_secon_exec("u:r:dijun_sidecar_bridge:s0", NULL);
            int nfd = open("/dev/null", O_WRONLY | O_CLOEXEC);
            if (nfd >= 0) { (void)dup2(nfd, STDOUT_FILENO); if (nfd > 2) close(nfd); }
            char *const pargv[] = { (char *)PROBE_BIN_IN_SIDECAR, (char *)"--wait-online", NULL };
            char *const penv[] = { (char *)"PATH=/system/bin:/vendor/bin", (char *)"MEMTAG_OPTIONS=off", NULL };
            execve(PROBE_BIN_IN_SIDECAR, pargv, penv);
            _exit(127);
        }
        if (wpid > 0) {
            for (int i = 0; i < 65; i++) {
                if (sp.keymint_pid <= 0 && waitpid(km_spawned, &hst, WNOHANG) == km_spawned) {
                    (void)kill(wpid, SIGKILL);
                    (void)waitpid(wpid, NULL, 0);
                    fprintf(stderr, "keymint@3.0 exited prematurely status=0x%x\n", hst);
                    dump_tail_log(HAL_LOG_PATH, 1500);
                    return 9;
                }
                if (sp.gatekeeper_pid <= 0 && waitpid(gk_spawned, &hst, WNOHANG) == gk_spawned) {
                    (void)kill(wpid, SIGKILL);
                    (void)waitpid(wpid, NULL, 0);
                    fprintf(stderr, "gatekeeper exited prematurely status=0x%x\n", hst);
                    dump_tail_log(HAL_LOG_PATH, 1500);
                    return 9;
                }
                int wst = 0;
                pid_t wr = waitpid(wpid, &wst, WNOHANG);
                if (wr == wpid) {
                    if (WIFEXITED(wst) && WEXITSTATUS(wst) == 0) {
                        km_ok = true;
                        gk_ok = true;
                    }
                    break;
                }
                usleep(50000);
            }
            if (waitpid(wpid, NULL, WNOHANG) == 0) {
                (void)kill(wpid, SIGKILL);
                (void)waitpid(wpid, NULL, 0);
            }
        }
    } else {
        const bool km_spawned_here = (sp.keymint_pid <= 0);
        const bool gk_spawned_here = (sp.gatekeeper_pid <= 0);
        if (!km_spawned_here && !gk_spawned_here) {
            /* Fast idempotent path: both HALs already running, zero 400ms sleep & zero CAP_KILL. */
            km_ok = proc_pid_matches_hal(km_spawned, KM_HAL_BIN, KM_HAL_BASE);
            gk_ok = proc_pid_matches_hal(gk_spawned, GK_HAL_BIN, GK_HAL_BASE);
        } else {
            unsigned settled_ticks = 0u;
            for (unsigned tick = 0u; tick < SC_HAL_SETTLE_MAX_TICKS; tick++) {
                sleep_ms_eintr(SC_HAL_SETTLE_STEP_MS);
                int km_st = check_hal_liveness(km_spawned, km_spawned_here, KM_HAL_BIN, KM_HAL_BASE, &hst);
                if (km_st == -2) {
                    fprintf(stderr, "keymint@3.0 exited prematurely status=0x%x\n", hst);
                    dump_tail_log(HAL_LOG_PATH, 1500);
                    return 9;
                }
                int gk_st = check_hal_liveness(gk_spawned, gk_spawned_here, GK_HAL_BIN, GK_HAL_BASE, &hst);
                if (gk_st == -2) {
                    fprintf(stderr, "gatekeeper exited prematurely status=0x%x\n", hst);
                    dump_tail_log(HAL_LOG_PATH, 1500);
                    return 9;
                }
                if (km_st == 1 && gk_st == 1) {
                    settled_ticks++;
                    if (settled_ticks >= SC_HAL_SETTLE_MIN_TICKS) {
                        km_ok = true;
                        gk_ok = true;
                        break;
                    }
                } else {
                    settled_ticks = 0u;
                }
            }
            if (!km_ok || !gk_ok) {
                int km_st = check_hal_liveness(km_spawned, km_spawned_here, KM_HAL_BIN, KM_HAL_BASE, &hst);
                if (km_st == -2) {
                    fprintf(stderr, "keymint@3.0 exited prematurely status=0x%x\n", hst);
                    dump_tail_log(HAL_LOG_PATH, 1500);
                    return 9;
                }
                int gk_st = check_hal_liveness(gk_spawned, gk_spawned_here, GK_HAL_BIN, GK_HAL_BASE, &hst);
                if (gk_st == -2) {
                    fprintf(stderr, "gatekeeper exited prematurely status=0x%x\n", hst);
                    dump_tail_log(HAL_LOG_PATH, 1500);
                    return 9;
                }
                km_ok = (km_st == 1);
                gk_ok = (gk_st == 1);
            }
        }
    }

    if (km_ok && km_spawned > 1) {
        publish_hal_pidfile("keymint.pid", km_spawned);
    }
    if (gk_ok && gk_spawned > 1) {
        publish_hal_pidfile("gatekeeper.pid", gk_spawned);
    }

    printf("SC_HW_START km_pid=%d km_online=%d gk_pid=%d gk_online=%d ts_pid=%d\n",
           (int)km_spawned, km_ok ? 1 : 0, (int)gk_spawned, gk_ok ? 1 : 0,
           (int)sp.tee_supplicant_pid);
    if (!km_ok || !gk_ok) {
        fprintf(stderr, "hal_not_online km_ok=%d gk_ok=%d\n", km_ok ? 1 : 0, gk_ok ? 1 : 0);
        dump_tail_log(HAL_LOG_PATH, 1500);
        return 10;
    }
    return 0;
}

static int cmd_stop_hals(bool full_restore) {
    struct sidecar_pids sp;
    scan_sidecar_pids(&sp);
    if (sp.keymint_pid > 1) (void)stop_pid(sp.keymint_pid);
    if (sp.gatekeeper_pid > 1) (void)stop_pid(sp.gatekeeper_pid);
    unlink_hal_pidfile("keymint.pid");
    unlink_hal_pidfile("gatekeeper.pid");

    if (full_restore && sp.scp_pid > 1) {
        char cg2_root[128];
        bool mounted_temp = false;
        if (find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp) == 0) {
            if (sp.tee_supplicant_pid > 1) {
                char dst[256], pid_str[32];
                snprintf(dst, sizeof(dst), "%s/dijun_sidecar/cgroup.procs", cg2_root);
                snprintf(pid_str, sizeof(pid_str), "%d\n", (int)sp.tee_supplicant_pid);
                (void)write_text_file(dst, pid_str);
            }
            char tee_dir[256];
            snprintf(tee_dir, sizeof(tee_dir), "%s/dijun_sidecar_tee", cg2_root);
            (void)rmdir(tee_dir);
            cleanup_temp_cg2(cg2_root, mounted_temp);
        }
        (void)chown("/dev/tee0", 0, 0);
        (void)chmod("/dev/tee0", 0660);
        if (enter_sidecar_mnt_ns(sp.scp_pid) == 0) {
            if (is_path_mounted("/dev/rpmb0") == 1) {
                (void)umount2("/dev/rpmb0", MNT_DETACH);
            }
            (void)unlink("/dev/rpmb0");
            (void)chown("/dev/tee0", 0, 0);
            (void)chmod("/dev/tee0", 0660);
        }
    }
    printf("SC_HW_STOP full_restore=%d RESULT=PASS\n", full_restore ? 1 : 0);
    return 0;
}

static int cmd_status(void) {
    struct sidecar_pids sp;
    scan_sidecar_pids(&sp);
    printf("SCP_PID=%d TS_PID=%d KM_PID=%d GK_PID=%d BR_PID=%d\n",
           (int)sp.scp_pid, (int)sp.tee_supplicant_pid,
           (int)sp.keymint_pid, (int)sp.gatekeeper_pid, (int)sp.bridge_pid);
    if (sp.tee_supplicant_pid > 1) {
        char cgpath[96], cgbuf[512];
        snprintf(cgpath, sizeof(cgpath), "/proc/%d/cgroup", (int)sp.tee_supplicant_pid);
        if (read_small_file(cgpath, cgbuf, sizeof(cgbuf)) > 0) {
            printf("TS_CGROUP=%s", cgbuf);
        }
    }
    if (sp.scp_pid > 1 && enter_sidecar_mnt_ns(sp.scp_pid) == 0) {
        struct stat st;
        int t_ok = stat("/dev/tee0", &st);
        printf("SIDECAR_TEE0 mode=%o uid=%u gid=%u\n",
               t_ok == 0 ? (unsigned)(st.st_mode & 0777) : 0u,
               t_ok == 0 ? (unsigned)st.st_uid : 0u,
               t_ok == 0 ? (unsigned)st.st_gid : 0u);
        struct stat rst;
        int r_ok = lstat("/dev/rpmb0", &rst);
        printf("SIDECAR_RPMB_CHR=%d rdev=%u:%u mode=%o SIDECAR_RPMB_MOUNTED=%d\n",
               (r_ok == 0 && S_ISCHR(rst.st_mode)) ? 1 : 0,
               r_ok == 0 ? major(rst.st_rdev) : 0u,
               r_ok == 0 ? minor(rst.st_rdev) : 0u,
               r_ok == 0 ? (unsigned)(rst.st_mode & 0777) : 0u,
               is_path_mounted("/dev/rpmb0"));
        fflush(stdout);
        if (access(PROBE_BIN_IN_SIDECAR, X_OK) == 0) {
            pid_t cpid = fork();
            if (cpid == 0) {
                set_secon_exec("u:r:dijun_sidecar_bridge:s0", NULL);
                char *const pargv[] = { (char *)PROBE_BIN_IN_SIDECAR, (char *)"--check-online", NULL };
                char *const penv[] = { (char *)"PATH=/system/bin:/vendor/bin", (char *)"MEMTAG_OPTIONS=off", NULL };
                execve(PROBE_BIN_IN_SIDECAR, pargv, penv);
                _exit(127);
            }
            if (cpid > 0) (void)waitpid(cpid, NULL, 0);
        }
    }
    return 0;
}

static int cmd_run_in_sidecar(int argc, char **argv) {
    if (argc < 1) return 2;
    struct sidecar_pids sp;
    scan_sidecar_pids(&sp);
    if (sp.scp_pid <= 1) {
        fprintf(stderr, "Sidecar PID not found\n");
        return 2;
    }
    char cg2_root[128];
    bool mounted_temp = false;
    if (find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp) != 0) return 3;
    struct host_cg_fds cg;
    open_sidecar_cg_fds(cg2_root, &cg);
    cleanup_temp_cg2(cg2_root, mounted_temp);

    if (enter_sidecar_mnt_ns(sp.scp_pid) != 0) {
        close_sidecar_cg_fds(&cg);
        return 4;
    }

    int sync_pipe[2] = { -1, -1 };
    if (pipe2(sync_pipe, O_CLOEXEC) != 0) {
        close_sidecar_cg_fds(&cg);
        return 5;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        close_sidecar_cg_fds(&cg);
        return 5;
    }
    if (pid == 0) {
        close(sync_pipe[1]);
        close_sidecar_cg_fds(&cg);
        char go = 0;
        ssize_t rr = read(sync_pipe[0], &go, 1);
        close(sync_pipe[0]);
        if (rr != 1 || go != 'G') _exit(125);
        set_secon_exec("u:r:dijun_sidecar_bridge:s0", NULL);
        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin:/data/vendor:/data/local/tmp",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(argv[0], argv, envp);
        fprintf(stderr, "execve(%s) failed errno=%d\n", argv[0], errno);
        _exit(127);
    }
    close(sync_pipe[0]);
    enroll_sidecar_cg_fds(&cg, pid);
    close_sidecar_cg_fds(&cg);
    const char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return 6;
    }
    close(sync_pipe[1]);

    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return 6;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 1;
}

#ifndef DIJUN_SC_HW_CTL_UNIT_TEST
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <start-hals|stop-hals [--full-restore]|status|run-in-sidecar <prog>...>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "start-hals") == 0) return cmd_start_hals();
    if (strcmp(argv[1], "stop-hals") == 0) {
        bool full = (argc >= 3 && strcmp(argv[2], "--full-restore") == 0);
        return cmd_stop_hals(full);
    }
    if (strcmp(argv[1], "status") == 0) return cmd_status();
    if (strcmp(argv[1], "run-in-sidecar") == 0) return cmd_run_in_sidecar(argc - 2, argv + 2);
    return 2;
}
#endif
