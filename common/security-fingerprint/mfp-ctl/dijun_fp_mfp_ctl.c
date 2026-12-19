/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_mfp_ctl.c - Sidecar OS4 mfp-daemon Launcher & UFS-RO Persist CoW Isolator (W44)
 *
 * Verified against:
 *   - dijun_sidecar_init.c (step3_to_5_assemble_rootfs, step7_properties_init, spawn_sidecar_daemon)
 *   - dijun_prop_area.c (DIJUN_PROP_MSG_SETPROP2 = 0x00020001u & /dev/__properties__ trie layout)
 *   - sc_hw_ctl.c (host cgroup2 /dijun_sidecar enrollment + setns + setresuid/gid + setcon)
 *   - RESULT-FP-RC1002-AUDIT.md §6 (Goodix TA a734ee00 single-CA path /vendor/bin/hw/mfp-daemon)
 *
 * Strictly enforces:
 *   - ZERO fchmod/fchmodat, ZERO abort/assert, ZERO __thread/emutls
 *   - ZERO remount rw on persist or any of the 8 protected UFS partitions
 *   - Strictly enrolls mfp-daemon in /dijun_sidecar cgroup2 (NEVER /dijun_sidecar_tee)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fp_mfp_ctl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

#define MFP_DAEMON_EXACT_PATH          "/vendor/bin/hw/mfp-daemon"
#define FP_BRIDGE_IN_SIDECAR           "/vendor/bin/dijun_fp_sidecar_bridge"
#define STAGE_FP_W44_IN_SIDECAR        "/data/vendor/.hb_stage_w44_dijun_fp_sidecar_bridge"
#define STAGE_FP_W43_IN_SIDECAR        "/data/vendor/.hb_stage_w43_dijun_fp_sidecar_bridge"
#define PERSIST_GOODIX_MP              "/mnt/vendor/persist/goodix"
#define PERSIST_GOODIX_COW_RW          "/data/vendor/goodix_persist_rw"
#define VENDOR_DE_FPDATA_MP            "/data/vendor_de/0/fpdata"
#define VENDOR_DE_FPDATA_RW            "/data/vendor/vendor_de_0_fpdata"
#define MFP_STDIO_LOG_IN_SIDECAR       "/data/vendor/fpdump/mfp_daemon_stdio.log"
#define MFP_INIT_LOG_IN_SIDECAR        "/data/vendor/fpdump/fp_init_log.txt"
#define MFP_PID_FILE_IN_SIDECAR        "/data/vendor/dijun/mfp_daemon.pid"
#define FPB_PID_FILE_IN_SIDECAR        "/data/vendor/dijun/fp_sidecar_bridge.pid"
#define SCP_PID_FILE_IN_SIDECAR        "/data/vendor/dijun/sidecar_init.pid"
#define TEE_PID_FILE_IN_SIDECAR        "/data/vendor/dijun/tee_supplicant.pid"
#define SEC_PID_FILE_IN_SIDECAR        "/data/vendor/dijun/sec_fp_bridge.pid"
#define MFP_PID_FILE_SOCK_DIR          "/dev/unix/socket/dijun/mfp_daemon.pid"
#define FPB_PID_FILE_SOCK_DIR          "/dev/unix/socket/dijun/fp_sidecar_bridge.pid"
#define DIJUN_PID_MAX_LIMIT            4194304L
#define FP_DIAG_LOG_IN_SIDECAR         "/data/vendor/sec_bridge/fp_sidecar_diag.log"
#define FP_SOCK_IN_SIDECAR             "/dev/unix/socket/dijun/fp.v1"
#define PROP_SOCK_STD_IN_SIDECAR       "/dev/socket/property_service"
#define PROP_SOCK_SYS_IN_SIDECAR       "/dev/socket/property_service_for_system"
#define PROP_AREA_DIR_IN_SIDECAR       "/dev/__properties__"
#define TEMP_CG2_MNT_PRIMARY           "/data/vendor/dijun/.cg2_w44_fp"
#define TEMP_CG2_MNT_FALLBACK          "/data/local/tmp/.cg2_w44_fp"

#define SECON_SIDECAR_FP               "u:r:dijun_sidecar_fp:s0"
#define SECON_SIDECAR_BRIDGE           "u:r:dijun_sidecar_bridge:s0"
#define SECON_SIDECAR_DATA_FILE        "u:object_r:dijun_sidecar_data_file:s0"
#define SECON_SIDECAR_TMPFS_FILE       "u:object_r:dijun_sidecar_tmpfs:s0"

/* Exact Bionic prop_area constants verified against dijun_prop_area.h / dijun_prop_area.c */
#define SC_PROP_AREA_MAGIC             0x504f5250u
#define SC_PROP_AREA_VERSION           0xfc6ed0abu
#define SC_PROP_AREA_SIZE              (512u * 1024u)
#define SC_PROP_HEADER_SIZE            128u
#define SC_PROP_DATA_SIZE              (SC_PROP_AREA_SIZE - SC_PROP_HEADER_SIZE)
#define SC_PROP_VALUE_MAX              92u

static const struct dijun_fp_prop_kv k_props_minimal[] = {
    { "persist.vendor.sys.fp.vendor",                "goodix_us" },
    { "ro.hardware.fp.us",                           "true" },
    { "ro.hardware.fp.fod",                          "true" },
    { "ro.hardware.fp.fod.c",                        "true" },
    { "ro.hardware.fp.mievent",                      "false" },
    { "ro.hardware.fp.anti_auth_inpocket",           "false" },
    { "persist.vendor.sys.fp.us.location.X_Y",       "628,2410" },
    { "persist.vendor.sys.fp.us.size.width_height",  "184,184" },
    { "persist.vendor.sys.fp.fod.location.X_Y",      "628,2410" },
    { "persist.vendor.sys.fp.fod.size.width_height", "184,184" },
    { "persist.vendor.sys.fp.fod.us.target",         "616,2388,824,2616" },
    { "persist.vendor.sys.fp.fod.delay.fingerdown.ms", "20" },
    { "persist.vendor.sys.fp.fod.lhbmoffafterresult",  "0" },
    { "ro.hardware.fp.fod.touch.ctl.version",        "" },
};

static const struct dijun_fp_prop_kv k_props_full[] = {
    { "persist.vendor.sys.fp.vendor",                "goodix_us" },
    { "ro.hardware.fp.us",                           "true" },
    { "ro.hardware.fp.fod",                          "true" },
    { "ro.hardware.fp.fod.c",                        "true" },
    { "ro.hardware.fp.mievent",                      "false" },
    { "ro.hardware.fp.anti_auth_inpocket",           "false" },
    { "persist.vendor.sys.fp.us.location.X_Y",       "628,2410" },
    { "persist.vendor.sys.fp.us.size.width_height",  "184,184" },
    { "persist.vendor.sys.fp.fod.location.X_Y",      "628,2410" },
    { "persist.vendor.sys.fp.fod.size.width_height", "184,184" },
    { "persist.vendor.sys.fp.fod.us.target",         "616,2388,824,2616" },
    { "persist.vendor.sys.fp.fod.delay.fingerdown.ms", "20" },
    { "persist.vendor.sys.fp.fod.lhbmoffafterresult",  "0" },
    { "ro.hardware.fp.fod.touch.ctl.version",        "2.0" },
};

void dijun_fp_get_mfp_props(bool minimal_mode,
                            const struct dijun_fp_prop_kv **out_list,
                            size_t *out_cnt)
{
    if (minimal_mode) {
        if (out_list) *out_list = k_props_minimal;
        if (out_cnt)  *out_cnt  = sizeof(k_props_minimal) / sizeof(k_props_minimal[0]);
    } else {
        if (out_list) *out_list = k_props_full;
        if (out_cnt)  *out_cnt  = sizeof(k_props_full) / sizeof(k_props_full[0]);
    }
}

int dijun_fp_format_setprop2_pkt(const char *name,
                                 const char *val,
                                 uint8_t *buf,
                                 size_t cap,
                                 size_t *out_len)
{
    if (!name || name[0] == '\0' || !val || !buf) {
        return -EINVAL;
    }
    size_t nlen = strlen(name);
    size_t vlen = strlen(val);
    if (nlen > 512u || vlen > 1024u) {
        return -E2BIG;
    }
    size_t total = 4u + 4u + nlen + 4u + vlen;
    if (cap < total) {
        return -ENOSPC;
    }
    uint32_t cmd_u32  = DIJUN_FP_PROP_MSG_SETPROP2;
    uint32_t nlen_u32 = (uint32_t)nlen;
    uint32_t vlen_u32 = (uint32_t)vlen;
    size_t off = 0u;
    memcpy(buf + off, &cmd_u32, 4u);  off += 4u;
    memcpy(buf + off, &nlen_u32, 4u); off += 4u;
    memcpy(buf + off, name, nlen);    off += nlen;
    memcpy(buf + off, &vlen_u32, 4u); off += 4u;
    if (vlen > 0u) {
        memcpy(buf + off, val, vlen);
        off += vlen;
    }
    if (out_len) {
        *out_len = off;
    }
    return 0;
}

static void best_effort_label_path(const char *path, const char *ctx)
{
    if (!path || !ctx) return;
    (void)lsetxattr(path, "security.selinux", ctx, strlen(ctx) + 1u, 0);
}

static void best_effort_owner_mode_path(const char *path, uid_t uid, gid_t gid,
                                        mode_t mode, bool is_symlink)
{
    if (!path) return;
    if (is_symlink) {
        if (lchown(path, uid, gid) != 0) {}
    } else {
        if (chown(path, uid, gid) != 0) {}
        if (chmod(path, mode & 07777) != 0) {}
    }
}

static uint32_t g_cow_tmp_seq = 0u;

static int cow_seed_one_file(const char *src, const char *dst, const char *dst_dir,
                             const struct stat *src_st,
                             size_t *rem_bytes,
                             struct dijun_fp_cow_stats *stats)
{
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0) {
        /* NEVER overwrite an existing template, auth_token, or calibration file! */
        if (stats) stats->skipped_existing++;
        return 0;
    }
    if (src_st->st_size < 0 || (size_t)src_st->st_size > DIJUN_FP_COW_MAX_FILE_BYTES) {
        return -EFBIG;
    }
    if ((size_t)src_st->st_size > *rem_bytes) {
        return -ENOSPC;
    }

    int in_fd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) {
        return -errno;
    }

    uint32_t seq = __atomic_add_fetch(&g_cow_tmp_seq, 1u, __ATOMIC_RELAXED);
    char tmp_path[1024];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.cow_seed_%ld_%u.tmp",
                      dst_dir, (long)getpid(), seq);
    if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
        close(in_fd);
        return -ENAMETOOLONG;
    }

    int out_fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        int err = -errno;
        close(in_fd);
        return err;
    }

    uint8_t buf[16384];
    size_t copied = 0u;
    int rc = 0;
    for (;;) {
        ssize_t nr = read(in_fd, buf, sizeof(buf));
        if (nr < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (nr == 0) break;
        if (copied + (size_t)nr > DIJUN_FP_COW_MAX_FILE_BYTES ||
            copied + (size_t)nr > *rem_bytes) {
            rc = -ENOSPC;
            break;
        }
        size_t off = 0u;
        while (off < (size_t)nr) {
            ssize_t nw = write(out_fd, buf + off, (size_t)nr - off);
            if (nw < 0) {
                if (errno == EINTR) continue;
                rc = -errno;
                break;
            }
            off += (size_t)nw;
        }
        if (rc != 0) break;
        copied += (size_t)nr;
    }

    if (rc == 0 && fsync(out_fd) != 0 && errno != EINVAL) {
        rc = -errno;
    }
    close(out_fd);
    close(in_fd);

    if (rc != 0) {
        (void)unlink(tmp_path);
        return rc;
    }

    best_effort_owner_mode_path(tmp_path, 1000u, 1000u, 0660, false);
    best_effort_label_path(tmp_path, SECON_SIDECAR_DATA_FILE);

    /* Atomic non-overwriting publish via renameat2(RENAME_NOREPLACE):
     * If another thread or daemon created dst concurrently, renameat2 fails with EEXIST
     * and preserves the existing destination file 100% untouched, using only SELinux
     * file { rename } + dir { add_name remove_name } (zero file { link }). */
    if (syscall(SYS_renameat2, AT_FDCWD, tmp_path, AT_FDCWD, dst, (unsigned int)RENAME_NOREPLACE) == 0) {
        *rem_bytes -= copied;
        if (stats) {
            stats->copied_files++;
            stats->copied_bytes += (uint64_t)copied;
        }
        return 0;
    }
    if (errno == EEXIST) {
        (void)unlink(tmp_path);
        if (stats) stats->skipped_existing++;
        return 0;
    }
    int lerr = -errno;
    (void)unlink(tmp_path);
    return lerr;
}

static int cow_seed_rec(const char *src_dir, const char *dst_dir, int depth,
                        size_t *rem_bytes, struct dijun_fp_cow_stats *stats)
{
    if (depth > DIJUN_FP_COW_MAX_DEPTH) {
        return -ELOOP;
    }
    struct stat dst_dir_st;
    bool dir_existed = (lstat(dst_dir, &dst_dir_st) == 0 && S_ISDIR(dst_dir_st.st_mode));
    if (mkdir(dst_dir, 0770) != 0 && errno != EEXIST) {
        return -errno;
    }
    best_effort_owner_mode_path(dst_dir, 1000u, 1000u, 0770, false);
    best_effort_label_path(dst_dir, SECON_SIDECAR_DATA_FILE);
    if (!dir_existed && stats) {
        stats->created_dirs++;
    }

    DIR *d = opendir(src_dir);
    if (!d) {
        if (errno == ENOENT) {
            /* Source directory absent on some uncalibrated devices -> empty rw dir ready */
            return 0;
        }
        return -errno;
    }

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 ||
            strcmp(de->d_name, "..") == 0 ||
            strcmp(de->d_name, "lost+found") == 0 ||
            strncmp(de->d_name, ".cow_seed_", 10) == 0) {
            continue;
        }
        char sp[1024], dp[1024];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        int dn = snprintf(dp, sizeof(dp), "%s/%s", dst_dir, de->d_name);
        if (sn < 0 || (size_t)sn >= sizeof(sp) || dn < 0 || (size_t)dn >= sizeof(dp)) {
            rc = -ENAMETOOLONG;
            continue;
        }
        struct stat st;
        if (lstat(sp, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub_rc = cow_seed_rec(sp, dp, depth + 1, rem_bytes, stats);
            if (sub_rc != 0 && rc == 0) rc = sub_rc;
        } else if (S_ISREG(st.st_mode)) {
            int frc = cow_seed_one_file(sp, dp, dst_dir, &st, rem_bytes, stats);
            if (frc == -ENOSPC) {
                rc = frc;
                break;
            }
            if (frc != 0 && rc == 0) rc = frc;
        } else if (S_ISLNK(st.st_mode)) {
            struct stat dst_lnk;
            if (lstat(dp, &dst_lnk) == 0) {
                if (stats) stats->skipped_existing++;
            } else {
                char ltarget[512];
                ssize_t llen = readlink(sp, ltarget, sizeof(ltarget) - 1u);
                if (llen > 0 && strstr(ltarget, "..") == NULL && ltarget[0] != '/') {
                    ltarget[llen] = '\0';
                    if (symlink(ltarget, dp) == 0) {
                        best_effort_owner_mode_path(dp, 1000u, 1000u, 0770, true);
                        best_effort_label_path(dp, SECON_SIDECAR_DATA_FILE);
                        if (stats) stats->copied_files++;
                    }
                }
            }
        }
    }
    closedir(d);
    return rc;
}

int dijun_fp_seed_persist_cow(const char *ro_src_dir,
                              const char *rw_dst_dir,
                              struct dijun_fp_cow_stats *out_stats)
{
    if (!ro_src_dir || !rw_dst_dir || ro_src_dir[0] == '\0' || rw_dst_dir[0] == '\0') {
        return -EINVAL;
    }
    if (strcmp(ro_src_dir, rw_dst_dir) == 0) {
        return -EINVAL;
    }
    struct dijun_fp_cow_stats local_st;
    memset(&local_st, 0, sizeof(local_st));
    size_t rem = DIJUN_FP_COW_MAX_TOTAL_BYTES;
    int rc = cow_seed_rec(ro_src_dir, rw_dst_dir, 0, &rem, &local_st);
    if (out_stats) {
        *out_stats = local_st;
    }
    return rc;
}

bool dijun_fp_verify_non_tee_cgroup(const char *proc_cgroup_text)
{
    if (!proc_cgroup_text || proc_cgroup_text[0] == '\0') {
        return false;
    }
    if (strstr(proc_cgroup_text, "dijun_sidecar_tee") != NULL) {
        return false;
    }
    return strstr(proc_cgroup_text, "/dijun_sidecar") != NULL;
}

static bool opts_has_token(const char *opts, const char *tok)
{
    if (!opts || !tok) return false;
    size_t tlen = strlen(tok);
    const char *p = opts;
    while (*p) {
        const char *c = strchr(p, ',');
        size_t flen = c ? (size_t)(c - p) : strlen(p);
        if (flen == tlen && strncmp(p, tok, tlen) == 0) {
            return true;
        }
        if (!c) break;
        p = c + 1;
    }
    return false;
}

static bool str_contains_any_ufs_part(const char *s)
{
    static const char *const parts[] = {
        "nvdata", "nvcfg", "protect_f", "protect_s",
        "persist", "modem", "sap", "mcf_ota"
    };
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i) {
        if (strstr(s, parts[i]) != NULL) return true;
    }
    return false;
}

int dijun_fp_eval_ufs_ro_mounts(const char *host_mounts_text,
                                const char *sidecar_mounts_text,
                                struct dijun_fp_ufs_ro_report *out_rep)
{
    if (!host_mounts_text || !sidecar_mounts_text || !out_rep) {
        return -EINVAL;
    }
    memset(out_rep, 0, sizeof(*out_rep));

    /* 1. Host /proc/self/mounts check: zero rw mounts on the 8 protected UFS partitions */
    const char *p = host_mounts_text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        if (len >= sizeof(line)) len = sizeof(line) - 1u;
        memcpy(line, p, len);
        line[len] = '\0';

        char dev[256] = "", mp[256] = "", fs[64] = "", opts[256] = "";
        if (sscanf(line, "%255s %255s %63s %255s", dev, mp, fs, opts) == 4) {
            if (strcmp(fs, "tmpfs") != 0 && strcmp(fs, "overlay") != 0 &&
                strstr(dev, "userdata") == NULL &&
                (str_contains_any_ufs_part(dev) || str_contains_any_ufs_part(mp))) {
                if (opts_has_token(opts, "rw")) {
                    out_rep->host_rw_violations++;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }

    /* 2. Sidecar /proc/<scp>/mounts check: exact 8/8 ro + norecovery on UFS mountpoints */
    static const char *const targets[8] = {
        "/mnt/vendor/.ro_nvdata",
        "/mnt/vendor/.ro_nvcfg",
        "/mnt/vendor/.ro_protect_f",
        "/mnt/vendor/.ro_protect_s",
        "/mnt/vendor/persist",
        "/mnt/vendor/firmware/md",
        "/mnt/vendor/firmware/sap",
        "/mnt/vendor/mdota"
    };
    char matched_opts[8][256];
    memset(matched_opts, 0, sizeof(matched_opts));

    p = sidecar_mounts_text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        if (len >= sizeof(line)) len = sizeof(line) - 1u;
        memcpy(line, p, len);
        line[len] = '\0';

        char dev[256] = "", mp[256] = "", fs[64] = "", opts[256] = "";
        if (sscanf(line, "%255s %255s %63s %255s", dev, mp, fs, opts) == 4) {
            if (strcmp(mp, PERSIST_GOODIX_MP) == 0) {
                out_rep->persist_goodix_cow_bound = true;
            }
            if (strcmp(fs, "tmpfs") != 0 && strcmp(fs, "overlay") != 0) {
                for (int i = 0; i < 8; ++i) {
                    if (strcmp(mp, targets[i]) == 0) {
                        snprintf(matched_opts[i], sizeof(matched_opts[i]), "%s", opts);
                    }
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }

    for (int i = 0; i < 8; ++i) {
        if (opts_has_token(matched_opts[i], "ro")) {
            out_rep->sidecar_ro_count++;
        }
        if (opts_has_token(matched_opts[i], "norecovery") ||
            (i >= 5 && opts_has_token(matched_opts[i], "ro"))) {
            /* Note: erofs firmware mounts report ro without ext4 norecovery; ext4 mounts report norecovery */
            if (opts_has_token(matched_opts[i], "norecovery")) {
                out_rep->sidecar_norecovery_count++;
            }
        }
    }

    return (out_rep->host_rw_violations == 0u &&
            out_rep->sidecar_ro_count == 8u &&
            out_rep->sidecar_norecovery_count == 8u) ? 0 : -EPERM;
}

int dijun_fp_seed_mode_conf(const char *conf_path)
{
    if (!conf_path || !conf_path[0]) {
        return -EINVAL;
    }
    struct stat st;
    if (lstat(conf_path, &st) == 0) {
        return 0; /* Preserve existing user preference */
    }
    int fd = open(conf_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return (errno == EEXIST) ? 0 : -errno;
    }
    static const char k_default_conf[] =
        "# Goodix 3D Ultrasonic FP Mode\n"
        "blind_unlock=1\n"
        "low_bat_cutoff_pct=15\n"
        "haptic_ms=12\n"
        "haptic_on_enroll_touch=0\n"
        "fingerdown_delay_ms=20\n"
        "sensor_center_x_permil=500\n"
        "sensor_center_y_permil=782\n"
        "sensor_radius_px=92\n";
    size_t len = sizeof(k_default_conf) - 1u;
    size_t off = 0u;
    int rc = 0;
    while (off < len) {
        ssize_t w = write(fd, k_default_conf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        off += (size_t)w;
    }
    if (rc == 0 && fsync(fd) != 0 && errno != EINVAL) {
        rc = -errno;
    }
    close(fd);
    if (rc != 0) {
        (void)unlink(conf_path);
        return rc;
    }
    best_effort_owner_mode_path(conf_path, 0u, 1000u, 0644, false);
    best_effort_label_path(conf_path, SECON_SIDECAR_DATA_FILE);
    return 0;
}

static uint32_t g_pidfile_tmp_seq = 0u;

static int read_file_bounded_nofollow(const char *path, char *buf, size_t cap,
                                      bool require_reg, size_t max_bytes, bool reject_overflow)
{
    if (!path || !path[0] || !buf || cap < 2u) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (require_reg && reject_overflow && max_bytes > 0u &&
        (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes)) {
        close(fd);
        return -EFBIG;
    }
    size_t off = 0u;
    size_t lim = cap - 1u;
    if (max_bytes > 0u && max_bytes < lim) lim = max_bytes;
    while (off < lim) {
        ssize_t n = read(fd, buf + off, lim - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    if (reject_overflow && max_bytes > 0u && off == max_bytes) {
        char extra = 0;
        ssize_t xn = -1;
        do {
            xn = read(fd, &extra, 1u);
        } while (xn < 0 && errno == EINTR);
        if (xn > 0) {
            close(fd);
            buf[0] = '\0';
            return -EFBIG;
        }
        if (xn < 0) {
            int e = -errno;
            close(fd);
            buf[0] = '\0';
            return e;
        }
    }
    close(fd);
    buf[off] = '\0';
    return (int)off;
}

int dijun_fp_parse_pid_text(const char *text, pid_t *out_pid)
{
    if (!text || !out_pid) return -EINVAL;
    *out_pid = -1;
    const char *s = text;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s < '0' || *s > '9') {
        return -EINVAL; /* Reject empty, negative '-', explicit '+', or non-digit */
    }
    errno = 0;
    char *endp = NULL;
    long v = strtol(s, &endp, 10);
    if (errno == ERANGE || endp == s || v <= 1L || v > DIJUN_PID_MAX_LIMIT) {
        return -EINVAL;
    }
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') ++endp;
    if (*endp != '\0') {
        return -EINVAL;
    }
    *out_pid = (pid_t)v;
    return 0;
}

static bool cmdline_matches_proc(const char *cmd, const char *expected_exact, const char *expected_base)
{
    if (!cmd || !cmd[0]) return false;
    if (expected_exact && expected_exact[0] && strcmp(cmd, expected_exact) == 0) {
        return true;
    }
    if (expected_base && expected_base[0]) {
        const char *base = strrchr(cmd, '/');
        base = base ? (base + 1) : cmd;
        if (strcmp(base, expected_base) == 0) {
            return true;
        }
    }
    return false;
}

int dijun_fp_verify_pid_identity(pid_t pid,
                                 const char *expected_exact,
                                 const char *expected_base,
                                 const char *proc_root_override,
                                 bool skip_kill_check)
{
    if (pid <= 1 || (long)pid > DIJUN_PID_MAX_LIMIT) {
        return -EINVAL;
    }
    if (!skip_kill_check) {
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            return -ESRCH;
        }
    }
    if ((!expected_exact || !expected_exact[0]) && (!expected_base || !expected_base[0])) {
        return 0;
    }
    const char *proot = (proc_root_override && proc_root_override[0]) ? proc_root_override : "/proc";
    char cpath[256];
    int pn = snprintf(cpath, sizeof(cpath), "%s/%d/cmdline", proot, (int)pid);
    if (pn <= 0 || (size_t)pn >= sizeof(cpath)) {
        return -ENAMETOOLONG;
    }
    char cmd[512];
    /* Prefix read: argv[0] is NUL-terminated at start; long argv[1..N] (>511B) must NOT fail with -EFBIG */
    int n = read_file_bounded_nofollow(cpath, cmd, sizeof(cmd), false, sizeof(cmd) - 1u, false);
    if (n <= 0) {
        return -ESRCH;
    }
    /* Reject if argv[0] itself fills the entire buffer without NUL (truncated executable path) */
    if (n == (int)(sizeof(cmd) - 1u) && memchr(cmd, '\0', (size_t)n) == NULL) {
        return -ESRCH;
    }
    return cmdline_matches_proc(cmd, expected_exact, expected_base) ? 0 : -ESRCH;
}

pid_t dijun_fp_read_verified_pidfile(const char *pid_path,
                                     const char *expected_exact,
                                     const char *expected_base,
                                     const char *proc_root_override,
                                     bool skip_kill_check)
{
    if (!pid_path || !pid_path[0]) {
        return -1;
    }
    char buf[80];
    int n = read_file_bounded_nofollow(pid_path, buf, sizeof(buf), true, 64u, true);
    if (n <= 0 || memchr(buf, '\0', (size_t)n) != NULL) {
        return -1;
    }
    pid_t pid = -1;
    if (dijun_fp_parse_pid_text(buf, &pid) != 0) {
        return -1;
    }
    if (dijun_fp_verify_pid_identity(pid, expected_exact, expected_base,
                                     proc_root_override, skip_kill_check) != 0) {
        return -1;
    }
    return pid;
}

int dijun_fp_write_pidfile_atomic(const char *pid_path,
                                  pid_t pid,
                                  uid_t uid,
                                  gid_t gid,
                                  mode_t mode,
                                  const char *secon)
{
    if (!pid_path || !pid_path[0] || pid <= 1 || (long)pid > DIJUN_PID_MAX_LIMIT) {
        return -EINVAL;
    }
    struct stat lst;
    if (lstat(pid_path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode)) {
            return -ELOOP;
        }
        if (!S_ISREG(lst.st_mode)) {
            return -EINVAL;
        }
    }
    uint32_t seq = __atomic_add_fetch(&g_pidfile_tmp_seq, 1u, __ATOMIC_RELAXED);
    char tmp[512];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%u", pid_path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        return -ENAMETOOLONG;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0666);
    if (fd < 0) {
        return -errno;
    }
    char pbuf[32];
    int pn = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)pid);
    int rc = 0;
    if (pn <= 0 || (size_t)pn >= sizeof(pbuf)) {
        rc = -EINVAL;
    } else {
        size_t off = 0u;
        while (off < (size_t)pn) {
            ssize_t w = write(fd, pbuf + off, (size_t)pn - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                rc = -errno;
                break;
            }
            off += (size_t)w;
        }
    }
    if (rc == 0 && (uid != (uid_t)-1 || gid != (gid_t)-1)) {
        if (fchown(fd, uid, gid) != 0) {}
    }
    if (rc == 0 && fsync(fd) != 0 && errno != EINVAL) {
        rc = -errno;
    }
    close(fd);
    if (rc != 0) {
        (void)unlink(tmp);
        return rc;
    }
    /* Always apply exact requested mode (umask-independent, without fchmod) and optional SELinux label
     * on private O_EXCL tmp BEFORE atomic rename so target never exposes transient owner/mode/label. */
    (void)chmod(tmp, mode & 0666);
    if (secon && secon[0]) {
        best_effort_label_path(tmp, secon);
    }
    /* Re-check target is not a symlink or non-regular file right before rename */
    if (lstat(pid_path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode)) {
            (void)unlink(tmp);
            return -ELOOP;
        }
        if (!S_ISREG(lst.st_mode)) {
            (void)unlink(tmp);
            return -EINVAL;
        }
    }
    if (rename(tmp, pid_path) != 0) {
        int e = -errno;
        (void)unlink(tmp);
        return e;
    }
    return 0;
}

int dijun_fp_read_cgroup_procs_list(const char *cg_procs_path,
                                    pid_t *out_pids,
                                    size_t cap,
                                    size_t *out_cnt)
{
    if (out_cnt) *out_cnt = 0u;
    if (!cg_procs_path || !cg_procs_path[0] || !out_pids || cap == 0u || !out_cnt) {
        return -EINVAL;
    }
    char buf[16384];
    int n = read_file_bounded_nofollow(cg_procs_path, buf, sizeof(buf), false, sizeof(buf) - 1u, true);
    if (n < 0) {
        return n;
    }
    if (n > 0 && memchr(buf, '\0', (size_t)n) != NULL) {
        return -EINVAL;
    }
    size_t cnt = 0u;
    const char *p = buf;
    while (*p && cnt < cap) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[32];
        if (len > 0u && len < sizeof(line)) {
            memcpy(line, p, len);
            line[len] = '\0';
            pid_t pid = -1;
            if (dijun_fp_parse_pid_text(line, &pid) == 0) {
                bool dup = false;
                for (size_t k = 0u; k < cnt; ++k) {
                    if (out_pids[k] == pid) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    out_pids[cnt++] = pid;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    *out_cnt = cnt;
    return 0;
}

static void unlink_pidfile_safe(const char *pid_path)
{
    if (!pid_path || !pid_path[0]) return;
    struct stat lst;
    if (lstat(pid_path, &lst) == 0 && S_ISREG(lst.st_mode)) {
        (void)unlink(pid_path);
    }
}

#ifndef DIJUN_FP_MFP_CTL_LIB_ONLY

struct sc_prop_area_hdr {
    uint32_t bytes_used;
    volatile uint32_t serial;
    uint32_t magic;
    uint32_t version;
    uint32_t reserved[28];
};

struct sc_prop_trie_node {
    uint32_t namelen;
    volatile uint32_t prop;
    volatile uint32_t left;
    volatile uint32_t right;
    volatile uint32_t children;
    char name[];
};

struct sc_prop_info_rec {
    volatile uint32_t serial;
    char value[SC_PROP_VALUE_MAX];
    char name[];
};

static int read_file_bounded(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2u) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t n = read(fd, buf + off, cap - 1u - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    return (int)off;
}

static int mkdir_p_labeled(const char *path, mode_t mode, uid_t uid, gid_t gid, const char *secon)
{
    if (!path || path[0] != '/') return -EINVAL;
    char tmp[512];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return -ENAMETOOLONG;
    memcpy(tmp, path, len + 1u);

    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            struct stat st;
            if (!(stat(tmp, &st) == 0 && S_ISDIR(st.st_mode))) {
                if (mkdir(tmp, mode) == 0) {
                    best_effort_owner_mode_path(tmp, uid, gid, mode, false);
                    if (secon) best_effort_label_path(tmp, secon);
                } else if (errno != EEXIST) {
                    return -errno;
                }
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) == 0 || errno == EEXIST) {
        best_effort_owner_mode_path(tmp, uid, gid, mode, false);
        if (secon) best_effort_label_path(tmp, secon);
        return 0;
    }
    return -errno;
}

struct sidecar_proc_map {
    pid_t scp_pid;
    pid_t tee_supplicant_pid;
    pid_t mfp_pid;
    pid_t fp_bridge_pid;
    pid_t sec_bridge_pid;
};

static pid_t lookup_first_verified_pidfile(const char *const *paths, size_t count,
                                           const char *expected_exact,
                                           const char *expected_base)
{
    for (size_t i = 0u; i < count; ++i) {
        pid_t p = dijun_fp_read_verified_pidfile(paths[i], expected_exact, expected_base, NULL, false);
        if (p > 1) {
            return p;
        }
    }
    return 0;
}

static int find_or_mount_cg2(char *cg2_root, size_t cap, bool *mounted_temp);
static void cleanup_temp_cg2(const char *cg2_root, bool mounted_temp);

static void fill_sidecar_procs_from_cg(const char *cg_path, struct sidecar_proc_map *out)
{
    pid_t pids[512];
    size_t n = 0u;
    if (dijun_fp_read_cgroup_procs_list(cg_path, pids, 512u, &n) != 0 || n == 0u) {
        return;
    }
    for (size_t i = 0u; i < n; ++i) {
        pid_t pid = pids[i];
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            continue;
        }
        char cpath[96], cmd[512];
        int pn = snprintf(cpath, sizeof(cpath), "/proc/%d/cmdline", (int)pid);
        if (pn <= 0 || (size_t)pn >= sizeof(cpath)) {
            continue;
        }
        int cn = read_file_bounded_nofollow(cpath, cmd, sizeof(cmd), false, sizeof(cmd) - 1u, false);
        if (cn <= 0 || (cn == (int)(sizeof(cmd) - 1u) && memchr(cmd, '\0', (size_t)cn) == NULL)) {
            continue;
        }
        if (out->scp_pid <= 0 && cmdline_matches_proc(cmd, NULL, "dijun_sidecar_init")) {
            out->scp_pid = pid;
        } else if (out->tee_supplicant_pid <= 0 && cmdline_matches_proc(cmd, NULL, "tee-supplicant")) {
            out->tee_supplicant_pid = pid;
        } else if (out->mfp_pid <= 0 && cmdline_matches_proc(cmd, MFP_DAEMON_EXACT_PATH, "mfp-daemon")) {
            out->mfp_pid = pid;
        } else if (out->fp_bridge_pid <= 0 && cmdline_matches_proc(cmd, FP_BRIDGE_IN_SIDECAR, "dijun_fp_sidecar_bridge")) {
            out->fp_bridge_pid = pid;
        } else if (out->sec_bridge_pid <= 0 && cmdline_matches_proc(cmd, NULL, "dijun_sec_fp_bridge")) {
            out->sec_bridge_pid = pid;
        }
        if (out->scp_pid > 1 && out->tee_supplicant_pid > 1 && out->mfp_pid > 1 &&
            out->fp_bridge_pid > 1 && out->sec_bridge_pid > 1) {
            break;
        }
    }
}

/* MOD08-08.5: Strictly ZERO procfs root directory enumeration!
 * 1) Prefer deterministic O_NOFOLLOW PID files with liveness + cmdline identity checks.
 * 2) For any missing Sidecar daemon (e.g. first run before PID files exist), inspect ONLY
 *    the bounded Sidecar cgroup.procs membership list (single cmdline read per PID) so
 *    unrelated OHOS domains are never touched. */
static void resolve_sidecar_procs(struct sidecar_proc_map *out, bool allow_temp_cg2)
{
    memset(out, 0, sizeof(*out));

    static const char *const k_scp_pids[] = {
        SCP_PID_FILE_IN_SIDECAR,
        "/dev/unix/socket/dijun/sidecar_init.pid",
        "/data/dijun-sidecar/data_vendor/dijun/sidecar_init.pid",
    };
    static const char *const k_tee_pids[] = {
        TEE_PID_FILE_IN_SIDECAR,
        "/dev/unix/socket/dijun/tee_supplicant.pid",
        "/data/dijun-sidecar/data_vendor/dijun/tee_supplicant.pid",
    };
    static const char *const k_mfp_pids[] = {
        MFP_PID_FILE_IN_SIDECAR,
        MFP_PID_FILE_SOCK_DIR,
        "/data/dijun-sidecar/data_vendor/dijun/mfp_daemon.pid",
    };
    static const char *const k_fpb_pids[] = {
        FPB_PID_FILE_IN_SIDECAR,
        FPB_PID_FILE_SOCK_DIR,
        "/data/dijun-sidecar/data_vendor/dijun/fp_sidecar_bridge.pid",
    };
    static const char *const k_sec_pids[] = {
        SEC_PID_FILE_IN_SIDECAR,
        "/dev/unix/socket/dijun/sec_fp_bridge.pid",
        "/data/dijun-sidecar/data_vendor/dijun/sec_fp_bridge.pid",
    };

    out->scp_pid            = lookup_first_verified_pidfile(k_scp_pids, 3u, NULL, "dijun_sidecar_init");
    out->tee_supplicant_pid = lookup_first_verified_pidfile(k_tee_pids, 3u, NULL, "tee-supplicant");
    out->mfp_pid            = lookup_first_verified_pidfile(k_mfp_pids, 3u, MFP_DAEMON_EXACT_PATH, "mfp-daemon");
    out->fp_bridge_pid      = lookup_first_verified_pidfile(k_fpb_pids, 3u, FP_BRIDGE_IN_SIDECAR, "dijun_fp_sidecar_bridge");
    out->sec_bridge_pid     = lookup_first_verified_pidfile(k_sec_pids, 3u, NULL, "dijun_sec_fp_bridge");

    if (out->scp_pid > 1 && out->tee_supplicant_pid > 1 && out->mfp_pid > 1 &&
        out->fp_bridge_pid > 1 && out->sec_bridge_pid > 1) {
        return;
    }

    static const char *const k_cg_procs[] = {
        "/dev/pids/dijun_sidecar/cgroup.procs",
        "/dev/frz/dijun_sidecar/cgroup.procs",
        "/sys/fs/cgroup/dijun_sidecar/cgroup.procs",
        "/dev/cg2_bpf/dijun_sidecar/cgroup.procs",
    };
    for (size_t c = 0u; c < sizeof(k_cg_procs) / sizeof(k_cg_procs[0]); ++c) {
        fill_sidecar_procs_from_cg(k_cg_procs[c], out);
        if (out->scp_pid > 1 && out->tee_supplicant_pid > 1 && out->mfp_pid > 1 &&
            out->fp_bridge_pid > 1 && out->sec_bridge_pid > 1) {
            return;
        }
    }
    if (allow_temp_cg2 && geteuid() == 0 && (out->scp_pid <= 1 || out->tee_supplicant_pid <= 1)) {
        char cg2_root[128];
        bool mounted_temp = false;
        if (find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp) == 0) {
            if (mounted_temp) {
                char probe[192];
                int pn = snprintf(probe, sizeof(probe), "%s/dijun_sidecar/cgroup.procs", cg2_root);
                if (pn > 0 && (size_t)pn < sizeof(probe)) {
                    fill_sidecar_procs_from_cg(probe, out);
                }
            }
            cleanup_temp_cg2(cg2_root, mounted_temp);
        }
    }
}

static int find_or_mount_cg2(char *cg2_root, size_t cap, bool *mounted_temp)
{
    *mounted_temp = false;
    static const char *const cands[] = { "/sys/fs/cgroup", "/dev/cg2_bpf" };
    for (size_t i = 0; i < 2u; ++i) {
        struct statfs sfs;
        if (statfs(cands[i], &sfs) == 0 && (uint32_t)sfs.f_type == CGROUP2_SUPER_MAGIC) {
            char probe[160];
            snprintf(probe, sizeof(probe), "%s/dijun_sidecar/cgroup.procs", cands[i]);
            if (access(probe, F_OK) == 0) {
                snprintf(cg2_root, cap, "%s", cands[i]);
                return 0;
            }
        }
    }
    static const char *const temp_cands[] = { TEMP_CG2_MNT_PRIMARY, TEMP_CG2_MNT_FALLBACK };
    int last_err = -EACCES;
    for (size_t i = 0; i < 2u; ++i) {
        const char *mp = temp_cands[i];
        struct statfs sfs;
        if (statfs(mp, &sfs) == 0 && (uint32_t)sfs.f_type == CGROUP2_SUPER_MAGIC) {
            char probe[256];
            if (snprintf(probe, sizeof(probe), "%s/dijun_sidecar/cgroup.procs", mp) < (int)sizeof(probe) &&
                access(probe, F_OK) == 0) {
                snprintf(cg2_root, cap, "%s", mp);
                return 0;
            }
        }
        int mkrc = mkdir_p_labeled(mp, 0755, 0u, 0u, NULL);
        if (mkrc != 0) {
            last_err = mkrc;
            continue;
        }
        if (mount("cgroup2", mp, "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0) {
            *mounted_temp = true;
            snprintf(cg2_root, cap, "%s", mp);
            return 0;
        }
        int e = errno ? errno : EIO;
        if (e == EBUSY && statfs(mp, &sfs) == 0 && (uint32_t)sfs.f_type == CGROUP2_SUPER_MAGIC) {
            snprintf(cg2_root, cap, "%s", mp);
            return 0;
        }
        (void)rmdir(mp);
        last_err = -e;
    }
    return last_err;
}

static void cleanup_temp_cg2(const char *cg2_root, bool mounted_temp)
{
    if (mounted_temp && cg2_root && cg2_root[0]) {
        (void)umount2(cg2_root, MNT_DETACH);
        (void)rmdir(cg2_root);
    }
}

struct sidecar_cg_fds {
    int frz_fd;
    int pids_fd;
    int cg2_fd;
};

static int open_strict_sidecar_cg_fds(const char *cg2_root, struct sidecar_cg_fds *cg)
{
    cg->frz_fd  = open("/dev/frz/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    cg->pids_fd = open("/dev/pids/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    /* HARD REDLINE: strictly open ONLY /dijun_sidecar/cgroup.procs, NEVER /dijun_sidecar_tee! */
    char p[256];
    snprintf(p, sizeof(p), "%s/dijun_sidecar/cgroup.procs", cg2_root);
    cg->cg2_fd = open(p, O_WRONLY | O_CLOEXEC);
    if (cg->cg2_fd < 0) {
        int e = -errno;
        if (cg->frz_fd >= 0)  { close(cg->frz_fd);  cg->frz_fd = -1; }
        if (cg->pids_fd >= 0) { close(cg->pids_fd); cg->pids_fd = -1; }
        return e;
    }
    return 0;
}

static int enroll_strict_sidecar_cg(const struct sidecar_cg_fds *cg, pid_t pid)
{
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%d\n", (int)pid);
    if (n <= 0) return -EINVAL;
    if (cg->frz_fd >= 0 && write(cg->frz_fd, buf, (size_t)n) < 0) {}
    if (cg->pids_fd >= 0 && write(cg->pids_fd, buf, (size_t)n) < 0) {}
    if (cg->cg2_fd < 0) return -EBADF;
    ssize_t w = write(cg->cg2_fd, buf, (size_t)n);
    return (w == (ssize_t)n) ? 0 : -EIO;
}

static void close_sidecar_cg_fds(struct sidecar_cg_fds *cg)
{
    if (cg->frz_fd >= 0)  { close(cg->frz_fd);  cg->frz_fd = -1; }
    if (cg->pids_fd >= 0) { close(cg->pids_fd); cg->pids_fd = -1; }
    if (cg->cg2_fd >= 0)  { close(cg->cg2_fd);  cg->cg2_fd = -1; }
}

static int enter_sidecar_mnt_ns(pid_t scp_pid)
{
    if (chdir("/") != 0) {}
    char nspath[96];
    snprintf(nspath, sizeof(nspath), "/proc/%d/ns/mnt", (int)scp_pid);
    int fd = open(nspath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    if (setns(fd, CLONE_NEWNS) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    close(fd);
    if (chdir("/") != 0) return -errno;
    return 0;
}

static int is_path_mounted(const char *mp)
{
    FILE *fp = fopen("/proc/self/mounts", "r");
    if (!fp) return -1;
    char line[1024], needle[320];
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

static int send_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int setprop_via_socket_path(const char *sock_path, const char *name, const char *val)
{
    uint8_t pkt[1600];
    size_t pkt_len = 0u;
    int frc = dijun_fp_format_setprop2_pkt(name, val, pkt, sizeof(pkt), &pkt_len);
    if (frc != 0) return frc;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    int rc = send_all_fd(fd, pkt, pkt_len);
    if (rc == 0) {
        int32_t st = -1;
        ssize_t r = recv(fd, &st, sizeof(st), 0);
        if (r != (ssize_t)sizeof(st) || st != 0) {
            rc = -EIO;
        }
    }
    close(fd);
    return rc;
}

/* Exact trie reader/updater matching dijun_prop_area.c (for readback verification
 * and Enforcing fallback if host caller domain lacks connectto dijun_sidecar_init). */
static int cmp_prop_seg(const char *one, uint32_t one_len, const char *two, uint32_t two_len)
{
    if (one_len < two_len) return -1;
    if (one_len > two_len) return 1;
    return strncmp(one, two, one_len);
}

static struct sc_prop_trie_node *sc_node_at(uint8_t *area, uint32_t off)
{
    return (struct sc_prop_trie_node *)(area + SC_PROP_HEADER_SIZE + off);
}

static uint32_t sc_alloc_obj(struct sc_prop_area_hdr *hdr, size_t size, uint32_t *out_off)
{
    size_t aligned = (size + 3u) & ~3u;
    if ((uint64_t)hdr->bytes_used + aligned > SC_PROP_DATA_SIZE) return 0u;
    uint32_t off = hdr->bytes_used;
    hdr->bytes_used += (uint32_t)aligned;
    memset((uint8_t *)hdr + SC_PROP_HEADER_SIZE + off, 0, aligned);
    *out_off = off;
    return 1u;
}

static struct sc_prop_trie_node *sc_find_bst(uint8_t *area, struct sc_prop_trie_node *bt,
                                             const char *seg, uint32_t seg_len, bool alloc)
{
    struct sc_prop_area_hdr *hdr = (struct sc_prop_area_hdr *)area;
    struct sc_prop_trie_node *cur = bt;
    while (cur) {
        int ret = cmp_prop_seg(seg, seg_len, cur->name, cur->namelen);
        if (ret == 0) return cur;
        if (ret < 0) {
            uint32_t left = __atomic_load_n(&cur->left, __ATOMIC_ACQUIRE);
            if (left != 0u) {
                cur = sc_node_at(area, left);
            } else {
                if (!alloc) return NULL;
                uint32_t noff = 0u;
                if (!sc_alloc_obj(hdr, sizeof(struct sc_prop_trie_node) + seg_len + 1u, &noff))
                    return NULL;
                struct sc_prop_trie_node *nn = sc_node_at(area, noff);
                nn->namelen = seg_len;
                memcpy(nn->name, seg, seg_len);
                nn->name[seg_len] = '\0';
                __atomic_store_n(&cur->left, noff, __ATOMIC_RELEASE);
                return nn;
            }
        } else {
            uint32_t right = __atomic_load_n(&cur->right, __ATOMIC_ACQUIRE);
            if (right != 0u) {
                cur = sc_node_at(area, right);
            } else {
                if (!alloc) return NULL;
                uint32_t noff = 0u;
                if (!sc_alloc_obj(hdr, sizeof(struct sc_prop_trie_node) + seg_len + 1u, &noff))
                    return NULL;
                struct sc_prop_trie_node *nn = sc_node_at(area, noff);
                nn->namelen = seg_len;
                memcpy(nn->name, seg, seg_len);
                nn->name[seg_len] = '\0';
                __atomic_store_n(&cur->right, noff, __ATOMIC_RELEASE);
                return nn;
            }
        }
    }
    return NULL;
}

static struct sc_prop_info_rec *sc_find_or_add(uint8_t *area, const char *name,
                                               const char *val, bool alloc, bool *created)
{
    struct sc_prop_area_hdr *hdr = (struct sc_prop_area_hdr *)area;
    if (hdr->magic != SC_PROP_AREA_MAGIC || hdr->version != SC_PROP_AREA_VERSION) {
        return NULL;
    }
    struct sc_prop_trie_node *cur = sc_node_at(area, 0u);
    const char *rem = name;
    for (;;) {
        const char *sep = strchr(rem, '.');
        uint32_t seg_len = sep ? (uint32_t)(sep - rem) : (uint32_t)strlen(rem);
        if (seg_len == 0u) return NULL;
        uint32_t child_off = __atomic_load_n(&cur->children, __ATOMIC_ACQUIRE);
        if (child_off == 0u) {
            if (!alloc) return NULL;
            uint32_t noff = 0u;
            if (!sc_alloc_obj(hdr, sizeof(struct sc_prop_trie_node) + seg_len + 1u, &noff))
                return NULL;
            struct sc_prop_trie_node *nn = sc_node_at(area, noff);
            nn->namelen = seg_len;
            memcpy(nn->name, rem, seg_len);
            nn->name[seg_len] = '\0';
            __atomic_store_n(&cur->children, noff, __ATOMIC_RELEASE);
            child_off = noff;
        }
        cur = sc_find_bst(area, sc_node_at(area, child_off), rem, seg_len, alloc);
        if (!cur) return NULL;
        if (!sep) break;
        rem = sep + 1;
    }
    uint32_t poff = __atomic_load_n(&cur->prop, __ATOMIC_ACQUIRE);
    if (poff != 0u) {
        if (created) *created = false;
        return (struct sc_prop_info_rec *)(area + SC_PROP_HEADER_SIZE + poff);
    }
    if (!alloc || !val) return NULL;
    size_t nlen = strlen(name);
    size_t vlen = strlen(val);
    if (vlen >= SC_PROP_VALUE_MAX) vlen = SC_PROP_VALUE_MAX - 1u;
    uint32_t npoff = 0u;
    if (!sc_alloc_obj(hdr, sizeof(struct sc_prop_info_rec) + nlen + 1u, &npoff))
        return NULL;
    struct sc_prop_info_rec *pi = (struct sc_prop_info_rec *)(area + SC_PROP_HEADER_SIZE + npoff);
    memcpy(pi->name, name, nlen + 1u);
    memcpy(pi->value, val, vlen);
    pi->value[vlen] = '\0';
    __atomic_store_n(&pi->serial, (uint32_t)(vlen << 24), __ATOMIC_RELEASE);
    __atomic_store_n(&cur->prop, npoff, __ATOMIC_RELEASE);
    if (created) *created = true;
    return pi;
}

static int sidecar_getprop_mmap(const char *name, char *out_val, size_t cap)
{
    if (!name || !out_val || cap == 0u) return -EINVAL;
    out_val[0] = '\0';
    int fd = open(PROP_AREA_DIR_IN_SIDECAR "/u:object_r:default_prop:s0", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    uint8_t *area = (uint8_t *)mmap(NULL, SC_PROP_AREA_SIZE, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (area == MAP_FAILED) return -errno;

    int rc = -ENOENT;
    struct sc_prop_info_rec *pi = sc_find_or_add(area, name, NULL, false, NULL);
    if (pi) {
        uint32_t s = __atomic_load_n(&pi->serial, __ATOMIC_ACQUIRE);
        if ((s & (1u << 16)) == 0u) {
            uint32_t len = s >> 24;
            if (len >= SC_PROP_VALUE_MAX) len = SC_PROP_VALUE_MAX - 1u;
            if (len >= cap) len = (uint32_t)(cap - 1u);
            memcpy(out_val, pi->value, len);
            out_val[len] = '\0';
            rc = (int)len;
        }
    }
    (void)munmap(area, SC_PROP_AREA_SIZE);
    return rc;
}

static int sidecar_setprop_mmap_fallback(const char *name, const char *val)
{
    size_t vlen = strlen(val);
    if (vlen >= SC_PROP_VALUE_MAX) return -E2BIG;

    /* Temporarily grant owner write on tmpfs prop_area file if mode is 0444 */
    const char *area_path = PROP_AREA_DIR_IN_SIDECAR "/u:object_r:default_prop:s0";
    const char *ser_path  = PROP_AREA_DIR_IN_SIDECAR "/properties_serial";
    (void)chmod(area_path, 0644);
    (void)chmod(ser_path, 0644);

    int afd = open(area_path, O_RDWR | O_CLOEXEC);
    if (afd < 0) {
        int e = -errno;
        (void)chmod(area_path, 0444);
        (void)chmod(ser_path, 0444);
        return e;
    }
    uint8_t *area = (uint8_t *)mmap(NULL, SC_PROP_AREA_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, afd, 0);
    close(afd);
    if (area == MAP_FAILED) {
        int e = -errno;
        (void)chmod(area_path, 0444);
        (void)chmod(ser_path, 0444);
        return e;
    }

    bool created = false;
    struct sc_prop_info_rec *pi = sc_find_or_add(area, name, val, true, &created);
    if (!pi) {
        (void)munmap(area, SC_PROP_AREA_SIZE);
        (void)chmod(area_path, 0444);
        (void)chmod(ser_path, 0444);
        return -ENOMEM;
    }
    if (!created) {
        uint32_t orig = __atomic_load_n(&pi->serial, __ATOMIC_RELAXED);
        if ((orig & (1u << 16)) == 0u) {
            memcpy(area + SC_PROP_HEADER_SIZE + 20u, pi->value, SC_PROP_VALUE_MAX);
            __atomic_store_n(&pi->serial, orig | 1u, __ATOMIC_RELEASE);
            memcpy(pi->value, val, vlen);
            pi->value[vlen] = '\0';
            uint32_t next_seq = ((orig + 2u) & 0x00ffffffu) & ~(1u << 16);
            __atomic_store_n(&pi->serial, ((uint32_t)vlen << 24) | next_seq, __ATOMIC_RELEASE);
            (void)syscall((long)SYS_futex, &pi->serial, (long)FUTEX_WAKE, (long)INT32_MAX,
                          (const void *)NULL, (const void *)NULL, 0L);
        }
    }
    struct sc_prop_area_hdr *ah = (struct sc_prop_area_hdr *)area;
    uint32_t as = __atomic_load_n(&ah->serial, __ATOMIC_RELAXED);
    __atomic_store_n(&ah->serial, as + 2u, __ATOMIC_RELEASE);
    (void)syscall((long)SYS_futex, &ah->serial, (long)FUTEX_WAKE, (long)INT32_MAX,
                  (const void *)NULL, (const void *)NULL, 0L);
    (void)munmap(area, SC_PROP_AREA_SIZE);

    int sfd = open(ser_path, O_RDWR | O_CLOEXEC);
    if (sfd >= 0) {
        uint8_t *smap = (uint8_t *)mmap(NULL, SC_PROP_AREA_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        close(sfd);
        if (smap != MAP_FAILED) {
            struct sc_prop_area_hdr *sh = (struct sc_prop_area_hdr *)smap;
            uint32_t gs = __atomic_load_n(&sh->serial, __ATOMIC_RELAXED);
            __atomic_store_n(&sh->serial, gs + 2u, __ATOMIC_RELEASE);
            (void)syscall((long)SYS_futex, &sh->serial, (long)FUTEX_WAKE, (long)INT32_MAX,
                          (const void *)NULL, (const void *)NULL, 0L);
            (void)munmap(smap, SC_PROP_AREA_SIZE);
        }
    }
    (void)chmod(area_path, 0444);
    (void)chmod(ser_path, 0444);
    return 0;
}

static int inject_all_mfp_props(bool minimal_mode, const char **out_mode_used)
{
    const struct dijun_fp_prop_kv *list = NULL;
    size_t cnt = 0u;
    dijun_fp_get_mfp_props(minimal_mode, &list, &cnt);
    const char *mode_tag = "socket";

    for (size_t i = 0u; i < cnt; ++i) {
        int rc = setprop_via_socket_path(PROP_SOCK_STD_IN_SIDECAR, list[i].name, list[i].value);
        if (rc != 0) {
            rc = setprop_via_socket_path(PROP_SOCK_SYS_IN_SIDECAR, list[i].name, list[i].value);
        }
        if (rc == -EACCES || rc == -EPERM) {
            rc = sidecar_setprop_mmap_fallback(list[i].name, list[i].value);
            if (rc == 0) mode_tag = "mmap_fallback";
        }
        if (rc != 0) {
            fprintf(stderr, "ERROR: setprop(%s=%s) failed rc=%d\n", list[i].name, list[i].value, rc);
            return rc;
        }
        char readback[128];
        int rrc = sidecar_getprop_mmap(list[i].name, readback, sizeof(readback));
        if (rrc < 0 || strcmp(readback, list[i].value) != 0) {
            fprintf(stderr, "ERROR: prop readback mismatch on %s: got='%s' want='%s' (rrc=%d)\n",
                    list[i].name, readback, list[i].value, rrc);
            return -EIO;
        }
    }
    if (out_mode_used) *out_mode_used = mode_tag;
    return 0;
}

static void set_secon_exec(const char *secon, const char *fallback)
{
    int fd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t w = write(fd, secon, strlen(secon));
        close(fd);
        if (w < 0 && fallback) {
            fd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                if (write(fd, fallback, strlen(fallback)) < 0) {}
                close(fd);
            }
        }
    }
}

static int stop_pid_graceful(pid_t pid, const char *expected_exact, const char *expected_base)
{
    if (pid <= 1) return 0;
    if (dijun_fp_verify_pid_identity(pid, expected_exact, expected_base, NULL, false) != 0) {
        return 0; /* Already exited or PID reused by another binary */
    }
    (void)kill(pid, SIGTERM);
    for (int i = 0; i < 40; ++i) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
        if (expected_exact || expected_base) {
            if (dijun_fp_verify_pid_identity(pid, expected_exact, expected_base, NULL, false) != 0) {
                return 0;
            }
        }
        usleep(50000);
    }
    if (dijun_fp_verify_pid_identity(pid, expected_exact, expected_base, NULL, false) != 0) {
        return 0;
    }
    (void)kill(pid, SIGKILL);
    for (int i = 0; i < 20; ++i) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
        if (expected_exact || expected_base) {
            if (dijun_fp_verify_pid_identity(pid, expected_exact, expected_base, NULL, false) != 0) {
                return 0;
            }
        }
        usleep(50000);
    }
    return -EBUSY;
}

/* Spawn /vendor/bin/hw/mfp-daemon at exact stock path under uid=1000, gid=1000,
 * u:r:dijun_sidecar_fp:s0, CAP_SYS_NICE, and /dijun_sidecar cgroup2 (NEVER tee cgroup). */
static pid_t spawn_mfp_daemon(const struct sidecar_cg_fds *cg)
{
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
        /* Exact group list from init.mfp-daemon.aidl.rc + OHOS input(6696) for /dev/input/event* O_RDWR */
        static const gid_t mfp_gids[] = {
            1000u, 1026u, 2002u, 1004u, 6696u, 1005u, 3009u, 3011u, 1007u, 3010u
        };
        (void)setgroups(sizeof(mfp_gids) / sizeof(mfp_gids[0]), mfp_gids);
        set_secon_exec(SECON_SIDECAR_FP, NULL);

        int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nfd >= 0) {
            (void)dup2(nfd, STDIN_FILENO);
            if (nfd > 2) close(nfd);
        }
        int lfd = open(MFP_STDIO_LOG_IN_SIDECAR, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0660);
        if (lfd >= 0) {
            best_effort_owner_mode_path(MFP_STDIO_LOG_IN_SIDECAR, 1000u, 1000u, 0660, false);
            best_effort_label_path(MFP_STDIO_LOG_IN_SIDECAR, SECON_SIDECAR_DATA_FILE);
            (void)dup2(lfd, STDOUT_FILENO);
            (void)dup2(lfd, STDERR_FILENO);
            if (lfd > 2) close(lfd);
        }

        /* Retain CAP_SYS_NICE across uid 0 -> 1000 transition (matches init.mfp-daemon.aidl.rc L8) */
        (void)prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
        if (setresgid(1000u, 1000u, 1000u) != 0) _exit(126);
        if (setresuid(1000u, 1000u, 1000u) != 0) _exit(126);

        uint64_t cap_mask = (1ull << CAP_SYS_NICE);
        struct __user_cap_header_struct ch = { _LINUX_CAPABILITY_VERSION_3, 0 };
        struct __user_cap_data_struct cd[2];
        memset(cd, 0, sizeof(cd));
        cd[0].effective = cd[0].permitted = cd[0].inheritable = (uint32_t)(cap_mask & 0xffffffffu);
        (void)syscall((long)SYS_capset, &ch, cd);
        (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_SYS_NICE, 0, 0);

        char *const argv[] = { (char *)MFP_DAEMON_EXACT_PATH, NULL };
        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(MFP_DAEMON_EXACT_PATH, argv, envp);
        _exit(127);
    }

    close(sync_pipe[0]);
    if (enroll_strict_sidecar_cg(cg, pid) != 0) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -EPERM;
    }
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

static pid_t spawn_fp_sidecar_bridge(const struct sidecar_cg_fds *cg)
{
    (void)unlink(FP_SOCK_IN_SIDECAR);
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
        static const gid_t gids[] = { 1000u, 1001u, 1005u, 1006u, 1041u, 6696u, 3070u, 3090u, 3011u, 3010u };
        if (setgroups(sizeof(gids) / sizeof(gids[0]), gids) != 0) {}
        if (setgid(1000u) != 0) {}
        set_secon_exec(SECON_SIDECAR_FP, SECON_SIDECAR_BRIDGE);

        int nfd = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nfd >= 0) {
            (void)dup2(nfd, STDIN_FILENO);
            (void)dup2(nfd, STDOUT_FILENO);
            (void)dup2(nfd, STDERR_FILENO);
            if (nfd > 2) close(nfd);
        }

        char *const argv_fp[] = {
            (char *)FP_BRIDGE_IN_SIDECAR,
            (char *)"--state-dir",
            (char *)"/data/vendor/sec_bridge",
            NULL
        };
        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(FP_BRIDGE_IN_SIDECAR, argv_fp, envp);
        _exit(127);
    }

    close(sync_pipe[0]);
    if (enroll_strict_sidecar_cg(cg, pid) != 0) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -EPERM;
    }
    const char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -EIO;
    }
    close(sync_pipe[1]);

    for (int i = 0; i < 60; ++i) {
        usleep(50000);
        int st = 0;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            return -ECHILD;
        }
        if (access(FP_SOCK_IN_SIDECAR, F_OK) == 0) {
            (void)chmod(FP_SOCK_IN_SIDECAR, 0666);
            return pid;
        }
    }
    return pid;
}

/* Run Bionic helper inside Sidecar mntns (/vendor/bin/dijun_fp_sidecar_bridge --check-mfp-aidl)
 * to verify AServiceManager_checkService("...IFingerprint/default") + real V4 getSensorProps RPC. */
static bool check_ifp_registered_in_sidecar(const char *probe_bin, char *out_line, size_t out_cap)
{
    if (out_line && out_cap > 0u) {
        out_line[0] = '\0';
    }
    const char *bin = (probe_bin && probe_bin[0]) ? probe_bin : FP_BRIDGE_IN_SIDECAR;
    if (access(bin, X_OK) != 0) {
        return false;
    }
    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        pfd[0] = -1;
        pfd[1] = -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        if (pfd[0] >= 0) close(pfd[0]);
        if (pfd[1] >= 0) close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        if (pfd[0] >= 0) close(pfd[0]);
        set_secon_exec(SECON_SIDECAR_FP, SECON_SIDECAR_BRIDGE);
        int nfd = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nfd >= 0) {
            (void)dup2(nfd, STDIN_FILENO);
            if (pfd[1] >= 0) {
                (void)dup2(pfd[1], STDOUT_FILENO);
            } else {
                (void)dup2(nfd, STDOUT_FILENO);
            }
            (void)dup2(nfd, STDERR_FILENO);
            if (nfd > 2) close(nfd);
        } else if (pfd[1] >= 0) {
            (void)dup2(pfd[1], STDOUT_FILENO);
        }
        if (pfd[1] > 2) close(pfd[1]);
        char *const argv[] = { (char *)bin, (char *)"--check-mfp-aidl", NULL };
        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(bin, argv, envp);
        _exit(127);
    }
    if (pfd[1] >= 0) close(pfd[1]);
    int st = 0;
    bool exited = false;
    for (int i = 0; i < 30; ++i) {
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            exited = true;
            break;
        }
        usleep(25000);
    }
    if (!exited) {
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &st, 0);
    }
    if (pfd[0] >= 0) {
        if (out_line && out_cap > 1u) {
            ssize_t nr = read(pfd[0], out_line, out_cap - 1u);
            if (nr > 0) {
                while (nr > 0 && (out_line[nr - 1] == '\n' || out_line[nr - 1] == '\r')) {
                    nr--;
                }
                out_line[nr] = '\0';
            }
        }
        close(pfd[0]);
    }
    return exited && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int verify_live_ufs_ro_8of8(pid_t scp_pid, struct dijun_fp_ufs_ro_report *rep)
{
    char *host_buf = (char *)calloc(1u, 65536u);
    char *sc_buf   = (char *)calloc(1u, 65536u);
    if (!host_buf || !sc_buf) {
        free(host_buf);
        free(sc_buf);
        return -ENOMEM;
    }
    /* Read host mount table via /proc/self/mounts (caller runs in host mntns);
     * avoids /proc/1/mounts init:file {open} denial under Day-0 Enforcing=1. */
    int r1 = read_file_bounded("/proc/self/mounts", host_buf, 65536u);
    char sc_mp[64];
    snprintf(sc_mp, sizeof(sc_mp), "/proc/%d/mounts", (int)scp_pid);
    int r2 = read_file_bounded(sc_mp, sc_buf, 65536u);
    int rc = (r1 > 0 && r2 > 0) ? dijun_fp_eval_ufs_ro_mounts(host_buf, sc_buf, rep) : -EIO;
    free(host_buf);
    free(sc_buf);
    return rc;
}

static void read_proc_attr(pid_t pid, const char *leaf, char *out, size_t cap)
{
    snprintf(out, cap, "-");
    if (pid <= 1) return;
    char p[96];
    snprintf(p, sizeof(p), "/proc/%d/%s", (int)pid, leaf);
    char tmp[256];
    int n = read_file_bounded(p, tmp, sizeof(tmp));
    if (n <= 0) return;
    while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' ' || tmp[n - 1] == '\0')) {
        n--;
    }
    tmp[n] = '\0';
    for (int i = 0; i < n; ++i) {
        if (tmp[i] == '\n') tmp[i] = ';';
    }
    snprintf(out, cap, "%s", tmp);
}

struct ctl_opts {
    const char *cmd;
    bool minimal_mode;
    bool dry_run;
    bool restart_fp_bridge;
    bool restore_fp_bridge;
    int  wait_ms;
    const char *probe_bin;
};

static int run_status(const struct ctl_opts *opt)
{
    if (opt->dry_run) {
        printf("MFP_CTL_DRY_RUN cmd=status minimal=%d version=%s RESULT=PASS\n",
               opt->minimal_mode ? 1 : 0, DIJUN_FP_MFP_CTL_VERSION);
        return 0;
    }

    struct sidecar_proc_map pm;
    resolve_sidecar_procs(&pm, false);
    if (pm.scp_pid <= 1) {
        printf("MFP_CTL_STATUS scp_pid=-1 error=sidecar_not_running\n");
        return 2;
    }

    struct dijun_fp_ufs_ro_report ufs_rep;
    int ufs_rc = verify_live_ufs_ro_8of8(pm.scp_pid, &ufs_rep);

    char mfp_cg[256], mfp_se[128];
    read_proc_attr(pm.mfp_pid, "cgroup", mfp_cg, sizeof(mfp_cg));
    read_proc_attr(pm.mfp_pid, "attr/current", mfp_se, sizeof(mfp_se));
    bool cg_safe = (pm.mfp_pid > 1) ? dijun_fp_verify_non_tee_cgroup(mfp_cg) : true;

    if (enter_sidecar_mnt_ns(pm.scp_pid) != 0) {
        fprintf(stderr, "ERROR: enter_sidecar_mnt_ns(%d) failed\n", (int)pm.scp_pid);
        return 3;
    }

    int cow_bound = is_path_mounted(PERSIST_GOODIX_MP);
    int vde_bound = is_path_mounted(VENDOR_DE_FPDATA_MP);
    int fpb_bound = is_path_mounted(FP_BRIDGE_IN_SIDECAR);
    char probe_line[256] = "";
    bool ifp_online = check_ifp_registered_in_sidecar(opt->probe_bin, probe_line, sizeof(probe_line));

    char prop_vendor[64] = "", prop_tctl[64] = "", prop_us[32] = "";
    char prop_us_xy[32] = "", prop_us_wh[32] = "";
    (void)sidecar_getprop_mmap("persist.vendor.sys.fp.vendor", prop_vendor, sizeof(prop_vendor));
    (void)sidecar_getprop_mmap("ro.hardware.fp.fod.touch.ctl.version", prop_tctl, sizeof(prop_tctl));
    (void)sidecar_getprop_mmap("ro.hardware.fp.us", prop_us, sizeof(prop_us));
    (void)sidecar_getprop_mmap("persist.vendor.sys.fp.us.location.X_Y", prop_us_xy, sizeof(prop_us_xy));
    (void)sidecar_getprop_mmap("persist.vendor.sys.fp.us.size.width_height", prop_us_wh, sizeof(prop_us_wh));

    printf("MFP_CTL_STATUS scp_pid=%d ts_pid=%d mfp_pid=%d fp_bridge_pid=%d sec_bridge_pid=%d "
           "ifp_default=%s mfp_secon=%s mfp_cg_non_tee=%d persist_cow_bound=%d vde_bound=%d fp_bridge_bound=%d "
           "ufs_host_rw=%u ufs_ro=%u/8 ufs_norecovery=%u/8 ufs_ok=%d "
           "prop_fp_vendor=%s prop_fp_us=%s prop_us_xy=%s prop_us_wh=%s prop_touch_ctl='%s'\n",
           (int)pm.scp_pid, (int)pm.tee_supplicant_pid, (int)pm.mfp_pid,
           (int)pm.fp_bridge_pid, (int)pm.sec_bridge_pid,
           ifp_online ? "online" : "offline", mfp_se, cg_safe ? 1 : 0,
           cow_bound, vde_bound, fpb_bound,
           ufs_rep.host_rw_violations, ufs_rep.sidecar_ro_count, ufs_rep.sidecar_norecovery_count,
           (ufs_rc == 0) ? 1 : 0, prop_vendor, prop_us, prop_us_xy, prop_us_wh, prop_tctl);
    return (ufs_rc == 0 && cg_safe) ? 0 : 4;
}

static int run_start(const struct ctl_opts *opt)
{
    if (opt->dry_run) {
        const struct dijun_fp_prop_kv *plist = NULL;
        size_t pcnt = 0u;
        dijun_fp_get_mfp_props(opt->minimal_mode, &plist, &pcnt);
        printf("MFP_CTL_DRY_RUN cmd=start minimal=%d props=%zu cow_src=%s cow_dst=%s cgroup=/dijun_sidecar exec=%s restart_fp_bridge=%d RESULT=PASS\n",
               opt->minimal_mode ? 1 : 0, pcnt, PERSIST_GOODIX_MP, PERSIST_GOODIX_COW_RW,
               MFP_DAEMON_EXACT_PATH, opt->restart_fp_bridge ? 1 : 0);
        return 0;
    }

    struct sidecar_proc_map pm;
    resolve_sidecar_procs(&pm, true);
    if (pm.scp_pid <= 1) {
        fprintf(stderr, "ERROR: dijun_sidecar_init not running\n");
        return 2;
    }
    if (pm.tee_supplicant_pid <= 1) {
        fprintf(stderr, "ERROR: tee-supplicant not running inside Sidecar\n");
        return 2;
    }

    /* Pre-flight 8/8 UFS read-only check before touching any mount */
    struct dijun_fp_ufs_ro_report ufs_pre;
    if (verify_live_ufs_ro_8of8(pm.scp_pid, &ufs_pre) != 0) {
        fprintf(stderr, "ERROR: pre-start UFS RO invariant failed (host_rw=%u ro=%u/8 norecovery=%u/8)\n",
                ufs_pre.host_rw_violations, ufs_pre.sidecar_ro_count, ufs_pre.sidecar_norecovery_count);
        return 3;
    }

    char cg2_root[128];
    bool mounted_temp = false;
    if (find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp) != 0) {
        fprintf(stderr, "ERROR: find_or_mount_cg2 failed\n");
        return 4;
    }
    struct sidecar_cg_fds cg;
    int cgrc = open_strict_sidecar_cg_fds(cg2_root, &cg);
    cleanup_temp_cg2(cg2_root, mounted_temp);
    if (cgrc != 0) {
        fprintf(stderr, "ERROR: open_strict_sidecar_cg_fds failed rc=%d\n", cgrc);
        return 4;
    }

    /* Ensure /dev/tee0, /dev/xiaomi-fp, /dev/xiaomi-touch & FOD sysfs permissions on host */
    best_effort_owner_mode_path("/dev/tee0", 0u, 1000u, 0660, false);
    best_effort_owner_mode_path("/dev/xiaomi-fp", 1000u, 1000u, 0660, false);
    best_effort_owner_mode_path("/dev/mifp_id", 1000u, 1000u, 0660, false);
    best_effort_owner_mode_path("/dev/xiaomi-touch", 1000u, 1000u, 0660, false);
    best_effort_owner_mode_path("/sys/class/touch/touch_dev/fod_press_status", 1000u, 1000u, 0664, false);
    best_effort_owner_mode_path("/sys/class/touch/touch_dev/resolution_factor", 1000u, 1000u, 0664, false);
    best_effort_owner_mode_path("/sys/class/xiaomi_fp/xiaomi-fp/device/fingerdown", 1000u, 1000u, 0664, false);
    best_effort_owner_mode_path("/sys/bus/platform/devices/soc:xiaomi_fingerprint/fingerdown", 1000u, 1000u, 0664, false);

    if (enter_sidecar_mnt_ns(pm.scp_pid) != 0) {
        close_sidecar_cg_fds(&cg);
        fprintf(stderr, "ERROR: enter_sidecar_mnt_ns(%d) failed\n", (int)pm.scp_pid);
        return 5;
    }

    /* Stop old dijun_fp_sidecar_bridge BEFORE launching mfp-daemon so no stale fd or netlink
     * socket contends with mfp-daemon, and bind staged W44 bridge if present. */
    if (opt->restart_fp_bridge && pm.fp_bridge_pid > 1) {
        (void)stop_pid_graceful(pm.fp_bridge_pid, FP_BRIDGE_IN_SIDECAR, "dijun_fp_sidecar_bridge");
        unlink_pidfile_safe(FPB_PID_FILE_IN_SIDECAR);
        unlink_pidfile_safe(FPB_PID_FILE_SOCK_DIR);
        pm.fp_bridge_pid = 0;
    }
    if (opt->restart_fp_bridge && access(STAGE_FP_W44_IN_SIDECAR, X_OK) == 0) {
        if (is_path_mounted(FP_BRIDGE_IN_SIDECAR) == 1) {
            if (umount2(FP_BRIDGE_IN_SIDECAR, 0) != 0) {
                (void)umount2(FP_BRIDGE_IN_SIDECAR, MNT_DETACH);
            }
        }
        if (mount(STAGE_FP_W44_IN_SIDECAR, FP_BRIDGE_IN_SIDECAR, NULL, MS_BIND, NULL) != 0) {
            int e = errno;
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: MS_BIND %s -> %s failed errno=%d\n",
                    STAGE_FP_W44_IN_SIDECAR, FP_BRIDGE_IN_SIDECAR, e);
            return 6;
        }
        (void)mount(NULL, FP_BRIDGE_IN_SIDECAR, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
    }

    /* 1. Create required Sidecar directories (0770 1000:1000 + dijun_sidecar_data_file) */
    static const char *const dv_dirs[] = {
        "/data/vendor/dijun",
        "/data/vendor/fpdump",
        "/data/vendor/goodix",
        "/data/vendor/fingerprint",
        "/data/vendor/misc",
        "/data/vendor/misc/mi_fp",
        PERSIST_GOODIX_COW_RW,
        VENDOR_DE_FPDATA_RW,
    };
    for (size_t i = 0u; i < sizeof(dv_dirs) / sizeof(dv_dirs[0]); ++i) {
        int drc = mkdir_p_labeled(dv_dirs[i], 0770, 1000u, 1000u, SECON_SIDECAR_DATA_FILE);
        if (drc != 0) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: mkdir_p_labeled(%s) failed rc=%d\n", dv_dirs[i], drc);
            return 7;
        }
    }

    /* Create /data/vendor_de/0/fpdata on Sidecar /data tmpfs and bind persistent rw dir */
    if (mkdir_p_labeled(VENDOR_DE_FPDATA_MP, 0770, 1000u, 1000u, SECON_SIDECAR_TMPFS_FILE) == 0) {
        if (is_path_mounted(VENDOR_DE_FPDATA_MP) != 1) {
            (void)mount(VENDOR_DE_FPDATA_RW, VENDOR_DE_FPDATA_MP, NULL, MS_BIND, NULL);
        }
    }

    /* Pre-create diagnostic log files with 0640 permissions & O_NOFOLLOW | O_NONBLOCK */
    int dfd = open(FP_DIAG_LOG_IN_SIDECAR, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0640);
    if (dfd >= 0) {
        struct stat dst;
        bool is_reg = (fstat(dfd, &dst) == 0 && S_ISREG(dst.st_mode));
        if (is_reg) {
            if (fchown(dfd, 0u, 1000u) != 0) {}
        }
        close(dfd);
        if (is_reg) {
            struct stat lst;
            if (lstat(FP_DIAG_LOG_IN_SIDECAR, &lst) == 0 && S_ISREG(lst.st_mode)) {
                (void)chmod(FP_DIAG_LOG_IN_SIDECAR, 0640);
                best_effort_label_path(FP_DIAG_LOG_IN_SIDECAR, SECON_SIDECAR_DATA_FILE);
            }
        }
    }

    /* 2. 8/8 UFS-RO CoW isolation for /mnt/vendor/persist/goodix */
    struct dijun_fp_cow_stats cow_st;
    memset(&cow_st, 0, sizeof(cow_st));
    if (is_path_mounted(PERSIST_GOODIX_MP) != 1) {
        int crc = dijun_fp_seed_persist_cow(PERSIST_GOODIX_MP, PERSIST_GOODIX_COW_RW, &cow_st);
        if (crc != 0) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: dijun_fp_seed_persist_cow failed rc=%d\n", crc);
            return 8;
        }
        if (access(PERSIST_GOODIX_MP, F_OK) == 0) {
            if (mount(PERSIST_GOODIX_COW_RW, PERSIST_GOODIX_MP, NULL, MS_BIND, NULL) != 0) {
                int e = errno;
                close_sidecar_cg_fds(&cg);
                fprintf(stderr, "ERROR: MS_BIND %s -> %s failed errno=%d\n",
                        PERSIST_GOODIX_COW_RW, PERSIST_GOODIX_MP, e);
                return 8;
            }
        }
    }

    /* Normalize Sidecar device & sysfs permissions (ZERO /dev/dri/card0 or /dev/rpmb0 touch) */
    best_effort_owner_mode_path("/dev/tee0", 0u, 1000u, 0660, false);
    best_effort_owner_mode_path("/dev/xiaomi-fp", 1000u, 1000u, 0660, false);
    best_effort_owner_mode_path("/dev/mifp_id", 1000u, 1000u, 0660, false);
    best_effort_owner_mode_path("/dev/xiaomi-touch", 1000u, 1000u, 0660, false);
    best_effort_owner_mode_path("/sys/class/touch/touch_dev/fod_press_status", 1000u, 1000u, 0664, false);
    best_effort_owner_mode_path("/sys/class/touch/touch_dev/resolution_factor", 1000u, 1000u, 0664, false);
    best_effort_owner_mode_path("/sys/class/xiaomi_fp/xiaomi-fp/device/fingerdown", 1000u, 1000u, 0664, false);
    best_effort_owner_mode_path("/sys/bus/platform/devices/soc:xiaomi_fingerprint/fingerdown", 1000u, 1000u, 0664, false);

    /* Seed dual-mode fingerprint config idempotently (preserves user edits) */
    (void)dijun_fp_seed_mode_conf(DIJUN_FP_MODE_CONF_PATH);

    /* 3. Inject 14 fingerprint properties into Sidecar property_service */
    const char *prop_mode = "socket";
    int prc = inject_all_mfp_props(opt->minimal_mode, &prop_mode);
    if (prc != 0) {
        close_sidecar_cg_fds(&cg);
        return 9;
    }

    /* 4. Launch /vendor/bin/hw/mfp-daemon if not already running */
    pid_t mfp_pid = pm.mfp_pid;
    bool newly_spawned = false;
    if (mfp_pid <= 1) {
        if (access(MFP_DAEMON_EXACT_PATH, X_OK) != 0) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: %s missing or not executable in Sidecar\n", MFP_DAEMON_EXACT_PATH);
            return 10;
        }
        mfp_pid = spawn_mfp_daemon(&cg);
        if (mfp_pid <= 1) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: spawn_mfp_daemon failed rc=%d\n", (int)mfp_pid);
            return 10;
        }
        newly_spawned = true;
    }

    /* Verify cgroup2 invariant immediately: MUST be in /dijun_sidecar, NEVER /dijun_sidecar_tee */
    char mfp_cg[256];
    read_proc_attr(mfp_pid, "cgroup", mfp_cg, sizeof(mfp_cg));
    if (!dijun_fp_verify_non_tee_cgroup(mfp_cg)) {
        (void)stop_pid_graceful(mfp_pid, MFP_DAEMON_EXACT_PATH, "mfp-daemon");
        unlink_pidfile_safe(MFP_PID_FILE_IN_SIDECAR);
        unlink_pidfile_safe(MFP_PID_FILE_SOCK_DIR);
        close_sidecar_cg_fds(&cg);
        fprintf(stderr, "FATAL: mfp-daemon cgroup invariant violated (%s)\n", mfp_cg);
        return 11;
    }

    /* Atomically persist deterministic PID files (O_NOFOLLOW + tmp rename) */
    (void)dijun_fp_write_pidfile_atomic(MFP_PID_FILE_IN_SIDECAR, mfp_pid, 1000u, 1000u, 0644, SECON_SIDECAR_DATA_FILE);
    (void)dijun_fp_write_pidfile_atomic(MFP_PID_FILE_SOCK_DIR, mfp_pid, 1000u, 1000u, 0644, NULL);
    if (pm.scp_pid > 1) {
        (void)dijun_fp_write_pidfile_atomic(SCP_PID_FILE_IN_SIDECAR, pm.scp_pid, 0u, 1000u, 0644, SECON_SIDECAR_DATA_FILE);
    }
    if (pm.tee_supplicant_pid > 1) {
        (void)dijun_fp_write_pidfile_atomic(TEE_PID_FILE_IN_SIDECAR, pm.tee_supplicant_pid, 0u, 1000u, 0644, SECON_SIDECAR_DATA_FILE);
    }
    if (pm.sec_bridge_pid > 1) {
        (void)dijun_fp_write_pidfile_atomic(SEC_PID_FILE_IN_SIDECAR, pm.sec_bridge_pid, 0u, 1000u, 0644, SECON_SIDECAR_DATA_FILE);
    }

    /* 5. Poll for IFingerprint/default registration + valid V4 getSensorProps in Sidecar servicemanager */
    bool ifp_ready = false;
    int waited_ms = 0;
    char last_probe_line[256] = "";
    const int max_wait = (opt->wait_ms > 0) ? opt->wait_ms : 5000;
    while (waited_ms < max_wait) {
        if (newly_spawned) {
            int st = 0;
            pid_t w = waitpid(mfp_pid, &st, WNOHANG);
            if (w == mfp_pid) {
                unlink_pidfile_safe(MFP_PID_FILE_IN_SIDECAR);
                unlink_pidfile_safe(MFP_PID_FILE_SOCK_DIR);
                close_sidecar_cg_fds(&cg);
                fprintf(stderr, "ERROR: mfp-daemon exited prematurely status=0x%x after %d ms (last_probe=%s)\n",
                        st, waited_ms, last_probe_line[0] ? last_probe_line : "-");
                return 12;
            }
        } else if (kill(mfp_pid, 0) != 0) {
            unlink_pidfile_safe(MFP_PID_FILE_IN_SIDECAR);
            unlink_pidfile_safe(MFP_PID_FILE_SOCK_DIR);
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: existing mfp-daemon pid=%d disappeared (last_probe=%s)\n",
                    (int)mfp_pid, last_probe_line[0] ? last_probe_line : "-");
            return 12;
        }

        if (check_ifp_registered_in_sidecar(opt->probe_bin, last_probe_line, sizeof(last_probe_line))) {
            if (kill(mfp_pid, 0) == 0) {
                ifp_ready = true;
                break;
            }
        }
        usleep(100000);
        waited_ms += 100;
    }

    /* 6. Optionally start/restart upgraded dijun_fp_sidecar_bridge AFTER IFingerprint/default is ready */
    pid_t new_fpb_pid = pm.fp_bridge_pid;
    if (opt->restart_fp_bridge) {
        new_fpb_pid = spawn_fp_sidecar_bridge(&cg);
        if (new_fpb_pid <= 1) {
            close_sidecar_cg_fds(&cg);
            fprintf(stderr, "ERROR: spawn_fp_sidecar_bridge failed rc=%d\n", (int)new_fpb_pid);
            return 13;
        }
    }
    if (new_fpb_pid > 1) {
        (void)dijun_fp_write_pidfile_atomic(FPB_PID_FILE_IN_SIDECAR, new_fpb_pid, 0u, 1000u, 0644, SECON_SIDECAR_DATA_FILE);
        (void)dijun_fp_write_pidfile_atomic(FPB_PID_FILE_SOCK_DIR, new_fpb_pid, 0u, 1000u, 0644, NULL);
    }
    close_sidecar_cg_fds(&cg);

    /* Post-flight 8/8 UFS read-only re-verification */
    struct dijun_fp_ufs_ro_report ufs_post;
    int ufs_rc = verify_live_ufs_ro_8of8(pm.scp_pid, &ufs_post);

    printf("MFP_CTL_START mfp_pid=%d ifp_default=%s waited_ms=%d fp_bridge_pid=%d "
           "minimal=%d prop_mode=%s cow_copied=%u cow_skipped=%u cow_bytes=%llu "
           "ufs_host_rw=%u ufs_ro=%u/8 ufs_norecovery=%u/8 RESULT=%s\n",
           (int)mfp_pid, ifp_ready ? "online" : "timeout", waited_ms, (int)new_fpb_pid,
           opt->minimal_mode ? 1 : 0, prop_mode,
           cow_st.copied_files, cow_st.skipped_existing, (unsigned long long)cow_st.copied_bytes,
           ufs_post.host_rw_violations, ufs_post.sidecar_ro_count, ufs_post.sidecar_norecovery_count,
           (ifp_ready && ufs_rc == 0) ? "PASS" : "FAIL");

    return (ifp_ready && ufs_rc == 0) ? 0 : 14;
}

static int run_stop_or_rollback(const struct ctl_opts *opt, bool do_rollback)
{
    if (opt->dry_run) {
        printf("MFP_CTL_DRY_RUN cmd=%s restore_fp_bridge=%d RESULT=PASS\n",
               do_rollback ? "rollback" : "stop", opt->restore_fp_bridge ? 1 : 0);
        return 0;
    }

    struct sidecar_proc_map pm;
    resolve_sidecar_procs(&pm, true);
    int stop_mfp_rc = 0;
    if (pm.mfp_pid > 1) {
        stop_mfp_rc = stop_pid_graceful(pm.mfp_pid, MFP_DAEMON_EXACT_PATH, "mfp-daemon");
    }
    if (stop_mfp_rc == 0) {
        unlink_pidfile_safe(MFP_PID_FILE_IN_SIDECAR);
        unlink_pidfile_safe(MFP_PID_FILE_SOCK_DIR);
    }

    if (!do_rollback || pm.scp_pid <= 1) {
        printf("MFP_CTL_STOP stopped_mfp_pid=%d RESULT=PASS\n", (int)pm.mfp_pid);
        return 0;
    }

    char cg2_root[128];
    bool mounted_temp = false;
    struct sidecar_cg_fds cg = { -1, -1, -1 };
    if (opt->restore_fp_bridge && find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp) == 0) {
        (void)open_strict_sidecar_cg_fds(cg2_root, &cg);
        cleanup_temp_cg2(cg2_root, mounted_temp);
    }

    if (enter_sidecar_mnt_ns(pm.scp_pid) != 0) {
        close_sidecar_cg_fds(&cg);
        return 3;
    }

    if (opt->restore_fp_bridge && pm.fp_bridge_pid > 1) {
        if (stop_pid_graceful(pm.fp_bridge_pid, FP_BRIDGE_IN_SIDECAR, "dijun_fp_sidecar_bridge") == 0) {
            unlink_pidfile_safe(FPB_PID_FILE_IN_SIDECAR);
            unlink_pidfile_safe(FPB_PID_FILE_SOCK_DIR);
        }
    }

    int cow_umounted = 0;
    if (is_path_mounted(PERSIST_GOODIX_MP) == 1) {
        if (umount2(PERSIST_GOODIX_MP, 0) == 0 || umount2(PERSIST_GOODIX_MP, MNT_DETACH) == 0) {
            cow_umounted = 1;
        }
    }
    if (is_path_mounted(VENDOR_DE_FPDATA_MP) == 1) {
        if (umount2(VENDOR_DE_FPDATA_MP, 0) != 0) {
            (void)umount2(VENDOR_DE_FPDATA_MP, MNT_DETACH);
        }
    }

    pid_t restored_fpb = pm.fp_bridge_pid;
    if (opt->restore_fp_bridge) {
        if (is_path_mounted(FP_BRIDGE_IN_SIDECAR) == 1) {
            if (umount2(FP_BRIDGE_IN_SIDECAR, 0) != 0) {
                (void)umount2(FP_BRIDGE_IN_SIDECAR, MNT_DETACH);
            }
        }
        (void)unlink(STAGE_FP_W44_IN_SIDECAR);
        /* Re-bind W43 Fail-Closed bridge if staged on this boot so rollback returns cleanly to W43 */
        if (access(STAGE_FP_W43_IN_SIDECAR, X_OK) == 0) {
            if (mount(STAGE_FP_W43_IN_SIDECAR, FP_BRIDGE_IN_SIDECAR, NULL, MS_BIND, NULL) == 0) {
                (void)mount(NULL, FP_BRIDGE_IN_SIDECAR, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            }
        }
        if (cg.cg2_fd >= 0 && access(FP_BRIDGE_IN_SIDECAR, X_OK) == 0) {
            restored_fpb = spawn_fp_sidecar_bridge(&cg);
            if (restored_fpb > 1) {
                (void)dijun_fp_write_pidfile_atomic(FPB_PID_FILE_IN_SIDECAR, restored_fpb, 0u, 1000u, 0644, SECON_SIDECAR_DATA_FILE);
                (void)dijun_fp_write_pidfile_atomic(FPB_PID_FILE_SOCK_DIR, restored_fpb, 0u, 1000u, 0644, NULL);
            }
        }
    }
    close_sidecar_cg_fds(&cg);

    struct dijun_fp_ufs_ro_report ufs_rep;
    int ufs_rc = verify_live_ufs_ro_8of8(pm.scp_pid, &ufs_rep);
    printf("MFP_CTL_ROLLBACK stopped_mfp_pid=%d cow_umounted=%d restored_fp_bridge_pid=%d "
           "ufs_host_rw=%u ufs_ro=%u/8 RESULT=%s\n",
           (int)pm.mfp_pid, cow_umounted, (int)restored_fpb,
           ufs_rep.host_rw_violations, ufs_rep.sidecar_ro_count,
           (ufs_rc == 0) ? "PASS" : "FAIL");
    return (ufs_rc == 0) ? 0 : 4;
}

int main(int argc, char **argv)
{
    struct ctl_opts opt;
    memset(&opt, 0, sizeof(opt));
    opt.cmd               = "status";
    opt.minimal_mode      = false;
    opt.dry_run           = (getenv("FORCE_DRY_RUN") && strcmp(getenv("FORCE_DRY_RUN"), "1") == 0);
    opt.restart_fp_bridge = false;
    opt.restore_fp_bridge = false;
    opt.wait_ms           = 5000;
    opt.probe_bin         = FP_BRIDGE_IN_SIDECAR;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--version") == 0) {
            printf("dijun_fp_mfp_ctl %s\n", DIJUN_FP_MFP_CTL_VERSION);
            return 0;
        } else if (strcmp(a, "status") == 0 || strcmp(a, "--status") == 0) {
            opt.cmd = "status";
        } else if (strcmp(a, "start") == 0 || strcmp(a, "--start") == 0) {
            opt.cmd = "start";
        } else if (strcmp(a, "stop") == 0 || strcmp(a, "--stop") == 0) {
            opt.cmd = "stop";
        } else if (strcmp(a, "rollback") == 0 || strcmp(a, "--rollback") == 0) {
            opt.cmd = "rollback";
        } else if (strcmp(a, "--minimal") == 0) {
            opt.minimal_mode = true;
        } else if (strcmp(a, "--full-touch-ctl") == 0) {
            opt.minimal_mode = false;
        } else if (strcmp(a, "--dry-run") == 0) {
            opt.dry_run = true;
        } else if (strcmp(a, "--restart-fp-bridge") == 0) {
            opt.restart_fp_bridge = true;
        } else if (strcmp(a, "--restore-fp-bridge") == 0) {
            opt.restore_fp_bridge = true;
        } else if (strncmp(a, "--wait-ms=", 10) == 0) {
            int w = atoi(a + 10);
            if (w >= 100 && w <= 30000) opt.wait_ms = w;
        } else if (strncmp(a, "--bridge-probe=", 15) == 0) {
            opt.probe_bin = a + 15;
        } else {
            fprintf(stderr,
                    "Usage: %s <status|start|stop|rollback> [--minimal|--full-touch-ctl] "
                    "[--restart-fp-bridge] [--restore-fp-bridge] [--wait-ms=5000] "
                    "[--bridge-probe=/vendor/bin/dijun_fp_sidecar_bridge] [--dry-run] [--version]\n",
                    argv[0]);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    if (strcmp(opt.cmd, "status") == 0)   return run_status(&opt);
    if (strcmp(opt.cmd, "start") == 0)    return run_start(&opt);
    if (strcmp(opt.cmd, "stop") == 0)     return run_stop_or_rollback(&opt, false);
    if (strcmp(opt.cmd, "rollback") == 0) return run_stop_or_rollback(&opt, true);
    return 2;
}

#endif /* !DIJUN_FP_MFP_CTL_LIB_ONLY */
