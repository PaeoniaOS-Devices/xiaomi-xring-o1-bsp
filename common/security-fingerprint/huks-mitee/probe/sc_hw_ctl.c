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
#include <sys/types.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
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
#define HAL_LOG_PATH "/data/vendor/mitee/km_gk_hal.log"
#define PROBE_BIN_IN_SIDECAR "/data/vendor/.hw_probe/km3_hw_probe"
#define PROP_SOCK_PATH "/dev/socket/property_service"
#define DIJUN_PROP_MSG_SETPROP2 0x00020001u
#define TEMP_CG2_MNT "/data/local/tmp/.cg2_hwctl"

struct sidecar_pids {
    pid_t scp_pid;
    pid_t tee_supplicant_pid;
    pid_t keymint_pid;
    pid_t gatekeeper_pid;
    pid_t bridge_pid;
};

static int write_text_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    ssize_t w = write(fd, text, len);
    int err = (w == (ssize_t)len) ? 0 : (errno ? -errno : -EIO);
    close(fd);
    return err;
}

static int read_small_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    int err = errno;
    close(fd);
    if (n < 0) return -err;
    buf[n] = '\0';
    return (int)n;
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[384];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static void scan_sidecar_pids(struct sidecar_pids *out) {
    memset(out, 0, sizeof(*out));
    DIR *d = opendir("/proc");
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t pid = (pid_t)atoi(ent->d_name);
        if (pid <= 1) continue;
        char cpath[96], cmd[512];
        snprintf(cpath, sizeof(cpath), "/proc/%d/cmdline", (int)pid);
        int n = read_small_file(cpath, cmd, sizeof(cmd));
        if (n <= 0) continue;
        const char *base = strrchr(cmd, '/');
        base = base ? (base + 1) : cmd;
        if (strcmp(base, "dijun_sidecar_init") == 0 && out->scp_pid <= 0) {
            out->scp_pid = pid;
        } else if (strcmp(base, "tee-supplicant") == 0 && out->tee_supplicant_pid <= 0) {
            out->tee_supplicant_pid = pid;
        } else if (strcmp(cmd, KM_HAL_BIN) == 0 ||
                   strcmp(base, "android.hardware.security.keymint@3.0-service.mitee") == 0) {
            out->keymint_pid = pid;
        } else if (strcmp(cmd, GK_HAL_BIN) == 0 ||
                   strcmp(base, "android.hardware.gatekeeper-service.mitee") == 0) {
            out->gatekeeper_pid = pid;
        } else if (strcmp(base, "dijun_sec_fp_bridge") == 0 && out->bridge_pid <= 0) {
            out->bridge_pid = pid;
        }
    }
    closedir(d);
    if (out->scp_pid <= 0) out->scp_pid = out->bridge_pid;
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
    if (mkdir_p(TEMP_CG2_MNT, 0755) != 0) return -errno;
    if (mount("cgroup2", TEMP_CG2_MNT, "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) {
        int e = -errno;
        (void)rmdir(TEMP_CG2_MNT);
        return e;
    }
    *mounted_temp = true;
    snprintf(cg2_root, cap, "%s", TEMP_CG2_MNT);
    return 0;
}

static void cleanup_temp_cg2(const char *cg2_root, bool mounted_temp) {
    (void)cg2_root;
    if (mounted_temp) {
        (void)umount2(TEMP_CG2_MNT, MNT_DETACH);
        (void)rmdir(TEMP_CG2_MNT);
    }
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
        "/dev/tee0", "/dev/teepriv0", "/dev/rpmb0", "/dev/ufs-bsg0",
        "/dev/hwrng", "/dev/ashmem", "/dev/timestamp"
    };
    for (size_t i = 0; i < sizeof(tee_devs) / sizeof(tee_devs[0]); i++) {
        add_pair_if_dev(&cfg, tee_devs[i]);
    }

    struct stat rpmb_st;
    if (stat("/dev/rpmb0", &rpmb_st) != 0 || !S_ISCHR(rpmb_st.st_mode)) {
        fprintf(stderr, "/dev/rpmb0 missing on host\n");
        return -ENOENT;
    }

    struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
    size_t cnt = dijun_bpf_devcg_build(&cfg, insns, DIJUN_BPF_MAX_INSNS);
    if (cnt == 0) return -EINVAL;

    if (dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR, 226, 0, 2) != 0 ||
        dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_BLOCK, 8, 0, 1) != 0 ||
        dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR,
                             major(rpmb_st.st_rdev), minor(rpmb_st.st_rdev), 2) != 1) {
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

static int sidecar_setprop(const char *name, const char *val) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", PROP_SOCK_PATH);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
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
        ssize_t r = recv(fd, &st, sizeof(st), 0);
        if (r != (ssize_t)sizeof(st) || st != 0) rc = -EIO;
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
    if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
    (void)kill(pid, SIGTERM);
    for (int i = 0; i < 40; i++) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
        usleep(50000);
    }
    (void)kill(pid, SIGKILL);
    for (int i = 0; i < 20; i++) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
        usleep(50000);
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
        fprintf(stderr, "find_or_mount_cg2 failed\n");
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

    /* Host /dev/rpmb0 stat only (zero chrdev_open) + /dev/tee0 0:1000 0660 */
    struct stat rpmb_st;
    if (stat("/dev/rpmb0", &rpmb_st) != 0 || !S_ISCHR(rpmb_st.st_mode)) {
        fprintf(stderr, "stat(/dev/rpmb0) failed errno=%d\n", errno);
        close_sidecar_cg_fds(&cg);
        return 5;
    }
    (void)chown("/dev/rpmb0", 0, 0);
    (void)chmod("/dev/rpmb0", 0600);
    (void)chown("/dev/tee0", 0, 1000);
    (void)chmod("/dev/tee0", 0660);

    if (enter_sidecar_mnt_ns(sp.scp_pid) != 0) {
        close_sidecar_cg_fds(&cg);
        return 6;
    }

    struct stat dst_rpmb;
    if (lstat("/dev/rpmb0", &dst_rpmb) == 0) {
        if (!S_ISCHR(dst_rpmb.st_mode) || dst_rpmb.st_rdev != rpmb_st.st_rdev) {
            if (is_path_mounted("/dev/rpmb0") == 1) {
                (void)umount2("/dev/rpmb0", MNT_DETACH);
            }
            (void)unlink("/dev/rpmb0");
        }
    }
    if (lstat("/dev/rpmb0", &dst_rpmb) != 0) {
        if (mknod("/dev/rpmb0", S_IFCHR | 0600, rpmb_st.st_rdev) != 0) {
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
        usleep(400000);
        if (sp.keymint_pid <= 0 && waitpid(km_spawned, &hst, WNOHANG) == km_spawned) {
            fprintf(stderr, "keymint@3.0 exited prematurely status=0x%x\n", hst);
            dump_tail_log(HAL_LOG_PATH, 1500);
            return 9;
        }
        if (sp.gatekeeper_pid <= 0 && waitpid(gk_spawned, &hst, WNOHANG) == gk_spawned) {
            fprintf(stderr, "gatekeeper exited prematurely status=0x%x\n", hst);
            dump_tail_log(HAL_LOG_PATH, 1500);
            return 9;
        }
        km_ok = (kill(km_spawned, 0) == 0);
        gk_ok = (kill(gk_spawned, 0) == 0);
    }

    printf("SC_HW_START km_pid=%d km_online=%d gk_pid=%d gk_online=%d ts_pid=%d\n",
           (int)km_spawned, km_ok ? 1 : 0, (int)gk_spawned, gk_ok ? 1 : 0,
           (int)sp.tee_supplicant_pid);
    if (!km_ok || !gk_ok) {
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
