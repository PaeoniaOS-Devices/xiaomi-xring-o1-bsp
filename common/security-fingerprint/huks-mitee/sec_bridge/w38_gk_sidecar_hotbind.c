/* SPDX-License-Identifier: Apache-2.0 */
/* Static Sidecar mount-namespace helper for S6-R2 dijun_sec_fp_bridge hot-bind & restore.
 * Runs from host PID1 namespace, enters dijun_sidecar_init mount namespace via setns(),
 * pre-creates 0666 diagnostic logs, binds staged binary over /vendor/bin/dijun_sec_fp_bridge
 * (or unmounts with MNT_DETACH fallback on restore), and restarts dijun_sec_fp_bridge
 * with native --state-dir=/data/vendor/sec_bridge argv forwarding.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "w38_gk_sidecar_hotbind.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define STAGE_IN_SIDECAR      "/data/vendor/.hb_stage_w43_dijun_sec_fp_bridge"
#define STAGE_FP_IN_SIDECAR   "/data/vendor/.hb_stage_w43_dijun_fp_sidecar_bridge"
#define LEGACY_FP_STAGE_W38R4 "/data/vendor/.hb_stage_w38r4_dijun_fp_sidecar_bridge"
#define LEGACY_STAGE_W38R4    "/data/vendor/.hb_stage_w38r4_dijun_sec_fp_bridge"
#define TARGET_FP_IN_SIDECAR  "/vendor/bin/dijun_fp_sidecar_bridge"
#define LEGACY_STAGE_W38R2    "/data/vendor/.hb_stage_w38r2_dijun_sec_fp_bridge"
#define LEGACY_STAGE_W38      "/data/vendor/.hb_stage_w38_dijun_sec_fp_bridge"
#define TARGET_IN_SIDECAR     S6_BRIDGE_TARGET_PATH
#define DIAG_SEC_SUB_LOG      "/data/vendor/sec_bridge/sec_bridge_diag.log"
#define DIAG_FP_SUB_LOG       "/data/vendor/sec_bridge/fp_sidecar_diag.log"
#define DIAG_SEC_TOP_LOG      "/data/vendor/sec_bridge_diag.log"
#define KM_SOCK_IN_SIDECAR    "/dev/unix/socket/dijun/keymint.v1"
#define GK_SOCK_IN_SIDECAR    "/dev/unix/socket/dijun/gatekeeper.v1"
#define FP_SOCK_IN_SIDECAR    "/dev/unix/socket/dijun/fp.v1"

static int is_valid_state_dir_path(const char *p)
{
    if (!p || p[0] != '/' || p[1] == '\0') {
        return 0;
    }
    if (strstr(p, "..") != NULL) {
        return 0;
    }
    for (const char *c = p; *c != '\0'; ++c) {
        unsigned char uc = (unsigned char)(*c);
        if (uc <= 0x20 || uc == 0x7f) {
            return 0;
        }
    }
    return 1;
}

int s6_build_bridge_exec_argv(const char *state_dir_opt,
                              char *argv_out[3],
                              char *arg_buf,
                              size_t arg_buf_cap)
{
    if (!argv_out || !arg_buf || arg_buf_cap < sizeof(S6_STATE_DIR_DEFAULT_ARG)) {
        return -1;
    }
    const char *src = S6_STATE_DIR_DEFAULT_ARG;
    const size_t pfx_len = sizeof(S6_STATE_DIR_ARG_PREFIX) - 1U;
    if (state_dir_opt && state_dir_opt[0] != '\0') {
        if (strncmp(state_dir_opt, S6_STATE_DIR_ARG_PREFIX, pfx_len) == 0) {
            const char *dir_part = state_dir_opt + pfx_len;
            if (!is_valid_state_dir_path(dir_part)) {
                return -1;
            }
            if (snprintf(arg_buf, arg_buf_cap, "%s", state_dir_opt) >= (int)arg_buf_cap) {
                return -1;
            }
        } else {
            if (!is_valid_state_dir_path(state_dir_opt)) {
                return -1;
            }
            if (snprintf(arg_buf, arg_buf_cap, "%s%s", S6_STATE_DIR_ARG_PREFIX, state_dir_opt) >= (int)arg_buf_cap) {
                return -1;
            }
        }
    } else {
        if (snprintf(arg_buf, arg_buf_cap, "%s", src) >= (int)arg_buf_cap) {
            return -1;
        }
    }
    argv_out[0] = (char *)TARGET_IN_SIDECAR;
    argv_out[1] = arg_buf;
    argv_out[2] = NULL;
    return 0;
}

#ifndef S6_HOTBIND_HOST_TEST

static int write_text_fd(int fd, const char *s)
{
    if (fd < 0 || !s) return -1;
    size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    return (w == (ssize_t)n) ? 0 : -1;
}

static void read_proc_secon(pid_t pid, char *out, size_t out_cap, const char *fallback)
{
    snprintf(out, out_cap, "%s", fallback);
    if (pid <= 1) return;
    char p[96];
    snprintf(p, sizeof(p), "/proc/%d/attr/current", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    while (n > 0 && (buf[n - 1] == '\0' || buf[n - 1] == '\n' || buf[n - 1] == ' ')) {
        n--;
    }
    buf[n] = '\0';
    if (strncmp(buf, "u:r:", 4) == 0) {
        snprintf(out, out_cap, "%s", buf);
    }
}

static int proc_cmdline_has_arg(pid_t pid, const char *needle)
{
    if (pid <= 1 || !needle) return 0;
    char p[96];
    snprintf(p, sizeof(p), "/proc/%d/cmdline", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    ssize_t off = 0;
    while (off < n) {
        const char *tok = buf + off;
        size_t tlen = strnlen(tok, (size_t)(n - off));
        if (tlen > 0 && strcmp(tok, needle) == 0) {
            return 1;
        }
        off += (ssize_t)tlen + 1;
    }
    return 0;
}

static void ensure_diag_file_0666(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (fd >= 0) {
        close(fd);
        (void)chmod(path, 0666);
    }
}

static int is_path_mounted(const char *target_path)
{
    FILE *fp = fopen("/proc/self/mounts", "r");
    if (!fp) return -1;
    char needle[320];
    snprintf(needle, sizeof(needle), " %s ", target_path);
    char line[1024];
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

static int is_bridge_mounted(void)
{
    return is_path_mounted(TARGET_IN_SIDECAR);
}

static pid_t find_fp_bridge_pid_host(void)
{
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *ent;
    pid_t found = -1;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t pid = (pid_t)atoi(ent->d_name);
        if (pid <= 1) continue;
        char cpath[96];
        snprintf(cpath, sizeof(cpath), "/proc/%d/cmdline", (int)pid);
        int fd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char cmd[256];
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n <= 0) continue;
        cmd[n] = '\0';
        const char *base = strrchr(cmd, '/');
        base = base ? (base + 1) : cmd;
        if (strcmp(cmd, TARGET_FP_IN_SIDECAR) == 0 || strcmp(base, "dijun_fp_sidecar_bridge") == 0) {
            found = pid;
            break;
        }
    }
    closedir(d);
    return found;
}

static pid_t find_bridge_pid_host(void)
{
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *ent;
    pid_t found = -1;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t pid = (pid_t)atoi(ent->d_name);
        if (pid <= 1) continue;
        char cpath[96];
        snprintf(cpath, sizeof(cpath), "/proc/%d/cmdline", (int)pid);
        int fd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char cmd[256];
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n <= 0) continue;
        cmd[n] = '\0';
        const char *base = strrchr(cmd, '/');
        base = base ? (base + 1) : cmd;
        if (strcmp(cmd, TARGET_IN_SIDECAR) == 0 || strcmp(base, "dijun_sec_fp_bridge") == 0) {
            found = pid;
            break;
        }
    }
    closedir(d);
    return found;
}

static int wait_pid_gone(pid_t pid, int max_ms)
{
    if (pid <= 1) return 0;
    int waited = 0;
    while (waited < max_ms) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
        usleep(50000);
        waited += 50;
    }
    return (kill(pid, 0) != 0 && errno == ESRCH) ? 0 : -1;
}

static int stop_old_bridge(pid_t old_pid)
{
    if (old_pid <= 1) return 0;
    if (kill(old_pid, 0) != 0 && errno == ESRCH) return 0;
    (void)kill(old_pid, SIGTERM);
    if (wait_pid_gone(old_pid, 2500) == 0) return 0;
    (void)kill(old_pid, SIGKILL);
    return wait_pid_gone(old_pid, 1000);
}

static int enter_sidecar_mnt_ns(pid_t scp_pid)
{
    char nspath[128];
    snprintf(nspath, sizeof(nspath), "/proc/%d/ns/mnt", (int)scp_pid);
    int nsfd = open(nspath, O_RDONLY | O_CLOEXEC);
    if (nsfd < 0) {
        fprintf(stderr, "open %s failed errno=%d\n", nspath, errno);
        return -1;
    }
    if (setns(nsfd, CLONE_NEWNS) != 0) {
        fprintf(stderr, "setns(%s) failed errno=%d\n", nspath, errno);
        close(nsfd);
        return -1;
    }
    close(nsfd);
    if (chdir("/") != 0) {
        fprintf(stderr, "chdir(/) after setns failed errno=%d\n", errno);
        return -1;
    }
    return 0;
}

struct host_cg_fds {
    int frz_fd;
    int pids_fd;
    int cg2_fd;
};

static int pid_is_in_tee_cgroup(pid_t pid)
{
    if (pid <= 1) return 1; /* Default to dijun_sidecar_tee on the reference baseline */
    char p[96];
    snprintf(p, sizeof(p), "/proc/%d/cgroup", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 1;
    buf[n] = '\0';
    return strstr(buf, "dijun_sidecar_tee") != NULL ? 1 : 0;
}

static void open_host_cgroups(struct host_cg_fds *cg, pid_t old_pid)
{
    cg->frz_fd = open("/dev/frz/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    cg->pids_fd = open("/dev/pids/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    cg->cg2_fd = -1;
    if (pid_is_in_tee_cgroup(old_pid)) {
        cg->cg2_fd = open("/sys/fs/cgroup/dijun_sidecar_tee/cgroup.procs", O_WRONLY | O_CLOEXEC);
        if (cg->cg2_fd < 0) {
            cg->cg2_fd = open("/dev/cg2_bpf/dijun_sidecar_tee/cgroup.procs", O_WRONLY | O_CLOEXEC);
        }
    }
    if (cg->cg2_fd < 0) {
        cg->cg2_fd = open("/sys/fs/cgroup/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    }
    if (cg->cg2_fd < 0) {
        cg->cg2_fd = open("/dev/cg2_bpf/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    }
}

static void enroll_child_cgroups(const struct host_cg_fds *cg, pid_t cpid)
{
    char pbuf[32];
    snprintf(pbuf, sizeof(pbuf), "%d\n", (int)cpid);
    if (cg->frz_fd >= 0) (void)write_text_fd(cg->frz_fd, pbuf);
    if (cg->pids_fd >= 0) (void)write_text_fd(cg->pids_fd, pbuf);
    if (cg->cg2_fd >= 0) (void)write_text_fd(cg->cg2_fd, pbuf);
}

static void close_host_cgroups(struct host_cg_fds *cg)
{
    if (cg->frz_fd >= 0) { close(cg->frz_fd); cg->frz_fd = -1; }
    if (cg->pids_fd >= 0) { close(cg->pids_fd); cg->pids_fd = -1; }
    if (cg->cg2_fd >= 0) { close(cg->cg2_fd); cg->cg2_fd = -1; }
}

static int wait_sockets_ready(int max_tries)
{
    for (int i = 0; i < max_tries; ++i) {
        if (access(KM_SOCK_IN_SIDECAR, F_OK) == 0 &&
            access(GK_SOCK_IN_SIDECAR, F_OK) == 0) {
            (void)chmod(KM_SOCK_IN_SIDECAR, 0666);
            (void)chmod(GK_SOCK_IN_SIDECAR, 0666);
            if (access(FP_SOCK_IN_SIDECAR, F_OK) == 0) {
                (void)chmod(FP_SOCK_IN_SIDECAR, 0666);
            }
            return 0;
        }
        usleep(50000);
    }
    return -1;
}

static pid_t spawn_or_adopt_bridge(struct host_cg_fds *cg,
                                   pid_t old_pid,
                                   const char *secon_pref,
                                   const char *state_dir_opt)
{
    char state_arg_buf[256];
    char *argv_exec[3] = { NULL, NULL, NULL };
    if (s6_build_bridge_exec_argv(state_dir_opt, argv_exec, state_arg_buf, sizeof(state_arg_buf)) != 0) {
        fprintf(stderr, "ERROR: invalid --state-dir argument\n");
        return -1;
    }

    /* Wait briefly (1.5s) in case dijun_sidecar_init supervises auto-respawn
     * before falling back to deterministic manual fork+exec.
     */
    for (int i = 0; i < 30; ++i) {
        usleep(50000);
        pid_t sup_pid = find_bridge_pid_host();
        if (sup_pid > 1 && sup_pid != old_pid) {
            if (proc_cmdline_has_arg(sup_pid, state_arg_buf)) {
                (void)wait_sockets_ready(40);
                return sup_pid;
            }
            (void)stop_old_bridge(sup_pid);
            break;
        }
    }

    int sync_pipe[2] = {-1, -1};
    if (pipe2(sync_pipe, O_CLOEXEC) != 0) {
        fprintf(stderr, "pipe2 failed errno=%d\n", errno);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork failed errno=%d\n", errno);
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return -1;
    }

    if (pid == 0) {
        close(sync_pipe[1]);
        close_host_cgroups(cg);

        char go = 0;
        ssize_t rr = read(sync_pipe[0], &go, 1);
        close(sync_pipe[0]);
        if (rr != 1 || go != 'G') _exit(125);

        (void)setsid();
        static const gid_t gids[] = { 0, 1000, 1001, 1005, 1006, 1041, 6696, 3070, 3090, 3011, 3010 };
        (void)setgroups(sizeof(gids) / sizeof(gids[0]), gids);

        int afd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
        if (afd >= 0) {
            if (write(afd, secon_pref, strlen(secon_pref)) < 0) {
                const char *fb = "u:r:dijun_sidecar_bridge:s0";
                (void)write(afd, fb, strlen(fb));
            }
            close(afd);
        }

        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            (void)dup2(null_fd, STDIN_FILENO);
            (void)dup2(null_fd, STDOUT_FILENO);
            (void)dup2(null_fd, STDERR_FILENO);
            if (null_fd > 2) close(null_fd);
        }

        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(TARGET_IN_SIDECAR, argv_exec, envp);
        _exit(127);
    }

    close(sync_pipe[0]);
    enroll_child_cgroups(cg, pid);
    const char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -1;
    }
    close(sync_pipe[1]);

    for (int i = 0; i < 40; ++i) {
        usleep(50000);
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            fprintf(stderr, "new dijun_sec_fp_bridge exited prematurely st=0x%x\n", st);
            return -1;
        }
        if (access(KM_SOCK_IN_SIDECAR, F_OK) == 0 &&
            access(GK_SOCK_IN_SIDECAR, F_OK) == 0) {
            break;
        }
    }
    (void)wait_sockets_ready(10);
    return pid;
}

static pid_t spawn_or_adopt_fp_bridge(struct host_cg_fds *cg,
                                      pid_t old_fp,
                                      const char *secon_pref,
                                      const char *state_dir_opt)
{
    if (access(TARGET_FP_IN_SIDECAR, X_OK) != 0) {
        return -1;
    }

    const char *dir_val = "/data/vendor/sec_bridge";
    const size_t pfx_len = sizeof(S6_STATE_DIR_ARG_PREFIX) - 1U;
    if (state_dir_opt && state_dir_opt[0] != '\0') {
        if (strncmp(state_dir_opt, S6_STATE_DIR_ARG_PREFIX, pfx_len) == 0) {
            dir_val = state_dir_opt + pfx_len;
        } else {
            dir_val = state_dir_opt;
        }
    }
    if (!is_valid_state_dir_path(dir_val)) {
        dir_val = "/data/vendor/sec_bridge";
    }

    /* Check briefly (0.5s) in case supervisor respawned it */
    for (int i = 0; i < 10; ++i) {
        pid_t sup_fp = find_fp_bridge_pid_host();
        if (sup_fp > 1 && sup_fp != old_fp) {
            (void)chmod(FP_SOCK_IN_SIDECAR, 0666);
            return sup_fp;
        }
        usleep(50000);
    }

    /* Unlink stale fp.v1 from sec_fp_bridge so we can deterministically observe
     * dijun_fp_sidecar_bridge taking ownership of fp.v1 after bind(). */
    (void)unlink(FP_SOCK_IN_SIDECAR);

    int sync_pipe[2] = {-1, -1};
    if (pipe2(sync_pipe, O_CLOEXEC) != 0) {
        fprintf(stderr, "fp pipe2 failed errno=%d\n", errno);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fp fork failed errno=%d\n", errno);
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return -1;
    }

    if (pid == 0) {
        close(sync_pipe[1]);
        close_host_cgroups(cg);

        char go = 0;
        ssize_t rr = read(sync_pipe[0], &go, 1);
        close(sync_pipe[0]);
        if (rr != 1 || go != 'G') _exit(125);

        (void)setsid();
        static const gid_t gids[] = { 1000, 1001, 1005, 1006, 1041, 6696, 3070, 3090, 3011, 3010 };
        (void)setgroups(sizeof(gids) / sizeof(gids[0]), gids);
        (void)setgid(1000);

        int afd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
        if (afd >= 0) {
            if (write(afd, secon_pref, strlen(secon_pref)) < 0) {
                const char *fb = "u:r:dijun_sidecar_bridge:s0";
                (void)write(afd, fb, strlen(fb));
            }
            close(afd);
        }

        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            (void)dup2(null_fd, STDIN_FILENO);
            (void)dup2(null_fd, STDOUT_FILENO);
            (void)dup2(null_fd, STDERR_FILENO);
            if (null_fd > 2) close(null_fd);
        }

        char *const argv_fp[] = {
            (char *)TARGET_FP_IN_SIDECAR,
            (char *)"--state-dir",
            (char *)dir_val,
            NULL
        };
        char *const envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
            (char *)"MEMTAG_OPTIONS=off",
            NULL
        };
        execve(TARGET_FP_IN_SIDECAR, argv_fp, envp);
        _exit(127);
    }

    close(sync_pipe[0]);
    enroll_child_cgroups(cg, pid);
    const char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        close(sync_pipe[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -1;
    }
    close(sync_pipe[1]);

    for (int i = 0; i < 60; ++i) {
        usleep(50000);
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            fprintf(stderr, "new dijun_fp_sidecar_bridge exited prematurely st=0x%x\n", st);
            return -1;
        }
        if (access(FP_SOCK_IN_SIDECAR, F_OK) == 0) {
            (void)chmod(FP_SOCK_IN_SIDECAR, 0666);
            break;
        }
    }
    return pid;
}

static int cmd_status(pid_t scp_pid, pid_t br_pid, const char *state_dir_opt)
{
    char state_arg_buf[256];
    char *argv_exec[3] = { NULL, NULL, NULL };
    if (s6_build_bridge_exec_argv(state_dir_opt, argv_exec, state_arg_buf, sizeof(state_arg_buf)) != 0) {
        fprintf(stderr, "ERROR: invalid --state-dir argument\n");
        return 1;
    }

    int has_sd = (br_pid > 1) ? proc_cmdline_has_arg(br_pid, state_arg_buf) : 0;
    pid_t fp_pid = find_fp_bridge_pid_host();
    if (enter_sidecar_mnt_ns(scp_pid) != 0) return 2;
    int m = is_bridge_mounted();
    int fp_m = is_path_mounted(TARGET_FP_IN_SIDECAR);
    int gf_ok = (access("/odm/lib64/libgf_hal.so", R_OK) == 0) ? 1 : 0;
    int gx_ok = (access("/odm/lib64/hw/fingerprint.goodix_us.so", R_OK) == 0) ? 1 : 0;
    int ta_ok = (access("/odm/mitee/ta/a734ee00-d6a1-4244-aa507c99719e7b7f.ta", R_OK) == 0) ? 1 : 0;
    struct stat st;
    memset(&st, 0, sizeof(st));
    int sr = stat(TARGET_IN_SIDECAR, &st);
    struct stat st_fp;
    memset(&st_fp, 0, sizeof(st_fp));
    int sr_fp = stat(TARGET_FP_IN_SIDECAR, &st_fp);
    printf("SIDECAR_SEC_MOUNTED=%d SIDECAR_FP_MOUNTED=%d FP_PID=%d GF_HAL=%d GOODIX_HMI=%d FP_TA=%d STAT_RC=%d SIZE=%llu INO=%llu MODE=%o FP_STAT_RC=%d FP_SIZE=%llu FP_INO=%llu SIDECAR_BRIDGE_HAS_STATEDIR=%d STATE_DIR_ARG=%s\n",
           m, fp_m, (int)fp_pid, gf_ok, gx_ok, ta_ok, sr,
           (unsigned long long)st.st_size, (unsigned long long)st.st_ino,
           (unsigned int)(st.st_mode & 0777), sr_fp,
           (unsigned long long)st_fp.st_size, (unsigned long long)st_fp.st_ino,
           has_sd, state_arg_buf);
    if (br_pid > 0) {
        char mpath[128];
        snprintf(mpath, sizeof(mpath), "/proc/%d/maps", (int)br_pid);
        FILE *fp = fopen(mpath, "r");
        if (fp) {
            char line[512];
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strstr(line, "dijun_sec_fp_bridge") != NULL) {
                    printf("MAP_SEC: %s", line);
                }
            }
            fclose(fp);
        }
    }
    if (fp_pid > 0) {
        char mpath[128];
        snprintf(mpath, sizeof(mpath), "/proc/%d/maps", (int)fp_pid);
        FILE *fp = fopen(mpath, "r");
        if (fp) {
            char line[512];
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strstr(line, "dijun_fp_sidecar_bridge") != NULL ||
                    strstr(line, "goodix") != NULL ||
                    strstr(line, "libgf_hal") != NULL) {
                    printf("MAP_FP: %s", line);
                }
            }
            fclose(fp);
        }
    }
    return (m >= 0 && sr == 0) ? 0 : 3;
}

static int cmd_apply(pid_t scp_pid, pid_t old_pid, const char *state_dir_opt)
{
    char state_arg_buf[256];
    char *argv_exec[3] = { NULL, NULL, NULL };
    if (s6_build_bridge_exec_argv(state_dir_opt, argv_exec, state_arg_buf, sizeof(state_arg_buf)) != 0) {
        fprintf(stderr, "ERROR: invalid --state-dir argument\n");
        return 1;
    }

    char secon[192];
    read_proc_secon(old_pid, secon, sizeof(secon), "u:r:dijun_sidecar_bridge:s0");

    pid_t old_fp = find_fp_bridge_pid_host();
    char fp_secon[192];
    read_proc_secon(old_fp, fp_secon, sizeof(fp_secon), "u:r:dijun_sidecar_fp:s0");

    struct host_cg_fds cg;
    open_host_cgroups(&cg, old_pid);

    if (enter_sidecar_mnt_ns(scp_pid) != 0) {
        close_host_cgroups(&cg);
        return 2;
    }

    ensure_diag_file_0666(DIAG_SEC_SUB_LOG);
    ensure_diag_file_0666(DIAG_FP_SUB_LOG);
    ensure_diag_file_0666(DIAG_SEC_TOP_LOG);

    int already = is_bridge_mounted();
    if (already < 0) {
        close_host_cgroups(&cg);
        return 3;
    }

    if (access(STAGE_IN_SIDECAR, X_OK) != 0) {
        fprintf(stderr, "ERROR: missing executable %s errno=%d\n", STAGE_IN_SIDECAR, errno);
        close_host_cgroups(&cg);
        return 5;
    }

    /* Mount staged binaries over /vendor/bin targets BEFORE stopping old PIDs */
    if (already == 1) {
        if (umount2(TARGET_IN_SIDECAR, 0) != 0 && umount2(TARGET_IN_SIDECAR, MNT_DETACH) != 0) {
            fprintf(stderr, "ERROR: failed detaching previous bind on %s errno=%d\n",
                    TARGET_IN_SIDECAR, errno);
            close_host_cgroups(&cg);
            return 4;
        }
    }

    if (mount(STAGE_IN_SIDECAR, TARGET_IN_SIDECAR, NULL, MS_BIND, NULL) != 0) {
        fprintf(stderr, "mount(MS_BIND) failed errno=%d\n", errno);
        close_host_cgroups(&cg);
        return 7;
    }
    (void)mount(NULL, TARGET_IN_SIDECAR, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);

    if (is_bridge_mounted() != 1) {
        fprintf(stderr, "ERROR: post-mount verification failed\n");
        (void)umount2(TARGET_IN_SIDECAR, MNT_DETACH);
        close_host_cgroups(&cg);
        return 8;
    }

    int fp_bound = 0;
    if (access(STAGE_FP_IN_SIDECAR, X_OK) == 0 && access(TARGET_FP_IN_SIDECAR, F_OK) == 0) {
        if (is_path_mounted(TARGET_FP_IN_SIDECAR) == 1) {
            if (umount2(TARGET_FP_IN_SIDECAR, 0) != 0) {
                (void)umount2(TARGET_FP_IN_SIDECAR, MNT_DETACH);
            }
        }
        if (mount(STAGE_FP_IN_SIDECAR, TARGET_FP_IN_SIDECAR, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, TARGET_FP_IN_SIDECAR, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            fp_bound = 1;
        }
    }

    if (stop_old_bridge(old_pid) != 0) {
        fprintf(stderr, "ERROR: failed stopping old dijun_sec_fp_bridge pid=%d\n", (int)old_pid);
        close_host_cgroups(&cg);
        return 6;
    }
    if (fp_bound && old_fp > 1) {
        (void)stop_old_bridge(old_fp);
    }

    pid_t new_pid = spawn_or_adopt_bridge(&cg, old_pid, secon, state_dir_opt);
    if (new_pid <= 0) {
        close_host_cgroups(&cg);
        fprintf(stderr, "ERROR: respawn dijun_sec_fp_bridge failed\n");
        return 9;
    }

    pid_t new_fp = -1;
    if (fp_bound) {
        new_fp = spawn_or_adopt_fp_bridge(&cg, old_fp, fp_secon, state_dir_opt);
        if (new_fp <= 0) {
            close_host_cgroups(&cg);
            fprintf(stderr, "ERROR: respawn dijun_fp_sidecar_bridge failed\n");
            return 10;
        }
        struct stat st_fp;
        memset(&st_fp, 0, sizeof(st_fp));
        (void)stat(TARGET_FP_IN_SIDECAR, &st_fp);
        printf("SIDECAR_FP_BIND_VERIFIED=1 old_fp_pid=%d new_fp_pid=%d FP_SIZE=%llu FP_INO=%llu FP_SECON=%s\n",
               (int)old_fp, (int)new_fp, (unsigned long long)st_fp.st_size,
               (unsigned long long)st_fp.st_ino, fp_secon);
    }
    close_host_cgroups(&cg);

    int has_sd = proc_cmdline_has_arg(new_pid, state_arg_buf);
    struct stat st;
    memset(&st, 0, sizeof(st));
    (void)stat(TARGET_IN_SIDECAR, &st);
    printf("SIDECAR_SEC_BIND_VERIFIED=1 SIZE=%llu INO=%llu SECON=%s STATE_DIR_ARG=%s HAS_STATEDIR=%d\n",
           (unsigned long long)st.st_size, (unsigned long long)st.st_ino, secon, state_arg_buf, has_sd);
    printf("SIDECAR_SEC_APPLY_PASS old_pid=%d new_pid=%d\n", (int)old_pid, (int)new_pid);
    return 0;
}

static int cmd_unmount(pid_t scp_pid, pid_t cur_pid, const char *state_dir_opt)
{
    char state_arg_buf[256];
    char *argv_exec[3] = { NULL, NULL, NULL };
    if (s6_build_bridge_exec_argv(state_dir_opt, argv_exec, state_arg_buf, sizeof(state_arg_buf)) != 0) {
        fprintf(stderr, "ERROR: invalid --state-dir argument\n");
        return 1;
    }

    char secon[192];
    read_proc_secon(cur_pid, secon, sizeof(secon), "u:r:dijun_sidecar_bridge:s0");

    pid_t cur_fp = find_fp_bridge_pid_host();
    char fp_secon[192];
    read_proc_secon(cur_fp, fp_secon, sizeof(fp_secon), "u:r:dijun_sidecar_fp:s0");

    struct host_cg_fds cg;
    open_host_cgroups(&cg, cur_pid);

    if (enter_sidecar_mnt_ns(scp_pid) != 0) {
        close_host_cgroups(&cg);
        return 2;
    }

    /* Unmount bind mounts BEFORE stopping processes so respawn executes stock binaries */
    const char *umode = "none";
    if (is_bridge_mounted() == 1) {
        if (umount2(TARGET_IN_SIDECAR, 0) == 0) {
            umode = "normal";
        } else if (umount2(TARGET_IN_SIDECAR, MNT_DETACH) == 0) {
            umode = "lazy";
        } else {
            fprintf(stderr, "umount2 failed errno=%d\n", errno);
            close_host_cgroups(&cg);
            return 7;
        }
    }
    int fp_was_mounted = (is_path_mounted(TARGET_FP_IN_SIDECAR) == 1) ? 1 : 0;
    const char *fp_umode = "none";
    if (fp_was_mounted) {
        if (umount2(TARGET_FP_IN_SIDECAR, 0) == 0) {
            fp_umode = "normal";
        } else if (umount2(TARGET_FP_IN_SIDECAR, MNT_DETACH) == 0) {
            fp_umode = "lazy";
        }
    }
    (void)unlink(STAGE_IN_SIDECAR);
    (void)unlink(STAGE_FP_IN_SIDECAR);
    (void)unlink(LEGACY_STAGE_W38R4);
    (void)unlink(LEGACY_FP_STAGE_W38R4);
    (void)unlink(LEGACY_STAGE_W38R2);
    (void)unlink(LEGACY_STAGE_W38);

    if (stop_old_bridge(cur_pid) != 0) {
        fprintf(stderr, "WARN: stop cur_pid=%d incomplete\n", (int)cur_pid);
    }
    if (cur_fp > 1) {
        (void)stop_old_bridge(cur_fp);
    }

    pid_t new_pid = spawn_or_adopt_bridge(&cg, cur_pid, secon, state_dir_opt);
    if (new_pid <= 0) {
        close_host_cgroups(&cg);
        fprintf(stderr, "ERROR: failed restoring original dijun_sec_fp_bridge\n");
        return 9;
    }
    pid_t new_fp = -1;
    if (access(TARGET_FP_IN_SIDECAR, X_OK) == 0) {
        new_fp = spawn_or_adopt_fp_bridge(&cg, cur_fp, fp_secon, state_dir_opt);
    }
    close_host_cgroups(&cg);

    int has_sd = proc_cmdline_has_arg(new_pid, state_arg_buf);
    struct stat st;
    memset(&st, 0, sizeof(st));
    (void)stat(TARGET_IN_SIDECAR, &st);
    struct stat st_fp;
    memset(&st_fp, 0, sizeof(st_fp));
    (void)stat(TARGET_FP_IN_SIDECAR, &st_fp);
    printf("SIDECAR_SEC_UMOUNT_EXECUTED=1 mode=%s fp_mode=%s RESTORED_SIZE=%llu FP_RESTORED_SIZE=%llu STATE_DIR_ARG=%s HAS_STATEDIR=%d\n",
           umode, fp_umode, (unsigned long long)st.st_size, (unsigned long long)st_fp.st_size,
           state_arg_buf, has_sd);
    printf("SIDECAR_SEC_UNMOUNT_PASS old_pid=%d new_pid=%d old_fp=%d new_fp=%d\n",
           (int)cur_pid, (int)new_pid, (int)cur_fp, (int)new_fp);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <status|apply|unmount> <sidecar_init_pid> [bridge_pid] [--state-dir=/...]\n", argv[0]);
        return 1;
    }
    const char *cmd = argv[1];
    pid_t scp_pid = (pid_t)atoi(argv[2]);
    pid_t br_pid = -1;
    const char *state_dir_opt = S6_STATE_DIR_DEFAULT_ARG;

    for (int i = 3; i < argc; ++i) {
        if (strncmp(argv[i], S6_STATE_DIR_ARG_PREFIX, sizeof(S6_STATE_DIR_ARG_PREFIX) - 1U) == 0) {
            state_dir_opt = argv[i];
        } else if (br_pid < 0) {
            br_pid = (pid_t)atoi(argv[i]);
        }
    }

    if (scp_pid <= 1) {
        fprintf(stderr, "invalid sidecar_init_pid\n");
        return 1;
    }
    if (strcmp(cmd, "status") == 0) return cmd_status(scp_pid, br_pid, state_dir_opt);
    if (strcmp(cmd, "apply") == 0) return cmd_apply(scp_pid, br_pid, state_dir_opt);
    if (strcmp(cmd, "unmount") == 0) return cmd_unmount(scp_pid, br_pid, state_dir_opt);
    fprintf(stderr, "unknown cmd: %s\n", cmd);
    return 1;
}

#endif /* S6_HOTBIND_HOST_TEST */
