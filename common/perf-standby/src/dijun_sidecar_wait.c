/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_wait.c - #00-C2 / #08.4 Event-Driven Sidecar & TEE/FP Pre-Host Barrier
 * Target: /vendor/bin/dijun_sidecar_wait (once: 1, secon: u:r:dijun_sidecar_init:s0)
 *
 * Modes:
 *   1) Default (post-fs-data): polls every 25ms until core .v1 UNIX sockets exist,
 *      brings up KeyMint/Gatekeeper (sc_hw_ctl start-hals, idempotent) and ultrasonic
 *      FP mfp-daemon (dijun_fp_mfp_ctl start), probes cam.v1, and atomically writes
 *      /dev/.dijun_sidecar.ready (0644, O_EXCL|O_NOFOLLOW, zero fchmod).
 *   2) --tee-only (fs, #08.4 fscrypt=1 pre-init_global_key barrier): waits ONLY for
 *      keymint.v1 & gatekeeper.v1 real UNIX sockets, invokes sc_hw_ctl start-hals
 *      synchronously (with bounded retry), and atomically writes /dev/.dijun_tee.ready
 *      (0644, O_EXCL|O_NOFOLLOW, zero fchmod) WITHOUT setting bootevent.dijun.sidecar.ready.
 *   3) --wait-rild (Mod10 RIL barrier): waits for .dijun_rild.ready regular file and
 *      atomically mirrors to /dev/.dijun_rild.ready (0644, O_EXCL|O_NOFOLLOW, zero fchmod).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *const k_tee_socks[] = {
    "keymint.v1",
    "gatekeeper.v1",
};

static const char *const k_fast_core_socks[] = {
    "audio.v1",
    "keymint.v1",
    "gatekeeper.v1",
    "fp.v1",
    "vpu.v1",
};

static const char *const k_core_socks[] = {
    "audio.v1",
    "sensor.v1",
    "keymint.v1",
    "gatekeeper.v1",
    "fp.v1",
    "vpu.v1",
    "ril.v1",
};

static void join_p(char *dst, size_t cap, const char *root, const char *rel)
{
    if (!root || !root[0] || strcmp(root, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 0 && root[rlen - 1] == '/') rlen--;
        snprintf(dst, cap, "%.*s%s", (int)rlen, root, rel);
    }
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static unsigned count_ready_tee_socks_strict(const char *sock_dir)
{
    unsigned ready = 0;
    const size_t cnt = sizeof(k_tee_socks) / sizeof(k_tee_socks[0]);
    for (size_t i = 0; i < cnt; i++) {
        char p[512];
        struct stat st;
        int n = snprintf(p, sizeof(p), "%s/%s", sock_dir, k_tee_socks[i]);
        if (n <= 0 || (size_t)n >= sizeof(p)) continue;
        /* Strictly lstat + S_ISSOCK so symlinks, FIFOs, and regular files are rejected. */
        if (lstat(p, &st) == 0 && S_ISSOCK(st.st_mode)) {
            ready++;
        }
    }
    return ready;
}

static int atomic_write_regfile_0644(const char *dst_path, const void *buf, size_t len)
{
    if (!dst_path || !dst_path[0] || (!buf && len > 0u)) return -EINVAL;

    struct stat dst_st;
    if (lstat(dst_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        fprintf(stderr,
                "[dijun_sidecar_wait] WARN refuse atomic write over non-regular target=%s mode=0%o\n",
                dst_path, (unsigned)(dst_st.st_mode & S_IFMT));
        return -EPERM;
    }

    static unsigned s_tmp_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_tmp_seq, 1u, __ATOMIC_RELAXED);
    char tmp_path[560];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u",
                      dst_path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -ENAMETOOLONG;

    struct stat tmp_st;
    if (lstat(tmp_path, &tmp_st) == 0) {
        if (!S_ISREG(tmp_st.st_mode)) return -EPERM;
        (void)unlink(tmp_path);
    }

    /* Achieve exact 0644 via umask + O_CREAT|O_EXCL|O_NOFOLLOW with zero fchmod calls. */
    mode_t old_um = umask(0022);
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int oerr = (dfd < 0) ? errno : 0;
    (void)umask(old_um);
    if (dfd < 0) return -oerr;

    int werr = 0;
    size_t off = 0u;
    const uint8_t *p = (const uint8_t *)buf;
    while (off < len) {
        ssize_t nw = write(dfd, p + off, len - off);
        if (nw < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (nw == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)nw;
    }
    if (close(dfd) != 0 && werr == 0) {
        werr = -errno;
    }
    if (werr != 0) {
        (void)unlink(tmp_path);
        return werr;
    }

    /* Re-verify destination was not swapped to symlink/FIFO before rename. */
    if (lstat(dst_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp_path);
        return -EPERM;
    }
    if (rename(tmp_path, dst_path) != 0) {
        int rerr = -errno;
        (void)unlink(tmp_path);
        return rerr;
    }
    return 0;
}

static unsigned count_ready_list(const char *sock_dir, const char *const *list, size_t cnt)
{
    unsigned ready = 0;
    for (size_t i = 0; i < cnt; i++) {
        char p[512];
        struct stat st;
        snprintf(p, sizeof(p), "%s/%s", sock_dir, list[i]);
        if (stat(p, &st) == 0 && (S_ISSOCK(st.st_mode) || S_ISREG(st.st_mode))) {
            ready++;
        }
    }
    return ready;
}

static unsigned count_ready_socks(const char *sock_dir)
{
    return count_ready_list(sock_dir, k_core_socks, sizeof(k_core_socks) / sizeof(k_core_socks[0]));
}

static int run_cmd_sync(char *const argv[])
{
    struct stat st;
    if (!argv || !argv[0] || stat(argv[0], &st) != 0 || (st.st_mode & 0111) == 0) {
        return -ENOENT;
    }
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &status, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0) return -errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void export_mfp_pid_once(const char *root)
{
    char proc_p[512];
    join_p(proc_p, sizeof(proc_p), root, "/proc");
    DIR *d = opendir(proc_p);
    if (!d) return;
    int found_pid = -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char cp[512], buf[64];
        if (snprintf(cp, sizeof(cp), "%s/%s/comm", proc_p, de->d_name) >= (int)sizeof(cp))
            continue;
        int fd = open(cp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if (strcmp(buf, "mfp-daemon") == 0) {
            found_pid = atoi(de->d_name);
            break;
        }
    }
    closedir(d);
    if (found_pid > 0) {
        char pid_p[512], txt[32];
        join_p(pid_p, sizeof(pid_p), root, "/data/vendor/dijun/mfp_daemon.pid");
        int len = snprintf(txt, sizeof(txt), "%d\n", found_pid);
        if (len > 0) {
            (void)atomic_write_regfile_0644(pid_p, txt, (size_t)len);
        }
    }
}

static bool unix_sock_is_listening(const char *path)
{
    if (!path || !path[0]) return false;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
    struct sockaddr_un addr;
    if (strlen(path) >= sizeof(addr.sun_path)) return false;
    int types[2] = { SOCK_SEQPACKET, SOCK_STREAM };
    for (int i = 0; i < 2; i++) {
        int s = socket(AF_UNIX, types[i] | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (s < 0) continue;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, path, strlen(path) + 1u);
        int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
        int e = (rc < 0) ? errno : 0;
        close(s);
        if (rc == 0 || e == EAGAIN || e == EINPROGRESS) return true;
        if (e != EPROTOTYPE) break;
    }
    return false;
}

static bool is_valid_rild_ready_regfile(const char *path)
{
    if (!path || !path[0]) return false;
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    return S_ISREG(st.st_mode) && st.st_size > 0;
}

static int atomic_mirror_rild_ready_file(const char *src_path, const char *dst_path)
{
    if (!src_path || !src_path[0] || !dst_path || !dst_path[0]) return -EINVAL;
    if (strcmp(src_path, dst_path) == 0) return 0;

    struct stat dst_st;
    if (lstat(dst_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        fprintf(stderr,
                "[dijun_sidecar_wait] WARN wait-rild refuse mirror over non-regular target=%s mode=0%o\n",
                dst_path, (unsigned)(dst_st.st_mode & S_IFMT));
        return -EPERM;
    }

    int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (sfd < 0) return -errno;
    struct stat src_st;
    if (fstat(sfd, &src_st) != 0 || !S_ISREG(src_st.st_mode) || src_st.st_size <= 0) {
        close(sfd);
        return -EINVAL;
    }
    char content[512];
    ssize_t nr = read(sfd, content, sizeof(content));
    close(sfd);
    if (nr <= 0) return -EIO;

    return atomic_write_regfile_0644(dst_path, content, (size_t)nr);
}

static int run_tee_only_mode(const char *root,
                             const char *ready_file_opt,
                             const char *sc_hw_ctl_opt,
                             bool sc_hw_ctl_explicit,
                             unsigned timeout_ms,
                             bool dry_run)
{
    char sock_dir[512];
    join_p(sock_dir, sizeof(sock_dir), root, "/dev/unix/socket/dijun");

    const char *eff_ready = (ready_file_opt && ready_file_opt[0])
                                ? ready_file_opt
                                : "/dev/.dijun_tee.ready";
    char rp[512];
    if (strcmp(root, "/") != 0 && eff_ready[0] == '/') {
        join_p(rp, sizeof(rp), root, eff_ready);
    } else {
        snprintf(rp, sizeof(rp), "%s", eff_ready);
    }

    const unsigned tee_target = (unsigned)(sizeof(k_tee_socks) / sizeof(k_tee_socks[0]));
    const uint64_t t0 = monotonic_ms();
    unsigned tee_got = 0u;
    unsigned waited = 0u;
    for (;;) {
        tee_got = count_ready_tee_socks_strict(sock_dir);
        uint64_t now = monotonic_ms();
        waited = (now >= t0) ? (unsigned)(now - t0) : waited;
        if (tee_got >= tee_target || waited >= timeout_ms) {
            break;
        }
        unsigned rem = timeout_ms - waited;
        unsigned step = (rem < 25u) ? rem : 25u;
        sleep_ms(step);
        waited += step;
    }

    int tee_rc = 0;
    const bool invoke_ctl = !dry_run && (strcmp(root, "/") == 0 || sc_hw_ctl_explicit);
    const char *ctl_path = (sc_hw_ctl_opt && sc_hw_ctl_opt[0])
                               ? sc_hw_ctl_opt
                               : "/vendor/bin/sc_hw_ctl";
    if (invoke_ctl) {
        if (tee_got < tee_target) {
            tee_rc = -ETIMEDOUT;
        } else {
            for (;;) {
                char *const sc_argv[] = { (char *)ctl_path, (char *)"start-hals", NULL };
                tee_rc = run_cmd_sync(sc_argv);
                uint64_t now = monotonic_ms();
                waited = (now >= t0) ? (unsigned)(now - t0) : waited;
                if (tee_rc == 0 || waited >= timeout_ms) {
                    break;
                }
                unsigned rem = timeout_ms - waited;
                unsigned step = (rem < 100u) ? rem : 100u;
                sleep_ms(step);
                waited += step;
            }
        }
    }

    uint64_t tend = monotonic_ms();
    if (tend >= t0) waited = (unsigned)(tend - t0);
    bool timed_out = (tee_got < tee_target) || (invoke_ctl && tee_rc != 0);

    char out[256];
    int n = snprintf(out, sizeof(out),
                     "tee_socks=%u/%u waited_ms=%u tee_rc=%d timed_out=%d\n",
                     tee_got, tee_target, waited, tee_rc, timed_out ? 1 : 0);
    int wrc = (n > 0) ? atomic_write_regfile_0644(rp, out, (size_t)n) : -EINVAL;
    if (wrc != 0) {
        fprintf(stderr,
                "[dijun_sidecar_wait] ERR tee-only failed writing ready=%s rc=%d\n",
                rp, wrc);
    }
    if (timed_out) {
        fprintf(stderr,
                "[dijun_sidecar_wait] WARN tee-only incomplete tee_socks=%u/%u waited_ms=%u tee_rc=%d\n",
                tee_got, tee_target, waited, tee_rc);
    }
    printf("DIJUN_TEE_WAIT_DONE tee_socks=%u/%u waited_ms=%u tee_rc=%d timed_out=%d write_rc=%d\n",
           tee_got, tee_target, waited, tee_rc, timed_out ? 1 : 0, wrc);
    /* Non-blocking on timeout (returns 0 so init wait does not stall boot),
     * but returns non-zero if ready-file write was rejected (e.g., symlink/FIFO attack). */
    return (wrc == 0) ? 0 : 1;
}

static int run_wait_rild_mode(const char *root, const char *ready_file_opt,
                              const char *mirror_file_opt, bool disable_mirror,
                              unsigned timeout_ms)
{
    char primary_p[512];
    char fallback_p[512];
    char mirror_p[512];
    primary_p[0] = '\0';
    fallback_p[0] = '\0';
    mirror_p[0] = '\0';

    if (ready_file_opt && ready_file_opt[0]) {
        if (strcmp(root, "/") != 0 && ready_file_opt[0] == '/') {
            join_p(primary_p, sizeof(primary_p), root, ready_file_opt);
        } else {
            snprintf(primary_p, sizeof(primary_p), "%s", ready_file_opt);
        }
    } else {
        join_p(primary_p, sizeof(primary_p), root, "/dev/unix/socket/dijun/.dijun_rild.ready");
        join_p(fallback_p, sizeof(fallback_p), root, "/dev/.dijun_rild.ready");
    }

    if (!disable_mirror) {
        if (mirror_file_opt && mirror_file_opt[0]) {
            if (strcmp(root, "/") != 0 && mirror_file_opt[0] == '/') {
                join_p(mirror_p, sizeof(mirror_p), root, mirror_file_opt);
            } else {
                snprintf(mirror_p, sizeof(mirror_p), "%s", mirror_file_opt);
            }
        } else if (!ready_file_opt || !ready_file_opt[0]) {
            join_p(mirror_p, sizeof(mirror_p), root, "/dev/.dijun_rild.ready");
        }
    }

    const unsigned poll_ms = 50u;
    unsigned waited = 0u;
    const char *matched = NULL;
    for (;;) {
        if (is_valid_rild_ready_regfile(primary_p)) {
            matched = primary_p;
            break;
        }
        if (fallback_p[0] && is_valid_rild_ready_regfile(fallback_p)) {
            matched = fallback_p;
            break;
        }
        if (waited >= timeout_ms) {
            break;
        }
        unsigned step = (timeout_ms - waited < poll_ms) ? (timeout_ms - waited) : poll_ms;
        sleep_ms(step);
        waited += step;
    }

    if (matched) {
        int mrc = 0;
        if (mirror_p[0] && strcmp(matched, mirror_p) != 0) {
            mrc = atomic_mirror_rild_ready_file(matched, mirror_p);
        }
        printf("DIJUN_RILD_WAIT_DONE status=ready waited_ms=%u src=%s mirror_rc=%d\n",
               waited, matched, mrc);
        return 0;
    }

    fprintf(stderr,
            "[dijun_sidecar_wait] WARN wait-rild timeout waited_ms=%u timeout_ms=%u primary=%s fallback=%s\n",
            waited, timeout_ms, primary_p, fallback_p[0] ? fallback_p : "none");
    printf("DIJUN_RILD_WAIT_DONE status=timeout waited_ms=%u timeout_ms=%u\n", waited, timeout_ms);
    return 0;
}

static int dijun_sidecar_wait_main(int argc, char **argv)
{
    const char *root = "/";
    const char *ready_file = "/dev/.dijun_sidecar.ready";
    const char *ready_file_opt = NULL;
    const char *mirror_file_opt = NULL;
    const char *sc_hw_ctl_opt = "/vendor/bin/sc_hw_ctl";
    unsigned timeout_ms = 15000u;
    bool timeout_explicit = false;
    bool wait_rild = false;
    bool tee_only = false;
    bool sc_hw_ctl_explicit = false;
    bool disable_mirror = false;
    bool dry_run = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) root = argv[++i];
        else if (strncmp(argv[i], "--sysroot=", 10) == 0) root = argv[i] + 10;
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
            ready_file_opt = ready_file;
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            ready_file = argv[i] + 13;
            ready_file_opt = ready_file;
        } else if (strcmp(argv[i], "--mirror-file") == 0 && i + 1 < argc) {
            mirror_file_opt = argv[++i];
        } else if (strncmp(argv[i], "--mirror-file=", 14) == 0) {
            mirror_file_opt = argv[i] + 14;
        } else if (strcmp(argv[i], "--sc-hw-ctl") == 0 && i + 1 < argc) {
            sc_hw_ctl_opt = argv[++i];
            sc_hw_ctl_explicit = true;
        } else if (strncmp(argv[i], "--sc-hw-ctl=", 12) == 0) {
            sc_hw_ctl_opt = argv[i] + 12;
            sc_hw_ctl_explicit = true;
        } else if (strcmp(argv[i], "--no-mirror") == 0) {
            disable_mirror = true;
        } else if (strcmp(argv[i], "--wait-rild") == 0) {
            wait_rild = true;
        } else if (strcmp(argv[i], "--tee-only") == 0) {
            tee_only = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = (unsigned)strtoul(argv[++i], NULL, 10);
            timeout_explicit = true;
        } else if (strncmp(argv[i], "--timeout-ms=", 13) == 0) {
            timeout_ms = (unsigned)strtoul(argv[i] + 13, NULL, 10);
            timeout_explicit = true;
        } else if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
    }

    if (tee_only && wait_rild) {
        fprintf(stderr, "[dijun_sidecar_wait] ERR --tee-only and --wait-rild are mutually exclusive\n");
        return 2;
    }
    if (tee_only) {
        return run_tee_only_mode(root, ready_file_opt, sc_hw_ctl_opt, sc_hw_ctl_explicit,
                                 timeout_ms, dry_run);
    }
    if (wait_rild) {
        if (!timeout_explicit) timeout_ms = 30000u;
        return run_wait_rild_mode(root, ready_file_opt, mirror_file_opt, disable_mirror, timeout_ms);
    }

    char sock_dir[512];
    join_p(sock_dir, sizeof(sock_dir), root, "/dev/unix/socket/dijun");
    const unsigned fast_target = (unsigned)(sizeof(k_fast_core_socks) / sizeof(k_fast_core_socks[0]));
    const unsigned target = (unsigned)(sizeof(k_core_socks) / sizeof(k_core_socks[0]));
    unsigned waited = 0, fast_got = 0;
    while (waited <= timeout_ms) {
        fast_got = count_ready_list(sock_dir, k_fast_core_socks, fast_target);
        if (fast_got >= fast_target) break;
        if (waited == timeout_ms) break;
        sleep_ms(25);
        waited += 25;
    }

    int tee_rc = 0, mfp_rc = 0;
    const char *ctl_path = (sc_hw_ctl_opt && sc_hw_ctl_opt[0])
                               ? sc_hw_ctl_opt
                               : "/vendor/bin/sc_hw_ctl";
    if (!dry_run && strcmp(root, "/") == 0) {
        char *const sc_argv[] = { (char *)ctl_path, (char *)"start-hals", NULL };
        tee_rc = run_cmd_sync(sc_argv);

        struct stat dis_st;
        if (stat("/data/vendor/disable_w44_mfp_daemon", &dis_st) != 0) {
            char *const mfp_argv[] = { (char *)"/vendor/bin/dijun_fp_mfp_ctl", (char *)"start", NULL };
            mfp_rc = run_cmd_sync(mfp_argv);
            export_mfp_pid_once(root);
        }
        /* MOD07-W3: dijun_loc_el2_seed moved to param:bootevent.user.unlocked=true oneshot
         * service in init.dijun.connectivity.cfg (u:r:dijun_gnss_bridge:s0) to avoid early
         * boot WAL lock contention with distributeddata. */
    } else if (!dry_run) {
        export_mfp_pid_once(root);
    }

    /* Brief grace check for ril.v1 after TEE/FP HALs are already online */
    unsigned ril_grace = 0;
    unsigned got = count_ready_socks(sock_dir);
    while (!dry_run && got < target && ril_grace < 1500u) {
        sleep_ms(25);
        ril_grace += 25;
        got = count_ready_socks(sock_dir);
    }

    char cam_sock[512];
    snprintf(cam_sock, sizeof(cam_sock), "%s/cam.v1", sock_dir);
    bool cam_live = unix_sock_is_listening(cam_sock);

    char rp[512], out[256];
    if (strcmp(root, "/") != 0 && ready_file[0] == '/') {
        join_p(rp, sizeof(rp), root, ready_file);
    } else {
        snprintf(rp, sizeof(rp), "%s", ready_file);
    }
    int n = snprintf(out, sizeof(out),
                     "socks=%u/%u waited_ms=%u tee_rc=%d mfp_rc=%d cam_live=%d\n",
                     got, target, waited, tee_rc, mfp_rc, cam_live ? 1 : 0);
    if (n > 0) {
        (void)atomic_write_regfile_0644(rp, out, (size_t)n);
    }
    printf("DIJUN_SIDECAR_WAIT_DONE %s", out);
    return 0;
}

#ifndef DIJUN_SIDECAR_WAIT_UNIT_TEST
int main(int argc, char **argv)
{
    return dijun_sidecar_wait_main(argc, argv);
}
#endif
