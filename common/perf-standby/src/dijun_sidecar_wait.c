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
 *   4) --wait-nfc (Fix-R3 NFC barrier): strictly waits for /dev/unix/socket/dijun/nfc.v1
 *      real listening UNIX socket + settle window, atomically writes /dev/.dijun_nfc.ready
 *      (0644, O_EXCL|O_NOFOLLOW, zero fchmod) before init starts nfc_service.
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

/* Progressive wait backoff (50 -> 100 -> 250 -> 500 ms) so cold-boot stays crisp
 * while eliminating 25-50ms tight polling storms on slow subsystems. */
static unsigned next_poll_backoff_ms(unsigned cur_ms)
{
    if (cur_ms < 100u) return 100u;
    if (cur_ms < 250u) return 250u;
    return 500u;
}

/* Crisp progressive wait backoff for --tee-only (25 -> 50 -> 100 -> 200 ms) so
 * keymint.v1 / gatekeeper.v1 readiness is observed within <50ms without tight spin. */
static unsigned next_tee_poll_backoff_ms(unsigned cur_ms)
{
    if (cur_ms < 50u) return 50u;
    if (cur_ms < 100u) return 100u;
    return 200u;
}

/* Strictly verify socket via lstat + S_ISSOCK + real non-blocking connect() probe.
 * Distinguishes fatal permission denial (EACCES/EPERM -> *out_fatal_err) from transient
 * cold-boot races (ENOENT/ECONNREFUSED) so --tee-only fails fast instead of blind-waiting. */
static bool probe_tee_sock_strict(const char *path, int *out_fatal_err)
{
    if (!path || !path[0]) return false;
    struct stat st;
    if (lstat(path, &st) != 0) {
        if ((errno == EACCES || errno == EPERM) && out_fatal_err && *out_fatal_err == 0) {
            *out_fatal_err = -errno;
        }
        return false;
    }
    /* Strictly reject symlinks, FIFOs, and regular files. */
    if (!S_ISSOCK(st.st_mode)) return false;

    struct sockaddr_un addr;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) {
        if (out_fatal_err && *out_fatal_err == 0) *out_fatal_err = -ENAMETOOLONG;
        return false;
    }
    const int types[2] = { SOCK_SEQPACKET, SOCK_STREAM };
    for (int i = 0; i < 2; i++) {
        int s = socket(AF_UNIX, types[i] | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (s < 0) continue;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, path, plen + 1u);
        int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
        int e = (rc < 0) ? errno : 0;
        close(s);
        if (rc == 0 || e == EAGAIN || e == EINPROGRESS) return true;
        if (e == EACCES || e == EPERM) {
            if (out_fatal_err && *out_fatal_err == 0) *out_fatal_err = -e;
            return false;
        }
        if (e != EPROTOTYPE) break;
    }
    return false;
}

static unsigned count_ready_tee_socks_strict(const char *sock_dir, int *out_fatal_err)
{
    unsigned ready = 0;
    const size_t cnt = sizeof(k_tee_socks) / sizeof(k_tee_socks[0]);
    for (size_t i = 0; i < cnt; i++) {
        char p[512];
        int n = snprintf(p, sizeof(p), "%s/%s", sock_dir, k_tee_socks[i]);
        if (n <= 0 || (size_t)n >= sizeof(p)) continue;
        if (probe_tee_sock_strict(p, out_fatal_err)) {
            ready++;
        }
    }
    return ready;
}

#define DIJUN_READY_SECON "u:object_r:dijun_sidecar_data_file:s0"

static bool should_label_sidecar_ready_file(const char *dst_path)
{
    if (!dst_path || !dst_path[0]) return false;
    const char *base = strrchr(dst_path, '/');
    base = base ? (base + 1) : dst_path;
    size_t blen = strlen(base);
    return (blen > 13u &&
            strncmp(base, ".dijun_", 7u) == 0 &&
            strcmp(base + blen - 6u, ".ready") == 0);
}

/* Best-effort /proc/thread-self/attr/fscreate setter so /dev/.dijun_*.ready files are
 * atomically born as u:object_r:dijun_sidecar_data_file:s0 (matching /dev/.dijun_kmod.ready)
 * so chipset_init wait /dev/.dijun_tee.ready succeeds without violating stock domain.te:220
 * neverallow on chipset_init -> dev_file:file. */
static void set_thread_fscreate_con(const char *con)
{
    const char *p = "/proc/thread-self/attr/fscreate";
#ifdef DIJUN_HOST_TEST_BUILD
    const char *test_p = getenv("DIJUN_TEST_FSCREATE_PATH");
    if (test_p && test_p[0]) {
        int tfd = open(test_p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (tfd >= 0) {
            const char *line = con ? con : "<CLEAR>";
            char rec[160];
            int rn = snprintf(rec, sizeof(rec), "%s\n", line);
            if (rn > 0 && (size_t)rn < sizeof(rec)) {
                (void)!write(tfd, rec, (size_t)rn);
            }
            close(tfd);
        }
        return;
    }
#endif
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        fd = open("/proc/self/attr/fscreate", O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) return;
    if (con && con[0]) {
        (void)!write(fd, con, strlen(con) + 1u);
    } else {
        (void)!write(fd, "", 0u);
    }
    close(fd);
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
    bool use_fscreate = should_label_sidecar_ready_file(dst_path);
    if (use_fscreate) {
        set_thread_fscreate_con(DIJUN_READY_SECON);
    }
    mode_t old_um = umask(0022);
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int oerr = (dfd < 0) ? errno : 0;
    (void)umask(old_um);
    if (use_fscreate) {
        set_thread_fscreate_con(NULL);
    }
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
        char p[560];
        struct stat st;
        int n = snprintf(p, sizeof(p), "%s/%s", sock_dir, list[i]);
        if (n > 0 && (size_t)n < sizeof(p) &&
            stat(p, &st) == 0 && (S_ISSOCK(st.st_mode) || S_ISREG(st.st_mode))) {
            ready++;
        }
    }
    return ready;
}

static unsigned count_ready_socks(const char *sock_dir)
{
    return count_ready_list(sock_dir, k_core_socks, sizeof(k_core_socks) / sizeof(k_core_socks[0]));
}

static void sanitize_diag_line(const char *raw, char *out, size_t cap)
{
    if (!out || cap == 0u) return;
    out[0] = '\0';
    if (!raw || !raw[0] || cap < 2u) return;
    size_t j = 0u;
    bool prev_sp = true;
    for (size_t i = 0u; raw[i] != '\0' && j + 1u < cap; i++) {
        unsigned char ch = (unsigned char)raw[i];
        if (ch == '\r' || ch == '\n') {
            if (j > 0u) break; /* Keep concise first non-empty diagnostic line */
            continue;
        }
        if (ch == ' ' || ch == '\t') {
            if (!prev_sp && j + 1u < cap) {
                out[j++] = ' ';
                prev_sp = true;
            }
            continue;
        }
        if (ch >= 0x20u && ch <= 0x7eu) {
            out[j++] = (char)ch;
            prev_sp = false;
        } else {
            if (!prev_sp && j + 1u < cap) {
                out[j++] = '_';
                prev_sp = false;
            }
        }
    }
    while (j > 0u && out[j - 1u] == ' ') j--;
    out[j] = '\0';
}

static int run_cmd_sync_capture(char *const argv[], char *diag_out, size_t diag_cap)
{
    if (diag_out && diag_cap > 0u) diag_out[0] = '\0';
    struct stat st;
    if (!argv || !argv[0] || stat(argv[0], &st) != 0 || (st.st_mode & 0111) == 0) {
        return -ENOENT;
    }
    int pfd[2] = { -1, -1 };
    bool use_pipe = (diag_out != NULL && diag_cap > 1u && pipe2(pfd, O_CLOEXEC) == 0);
    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        if (use_pipe) {
            close(pfd[0]);
            close(pfd[1]);
        }
        return e;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (!use_pipe) {
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
            }
            if (devnull > 2) close(devnull);
        }
        if (use_pipe) {
            close(pfd[0]);
            (void)dup2(pfd[1], STDOUT_FILENO);
            (void)dup2(pfd[1], STDERR_FILENO);
            if (pfd[1] > 2) close(pfd[1]);
        }
        execv(argv[0], argv);
        _exit(127);
    }

    if (use_pipe) {
        close(pfd[1]);
        char raw[512];
        size_t captured = 0u;
        char drain[256];
        for (;;) {
            ssize_t nr;
            if (captured + 1u < sizeof(raw)) {
                nr = read(pfd[0], raw + captured, sizeof(raw) - 1u - captured);
                if (nr > 0) captured += (size_t)nr;
            } else {
                nr = read(pfd[0], drain, sizeof(drain));
            }
            if (nr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (nr == 0) break;
        }
        close(pfd[0]);
        raw[captured] = '\0';
        sanitize_diag_line(raw, diag_out, diag_cap);
    }

    int status = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &status, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0) return -errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int run_cmd_sync(char *const argv[])
{
    return run_cmd_sync_capture(argv, NULL, 0u);
}

static bool mfp_pidfile_is_alive(const char *root, const char *pid_p)
{
    int pfd = open(pid_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) return false;
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || !S_ISREG(pst.st_mode)) {
        close(pfd);
        return false;
    }
    char pbuf[32];
    ssize_t pr = read(pfd, pbuf, sizeof(pbuf) - 1);
    close(pfd);
    if (pr <= 0) return false;
    pbuf[pr] = '\0';
    char *ep = NULL;
    long pid_l = strtol(pbuf, &ep, 10);
    if (ep == pbuf || pid_l <= 1L || pid_l > 4194304L) return false;
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
    if (*ep != '\0') return false;
    /* Verify directly via /proc/<pid>/comm (O_NOFOLLOW) without kill(pid, 0) to avoid
     * unauthorized cross-domain SELinux process { signull } AVCs. */
    char proc_p[512], cp[560], cbuf[64];
    join_p(proc_p, sizeof(proc_p), root, "/proc");
    if (snprintf(cp, sizeof(cp), "%s/%ld/comm", proc_p, pid_l) >= (int)sizeof(cp)) return false;
    int cfd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0) return false;
    ssize_t cr = read(cfd, cbuf, sizeof(cbuf) - 1);
    close(cfd);
    if (cr <= 0) return false;
    cbuf[cr] = '\0';
    while (cr > 0 && (cbuf[cr - 1] == '\n' || cbuf[cr - 1] == '\r')) cbuf[--cr] = '\0';
    return strcmp(cbuf, "mfp-daemon") == 0;
}

static int find_mfp_pid_in_sidecar_cgroups(const char *root, bool *any_cg_opened)
{
    static const char *const k_cg_files[] = {
        "/sys/fs/cgroup/dijun_sidecar/cgroup.procs",
        "/dev/cg2_bpf/dijun_sidecar/cgroup.procs",
        "/dev/frz/dijun_sidecar/cgroup.procs",
        "/dev/pids/dijun_sidecar/cgroup.procs",
    };
    char proc_p[512];
    join_p(proc_p, sizeof(proc_p), root, "/proc");
    pid_t self_pid = getpid();
    if (any_cg_opened) *any_cg_opened = false;

    for (size_t i = 0; i < sizeof(k_cg_files) / sizeof(k_cg_files[0]); i++) {
        char cg_p[512];
        join_p(cg_p, sizeof(cg_p), root, k_cg_files[i]);
        int fd = open(cg_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) continue;
        if (any_cg_opened) *any_cg_opened = true;
        FILE *fp = fdopen(fd, "r");
        if (!fp) {
            close(fd);
            continue;
        }
        char line[64];
        int found = -1;
        while (fgets(line, sizeof(line), fp) != NULL) {
            const char *p = line;
            while (*p != '\0' && (*p == ' ' || *p == '\t')) p++;
            if (!isdigit((unsigned char)*p)) continue;
            char *ep = NULL;
            long cand_l = strtol(p, &ep, 10);
            if (ep == p || cand_l <= 2L || cand_l > 4194304L || cand_l == (long)self_pid) continue;
            while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
            if (*ep != '\0') continue;
            char cp[560], cbuf[64];
            if (snprintf(cp, sizeof(cp), "%s/%ld/comm", proc_p, cand_l) >= (int)sizeof(cp)) {
                continue;
            }
            int cfd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (cfd < 0) continue;
            ssize_t cr = read(cfd, cbuf, sizeof(cbuf) - 1u);
            close(cfd);
            if (cr <= 0) continue;
            cbuf[cr] = '\0';
            while (cr > 0 && (cbuf[cr - 1] == '\n' || cbuf[cr - 1] == '\r')) cbuf[--cr] = '\0';
            if (strcmp(cbuf, "mfp-daemon") == 0) {
                found = (int)cand_l;
                break;
            }
        }
        fclose(fp);
        if (found > 0) return found;
    }
    return -1;
}

static void export_mfp_pid_once(const char *root)
{
    char pid_p[512];
    join_p(pid_p, sizeof(pid_p), root, "/data/vendor/dijun/mfp_daemon.pid");
    /* Fast path: reuse existing live mfp_daemon.pid to avoid any /proc scan */
    if (mfp_pidfile_is_alive(root, pid_p)) {
        return;
    }
    bool any_cg_opened = false;
    int found_pid = find_mfp_pid_in_sidecar_cgroups(root, &any_cg_opened);
    /* Only fall back to /proc scan in synthetic non-live test sysroots without cgroups.
     * On live "/", never scan global /proc to avoid cross-domain Enforcing AVCs. */
    if (found_pid <= 0 && !any_cg_opened && strcmp(root, "/") != 0) {
        char proc_p[512];
        join_p(proc_p, sizeof(proc_p), root, "/proc");
        DIR *d = opendir(proc_p);
        if (d) {
            pid_t self_pid = getpid();
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                char *dep = NULL;
                if (!isdigit((unsigned char)de->d_name[0])) continue;
                long cand_l = strtol(de->d_name, &dep, 10);
                if (dep == de->d_name || *dep != '\0' || cand_l <= 2L || cand_l > 4194304L) continue;
                int cand = (int)cand_l;
                if (cand == (int)self_pid) continue;
                char cp[560], buf[64];
                if (snprintf(cp, sizeof(cp), "%s/%s/comm", proc_p, de->d_name) >= (int)sizeof(cp))
                    continue;
                int fd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (fd < 0) continue;
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n <= 0) continue;
                buf[n] = '\0';
                while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
                if (strcmp(buf, "mfp-daemon") == 0) {
                    found_pid = cand;
                    break;
                }
            }
            closedir(d);
        }
    }
    if (found_pid > 0) {
        char txt[32];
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
    unsigned poll_ms = 25u;
    int fatal_err = 0;
    for (;;) {
        fatal_err = 0;
        tee_got = count_ready_tee_socks_strict(sock_dir, &fatal_err);
        uint64_t now = monotonic_ms();
        waited = (now >= t0) ? (unsigned)(now - t0) : waited;
        if (tee_got >= tee_target || fatal_err != 0 || waited >= timeout_ms) {
            break;
        }
        unsigned rem = timeout_ms - waited;
        unsigned step = (rem < poll_ms) ? rem : poll_ms;
        sleep_ms(step);
        waited += step;
        poll_ms = next_tee_poll_backoff_ms(poll_ms);
    }

    int tee_rc = fatal_err;
    char last_diag[192];
    last_diag[0] = '\0';
    const bool invoke_ctl = !dry_run && (strcmp(root, "/") == 0 || sc_hw_ctl_explicit);
    const char *ctl_path = (sc_hw_ctl_opt && sc_hw_ctl_opt[0])
                               ? sc_hw_ctl_opt
                               : "/vendor/bin/sc_hw_ctl";
    if (fatal_err == 0 && invoke_ctl) {
        if (tee_got < tee_target) {
            tee_rc = -ETIMEDOUT;
        } else {
            unsigned retry_ms = 50u;
            for (;;) {
                char *const sc_argv[] = { (char *)ctl_path, (char *)"start-hals", NULL };
                char attempt_diag[192];
                attempt_diag[0] = '\0';
                tee_rc = run_cmd_sync_capture(sc_argv, attempt_diag, sizeof(attempt_diag));
                if (tee_rc == 0) {
                    last_diag[0] = '\0';
                } else if (attempt_diag[0] != '\0') {
                    snprintf(last_diag, sizeof(last_diag), "%s", attempt_diag);
                }
                uint64_t now = monotonic_ms();
                waited = (now >= t0) ? (unsigned)(now - t0) : waited;
                if (tee_rc == 0 || tee_rc == -EACCES || tee_rc == -EPERM || waited >= timeout_ms) {
                    break;
                }
                unsigned rem = timeout_ms - waited;
                unsigned step = (rem < retry_ms) ? rem : retry_ms;
                sleep_ms(step);
                waited += step;
                retry_ms = next_tee_poll_backoff_ms(retry_ms);
            }
        }
    }

    uint64_t tend = monotonic_ms();
    if (tend >= t0) waited = (unsigned)(tend - t0);
    bool timed_out = (fatal_err != 0) || (tee_got < tee_target) || (invoke_ctl && tee_rc != 0);

    char out[512];
    int n;
    if (tee_rc != 0 && last_diag[0] != '\0') {
        n = snprintf(out, sizeof(out),
                     "tee_socks=%u/%u waited_ms=%u tee_rc=%d timed_out=%d diag=%s\n",
                     tee_got, tee_target, waited, tee_rc, timed_out ? 1 : 0, last_diag);
    } else {
        n = snprintf(out, sizeof(out),
                     "tee_socks=%u/%u waited_ms=%u tee_rc=%d timed_out=%d\n",
                     tee_got, tee_target, waited, tee_rc, timed_out ? 1 : 0);
    }
    if (n >= (int)sizeof(out)) {
        n = (int)sizeof(out) - 1;
        out[n - 1] = '\n';
        out[n] = '\0';
    }
    int wrc = (n > 0) ? atomic_write_regfile_0644(rp, out, (size_t)n) : -EINVAL;
    if (n > 0) {
        /* Best-effort persistent diagnostic snapshot (0644, O_NOFOLLOW, zero fchmod,
         * dijun_sidecar_data_file ALLOW); never blocks boot if directory is absent. */
        char diag_p[512];
        join_p(diag_p, sizeof(diag_p), root, "/data/vendor/dijun/tee_wait_diag.log");
        (void)atomic_write_regfile_0644(diag_p, out, (size_t)n);
    }
    if (wrc != 0) {
        fprintf(stderr,
                "[dijun_sidecar_wait] ERR tee-only failed writing ready=%s rc=%d\n",
                rp, wrc);
    }
    if (timed_out) {
        fprintf(stderr,
                "[dijun_sidecar_wait] WARN tee-only incomplete tee_socks=%u/%u waited_ms=%u tee_rc=%d diag=%s\n",
                tee_got, tee_target, waited, tee_rc, last_diag[0] ? last_diag : "none");
    }
    printf("DIJUN_TEE_WAIT_DONE tee_socks=%u/%u waited_ms=%u tee_rc=%d timed_out=%d write_rc=%d\n",
           tee_got, tee_target, waited, tee_rc, timed_out ? 1 : 0, wrc);
    /* Non-blocking on transient timeout (returns 0 so init wait does not stall boot),
     * but returns non-zero on ready-file attack (wrc != 0) or fatal EACCES/EPERM denial. */
    if (wrc != 0 || fatal_err != 0) return 1;
    return 0;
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

    unsigned poll_ms = 100u;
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
        poll_ms = next_poll_backoff_ms(poll_ms);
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

static bool unix_sock_is_listening_strict(const char *path)
{
    if (!path || !path[0]) return false;
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
    return unix_sock_is_listening(path);
}

static int run_wait_nfc_mode(const char *root, const char *ready_file_opt,
                             unsigned timeout_ms, unsigned settle_ms)
{
    char nfc_sock[512];
    join_p(nfc_sock, sizeof(nfc_sock), root, "/dev/unix/socket/dijun/nfc.v1");

    const char *eff_ready = (ready_file_opt && ready_file_opt[0])
                                ? ready_file_opt
                                : "/dev/.dijun_nfc.ready";
    char rp[512];
    if (strcmp(root, "/") != 0 && eff_ready[0] == '/') {
        join_p(rp, sizeof(rp), root, eff_ready);
    } else {
        snprintf(rp, sizeof(rp), "%s", eff_ready);
    }

    unsigned poll_ms = 100u;
    const uint64_t t0 = monotonic_ms();
    unsigned waited = 0u;
    bool sock_ready = false;
    for (;;) {
        if (unix_sock_is_listening_strict(nfc_sock)) {
            sock_ready = true;
            break;
        }
        uint64_t now = monotonic_ms();
        waited = (now >= t0) ? (unsigned)(now - t0) : waited;
        if (waited >= timeout_ms) {
            break;
        }
        unsigned rem = timeout_ms - waited;
        unsigned step = (rem < poll_ms) ? rem : poll_ms;
        sleep_ms(step);
        waited += step;
        poll_ms = next_poll_backoff_ms(poll_ms);
    }

    if (sock_ready && settle_ms > 0u) {
        /* Allow nfc_host HDF INfcInterface registration to settle before nfc_service binds. */
        sleep_ms(settle_ms);
    }

    uint64_t tend = monotonic_ms();
    if (tend >= t0) waited = (unsigned)(tend - t0);

    char out[256];
    int n = snprintf(out, sizeof(out),
                     "nfc_sock=%d waited_ms=%u settle_ms=%u timed_out=%d\n",
                     sock_ready ? 1 : 0, waited, sock_ready ? settle_ms : 0u,
                     sock_ready ? 0 : 1);
    int wrc = (n > 0) ? atomic_write_regfile_0644(rp, out, (size_t)n) : -EINVAL;
    if (wrc != 0) {
        fprintf(stderr,
                "[dijun_sidecar_wait] ERR wait-nfc failed writing ready=%s rc=%d\n",
                rp, wrc);
    }
    if (!sock_ready) {
        fprintf(stderr,
                "[dijun_sidecar_wait] WARN wait-nfc timeout waited_ms=%u timeout_ms=%u sock=%s\n",
                waited, timeout_ms, nfc_sock);
    }
    printf("DIJUN_NFC_WAIT_DONE status=%s waited_ms=%u settle_ms=%u write_rc=%d\n",
           sock_ready ? "ready" : "timeout", waited, sock_ready ? settle_ms : 0u, wrc);
    return (wrc == 0) ? 0 : 1;
}

#define DIJUN_TEE_WAIT_DEFAULT_TIMEOUT_MS 30000u
#define DIJUN_WAIT_TIMEOUT_MAX_MS         120000u

static bool parse_timeout_ms_arg(const char *s, unsigned *out_ms)
{
    if (!s || !s[0] || !out_ms) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (!isdigit((unsigned char)*s)) return false;
    errno = 0;
    char *ep = NULL;
    unsigned long v = strtoul(s, &ep, 10);
    if (errno == ERANGE || ep == s) return false;
    while (*ep == ' ' || *ep == '\t') ep++;
    if (*ep != '\0') return false;
    if (v > (unsigned long)DIJUN_WAIT_TIMEOUT_MAX_MS) {
        v = (unsigned long)DIJUN_WAIT_TIMEOUT_MAX_MS;
    }
    *out_ms = (unsigned)v;
    return true;
}

static int dijun_sidecar_wait_main(int argc, char **argv)
{
    const char *root = "/";
    const char *ready_file = "/dev/.dijun_sidecar.ready";
    const char *ready_file_opt = NULL;
    const char *mirror_file_opt = NULL;
    const char *sc_hw_ctl_opt = "/vendor/bin/sc_hw_ctl";
    unsigned timeout_ms = 15000u;
    unsigned settle_ms = 800u;
    bool timeout_explicit = false;
    bool wait_rild = false;
    bool wait_nfc = false;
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
        } else if (strcmp(argv[i], "--wait-nfc") == 0) {
            wait_nfc = true;
        } else if (strcmp(argv[i], "--tee-only") == 0) {
            tee_only = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            if (parse_timeout_ms_arg(argv[++i], &timeout_ms)) {
                timeout_explicit = true;
            }
        } else if (strncmp(argv[i], "--timeout-ms=", 13) == 0) {
            if (parse_timeout_ms_arg(argv[i] + 13, &timeout_ms)) {
                timeout_explicit = true;
            }
        } else if (strcmp(argv[i], "--settle-ms") == 0 && i + 1 < argc) {
            settle_ms = (unsigned)strtoul(argv[++i], NULL, 10);
            if (settle_ms > 5000u) settle_ms = 5000u;
        } else if (strncmp(argv[i], "--settle-ms=", 12) == 0) {
            settle_ms = (unsigned)strtoul(argv[i] + 12, NULL, 10);
            if (settle_ms > 5000u) settle_ms = 5000u;
        } else if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
    }

    int mode_cnt = (tee_only ? 1 : 0) + (wait_rild ? 1 : 0) + (wait_nfc ? 1 : 0);
    if (mode_cnt > 1) {
        fprintf(stderr, "[dijun_sidecar_wait] ERR --tee-only, --wait-rild, and --wait-nfc are mutually exclusive\n");
        return 2;
    }
    if (tee_only) {
        if (!timeout_explicit) timeout_ms = DIJUN_TEE_WAIT_DEFAULT_TIMEOUT_MS;
        return run_tee_only_mode(root, ready_file_opt, sc_hw_ctl_opt, sc_hw_ctl_explicit,
                                 timeout_ms, dry_run);
    }
    if (wait_rild) {
        if (!timeout_explicit) timeout_ms = 30000u;
        return run_wait_rild_mode(root, ready_file_opt, mirror_file_opt, disable_mirror, timeout_ms);
    }
    if (wait_nfc) {
        if (!timeout_explicit) timeout_ms = 15000u;
        return run_wait_nfc_mode(root, ready_file_opt, timeout_ms, settle_ms);
    }

    char sock_dir[512];
    join_p(sock_dir, sizeof(sock_dir), root, "/dev/unix/socket/dijun");
    const unsigned fast_target = (unsigned)(sizeof(k_fast_core_socks) / sizeof(k_fast_core_socks[0]));
    const unsigned target = (unsigned)(sizeof(k_core_socks) / sizeof(k_core_socks[0]));
    unsigned waited = 0, fast_got = 0;
    unsigned fast_poll_ms = 50u;
    for (;;) {
        fast_got = count_ready_list(sock_dir, k_fast_core_socks, fast_target);
        if (fast_got >= fast_target || waited >= timeout_ms) break;
        unsigned rem = timeout_ms - waited;
        unsigned step = (rem < fast_poll_ms) ? rem : fast_poll_ms;
        sleep_ms(step);
        waited += step;
        fast_poll_ms = next_poll_backoff_ms(fast_poll_ms);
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
    unsigned ril_poll_ms = 100u;
    unsigned got = count_ready_socks(sock_dir);
    while (!dry_run && got < target && ril_grace < 1500u) {
        unsigned rem = 1500u - ril_grace;
        unsigned step = (rem < ril_poll_ms) ? rem : ril_poll_ms;
        sleep_ms(step);
        ril_grace += step;
        ril_poll_ms = next_poll_backoff_ms(ril_poll_ms);
        got = count_ready_socks(sock_dir);
    }

    char cam_sock[560];
    int cn = snprintf(cam_sock, sizeof(cam_sock), "%s/cam.v1", sock_dir);
    bool cam_live = (cn > 0 && (size_t)cn < sizeof(cam_sock)) && unix_sock_is_listening(cam_sock);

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
