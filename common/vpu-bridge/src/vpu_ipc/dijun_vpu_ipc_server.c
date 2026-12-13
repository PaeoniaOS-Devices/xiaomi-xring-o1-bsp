/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_ipc_server.c - Layer B Sidecar Bionic VPU V2 Daemon
 *                          (/vendor/bin/dijun_vpu_bridge)
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Architecture (SPEC §1, §4, §6):
 *   1. Strict separation from Layer A (`libdijun_vpu_hw_core`): handles ONLY
 *      Unix `SOCK_SEQPACKET` + `SCM_RIGHTS` IPC, `--watchdog` dual-process
 *      supervisor, async-signal-safe crash diagnostics, and session routing.
 *   2. Session-Affinity Worker Pool:
 *        - 4 VDEC workers (`[0..3]`) + 2 VENC workers (`[4..5]`), each with a
 *          1 MiB stack (`pthread_attr_setstacksize`) and thread-local
 *          `dijun_vpu_hw_thread_attach()` (`DmabufInit(1)`).
 *        - Every session is bound at creation to one worker; ALL lifecycle,
 *          pool, decode/encode, flush, drain, and abrupt-disconnect cleanup
 *          calls execute on that exact `pthread_self()`!
 *   3. 5-Lock Strict DAG (ZERO global `st->hw_mu`!):
 *        - L1 `srv->mu` (standalone short session-table lock)
 *        - Worker queue lock `w->q_mu` (standalone short queue lock)
 *        - L2 `sess->op_mu` -> L3 `{vdec_lifecycle_mu | venc_lifecycle_mu | sess->buf_mu}`
 *   4. Zero fd / zero IOVA leak on abrupt client `close(sock)` / crash.
 * ============================================================================ */

#define _GNU_SOURCE

#include "../vpu_hw_core/dijun_vpu_hw_core.h"
#include "dijun_vpu_wire_io.h"

#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>

#define MAX_VPU_SESSIONS        32u
#define DIJUN_VPU_DEC_WORKERS   4u
#define DIJUN_VPU_ENC_WORKERS   2u
#define DIJUN_VPU_TOTAL_WORKERS (DIJUN_VPU_DEC_WORKERS + DIJUN_VPU_ENC_WORKERS)
#define DIJUN_VPU_WORKER_STACK  (1024u * 1024u) /* 1 MiB stack per worker & client thread */

#define DIJUN_VPU_DIAG_LOG_PATH       "/data/vendor/vpu_bridge_diag.log"
#define DIJUN_VPU_DIAG_MIRROR_DIR     "/data/vendor/dijun"
#define DIJUN_VPU_DIAG_MIRROR_DEFAULT "/data/vendor/dijun/vpu_bridge_diag.log"
#define DIJUN_VPU_DIAG_PATH_CAP       192u
#define DIJUN_VPU_DIAG_MAX_SZ         (256u * 1024u)
#define DIJUN_VPU_WD_MAX_RETRY  16
#define DIJUN_VPU_WD_STABLE_MS  60000ULL

enum vpu_job_kind {
    VPU_JOB_CREATE_SESSION  = 1,
    VPU_JOB_DESTROY_SESSION = 2,
    VPU_JOB_PROCESS_FRAME   = 3,
    VPU_JOB_FLUSH_SESSION   = 4,
    VPU_JOB_DRAIN_EOS       = 5,
    VPU_JOB_REG_OUT_BUF     = 6,
    VPU_JOB_RETURN_OUT_BUF  = 7,
    VPU_JOB_UNREG_OUT_POOL  = 8,
};

struct vpu_work_job {
    struct vpu_work_job *next;
    enum vpu_job_kind    kind;
    pthread_mutex_t      done_mu;
    pthread_cond_t       done_cv;
    int                  done;
    int                  rc;

    struct dijun_vpu_hw_ctx     *hw;
    struct dijun_vpu_hw_session *sess;
    struct dijun_vpu_hw_session *out_sess;

    struct dijun_vpu_create_req_v2   create_req;
    struct dijun_vpu_create_resp_v2  create_resp;
    struct dijun_vpu_process_req_v2  proc_req;
    struct dijun_vpu_process_resp_v2 proc_resp;
    struct dijun_vpu_reg_buf_req     reg_req;
    uint32_t                         pool_gen;
    uint32_t                         buf_id;
    uint32_t                         port_mask;
    int                              fd0;
    int                              fd1;
    uint32_t                         rpu_copied;
    uint8_t                          rpu_buf[DIJUN_VPU_MAX_RPU_BYTES];
};

struct vpu_affinity_worker {
    struct dijun_vpu_server_state *srv;
    pthread_t            tid;
    pthread_mutex_t      q_mu;
    pthread_cond_t       q_cv;
    struct vpu_work_job *head;
    struct vpu_work_job *tail;
    int                  stop;
    int                  started;
    uint32_t             worker_idx;
};

struct vpu_ipc_session_slot {
    int                          in_use;
    int                          closing;
    uint32_t                     active_ops;
    uint32_t                     id;
    int                          owner_cfd;
    uint32_t                     worker_idx;
    uint32_t                     is_encoder;
    struct dijun_vpu_hw_session *hw_sess;
};

struct dijun_vpu_server_state {
    /* Level 1 standalone short session-table lock (ZERO global hw_mu!) */
    pthread_mutex_t             mu;
    pthread_cond_t              sess_cv;
    struct vpu_ipc_session_slot sessions[MAX_VPU_SESSIONS];
    uint32_t                    next_session_id;
    uint64_t                    next_buf_id;
    uint32_t                    rr_dec_worker;
    uint32_t                    rr_enc_worker;

    struct dijun_vpu_hw_ctx     hw;
    struct vpu_affinity_worker  workers[DIJUN_VPU_TOTAL_WORKERS];
};

static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;

/* R3.3-G4 + MOD04-DOUYIN: Thread-safe 256KB atomic .prev rotating diag writer with zero
 * umask(0) race, O_NOFOLLOW symlink guard, O_NONBLOCK + S_ISREG FIFO/device guard,
 * zero-TOCTOU same-inode dedup via fstat(skip_st), and zero ELF chmod/fchmod symbol
 * dependency (uses SYS_fchmod directly on open fd). Caller must hold g_diag_mu. */
static int vpu_diag_rotate_write_locked(const char *path, const char *msg, size_t len,
                                        const struct stat *skip_st, struct stat *out_st)
{
    if (!path || !path[0] || !msg || len == 0u) return -EINVAL;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0666);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (skip_st && st.st_dev == skip_st->st_dev && st.st_ino == skip_st->st_ino) {
        if (out_st) *out_st = st;
        close(fd);
        return 0;
    }
    if (st.st_size >= 0 && (uint64_t)st.st_size >= (uint64_t)DIJUN_VPU_DIAG_MAX_SZ) {
        close(fd);
        fd = -1;
        char prev_path[DIJUN_VPU_DIAG_PATH_CAP + 64u];
        int pn = snprintf(prev_path, sizeof(prev_path), "%s.prev", path);
        if (pn > 0 && (size_t)pn < sizeof(prev_path)) {
            (void)rename(path, prev_path);
        }
        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0666);
        if (fd < 0) return -errno;
        if (fstat(fd, &st) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
        if (!S_ISREG(st.st_mode)) {
            close(fd);
            return -EINVAL;
        }
        (void)syscall(SYS_fchmod, (long)fd, (long)0666);
    } else if ((st.st_mode & 0777) != 0666) {
        (void)syscall(SYS_fchmod, (long)fd, (long)0666);
    }
    size_t off = 0u;
    int wr_err = 0;
    while (off < len) {
        ssize_t wr = write(fd, msg + off, len - off);
        if (wr < 0) {
            if (errno == EINTR) continue;
            wr_err = -errno;
            break;
        }
        if (wr == 0) {
            wr_err = -EIO;
            break;
        }
        off += (size_t)wr;
    }
    if (wr_err == 0 && out_st) *out_st = st;
    close(fd);
    return wr_err;
}

__attribute__((unused))
static void vpu_diag_rotate_write_file(const char *path, const char *msg, size_t len)
{
    if (!path || !path[0] || !msg || len == 0u) return;
    pthread_mutex_lock(&g_diag_mu);
    (void)vpu_diag_rotate_write_locked(path, msg, len, NULL, NULL);
    pthread_mutex_unlock(&g_diag_mu);
}

/* MOD04-DOUYIN: Sidecar bind-mounts host /data/dijun-sidecar/data_vendor -> /data/vendor,
 * while /data/vendor/dijun is bind-mounted 1:1 across both namespaces. Tee diag lines to
 * primary (backward-compatible) and optional shared mirror so host tooling can always read
 * /data/vendor/dijun/vpu_bridge_diag.log without crossing mount-ns confusion. */
__attribute__((unused))
static int vpu_diag_tee_write_files(const char *primary, const char *mirror,
                                    const char *msg, size_t len)
{
    if (!msg || len == 0u) return -EINVAL;
    int rc_p = -ENOENT;
    int rc_m = -ENOENT;
    int has_p = (primary && primary[0]) ? 1 : 0;
    int has_m = (mirror && mirror[0] && (!has_p || strcmp(primary, mirror) != 0)) ? 1 : 0;
    if (!has_p && !has_m) return -ENOENT;
    struct stat pst;
    memset(&pst, 0, sizeof(pst));
    pthread_mutex_lock(&g_diag_mu);
    if (has_p) rc_p = vpu_diag_rotate_write_locked(primary, msg, len, NULL, &pst);
    if (has_m) rc_m = vpu_diag_rotate_write_locked(mirror, msg, len, (rc_p == 0) ? &pst : NULL, NULL);
    pthread_mutex_unlock(&g_diag_mu);
    if (rc_p == 0 || rc_m == 0) return 0;
    return has_p ? rc_p : rc_m;
}

__attribute__((unused))
static void vpu_diag_resolve_mirror_path(const char *primary,
                                         const char *explicit_mirror,
                                         int mirror_explicit,
                                         const char *probe_dir,
                                         const char *default_mirror,
                                         char *out_mirror,
                                         size_t out_cap)
{
    if (!out_mirror || out_cap == 0u) return;
    out_mirror[0] = '\0';
    if (mirror_explicit) {
        if (!explicit_mirror || !explicit_mirror[0] ||
            strcmp(explicit_mirror, "off") == 0 ||
            strcmp(explicit_mirror, "none") == 0) {
            return;
        }
        int n = snprintf(out_mirror, out_cap, "%s", explicit_mirror);
        if (n <= 0 || (size_t)n >= out_cap) {
            out_mirror[0] = '\0';
            return;
        }
    } else if (primary && strcmp(primary, DIJUN_VPU_DIAG_LOG_PATH) == 0 &&
               probe_dir && probe_dir[0] && default_mirror && default_mirror[0]) {
        struct stat st;
        if (stat(probe_dir, &st) == 0 && S_ISDIR(st.st_mode) &&
            access(probe_dir, W_OK | X_OK) == 0) {
            int n = snprintf(out_mirror, out_cap, "%s", default_mirror);
            if (n <= 0 || (size_t)n >= out_cap) {
                out_mirror[0] = '\0';
                return;
            }
        }
    }
    if (primary && out_mirror[0]) {
        if (strcmp(primary, out_mirror) == 0) {
            out_mirror[0] = '\0';
        } else {
            struct stat st_p, st_m;
            if (lstat(primary, &st_p) == 0 && lstat(out_mirror, &st_m) == 0 &&
                st_p.st_dev == st_m.st_dev && st_p.st_ino == st_m.st_ino) {
                out_mirror[0] = '\0';
            }
        }
    }
}

#ifdef DIJUN_VPU_BRIDGE_EMBED
static void vpu_diag_logf(const char *fmt, ...)
{
    (void)fmt;
}
static void vpu_diag_log_raw_str(const char *msg)
{
    (void)msg;
}
#else
__attribute__((used))
static const char g_dijun_vpu_bridge_build_tag[] = "dijun-vpu-bridge-w44-v2-20261127";
__attribute__((used, retain))
static const char g_dijun_vpu_bridge_r7_tag[] = "dijun-vpu-bridge-w44-v2-r7-20261127";
__attribute__((used, retain))
static const char g_dijun_vpu_bridge_w48_tag[] = "dijun-vpu-bridge-w48-p2-20261128";
__attribute__((used))
static const char g_dijun_vpu_bridge_compat_tag[] = "dijun-vpu-bridge-w43-20261126";

static volatile sig_atomic_t g_stop = 0;
static volatile pid_t g_sock_owner_pid = 0;
static int g_instance_lock_fd = -1;
static char g_instance_lock_path[192];
static pthread_once_t g_atfork_once = PTHREAD_ONCE_INIT;
static char g_diag_log_path[DIJUN_VPU_DIAG_PATH_CAP] = DIJUN_VPU_DIAG_LOG_PATH;
static char g_diag_mirror_path[DIJUN_VPU_DIAG_PATH_CAP] = "";
static char g_active_sock_path[160] = DIJUN_VPU_SOCKET_PATH;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t vpu_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int vpu_diag_write_one_signal_safe(const char *path, const char *msg, size_t len,
                                          const struct stat *skip_st, struct stat *out_st)
{
    if (!path || !path[0] || !msg || len == 0u) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0666);
    if (fd < 0) return -1;
    int ok = -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        if (skip_st && st.st_dev == skip_st->st_dev && st.st_ino == skip_st->st_ino) {
            ok = 0;
        } else if (st.st_size >= 0 && (uint64_t)st.st_size < (uint64_t)DIJUN_VPU_DIAG_MAX_SZ + 4096ULL) {
            ssize_t wr = write(fd, msg, len);
            if (wr >= 0) {
                if (out_st) *out_st = st;
                ok = 0;
            }
        }
    }
    close(fd);
    return ok;
}

static void vpu_diag_write_signal_safe(const char *msg, size_t len)
{
    if (!msg || len == 0u) return;
    struct stat pst;
    int p_ok = vpu_diag_write_one_signal_safe(g_diag_log_path, msg, len, NULL, &pst);
    if (g_diag_mirror_path[0]) {
        (void)vpu_diag_write_one_signal_safe(g_diag_mirror_path, msg, len,
                                             (p_ok == 0) ? &pst : NULL, NULL);
    }
}

static void vpu_diag_write_raw(const char *msg, size_t len)
{
    (void)vpu_diag_tee_write_files(g_diag_log_path, g_diag_mirror_path, msg, len);
}

static void vpu_diag_logf(const char *fmt, ...)
{
    char buf[1024];
    int pfx = snprintf(buf, sizeof(buf), "[%llu pid=%d] ",
                       (unsigned long long)vpu_monotonic_ms(), (int)getpid());
    if (pfx < 0 || (size_t)pfx >= sizeof(buf) - 2u) return;
    va_list ap;
    va_start(ap, fmt);
    int body = vsnprintf(buf + pfx, sizeof(buf) - (size_t)pfx - 1u, fmt, ap);
    va_end(ap);
    size_t total = (size_t)pfx + ((body > 0) ? (size_t)body : 0u);
    if (total >= sizeof(buf) - 1u) total = sizeof(buf) - 2u;
    if (total == 0u || buf[total - 1u] != '\n') buf[total++] = '\n';
    vpu_diag_write_raw(buf, total);
}

static void vpu_diag_log_raw_str(const char *msg)
{
    if (msg) vpu_diag_logf("%s", msg);
}

static size_t vpu_fmt_u64_dec(char *dst, uint64_t v)
{
    char tmp[24];
    size_t n = 0u;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u && n < sizeof(tmp));
    for (size_t i = 0u; i < n; i++) dst[i] = tmp[n - 1u - i];
    return n;
}

static size_t vpu_fmt_u64_hex(char *dst, uint64_t v)
{
    static const char hx[] = "0123456789abcdef";
    char tmp[16];
    size_t n = 0u;
    do {
        tmp[n++] = hx[v & 0xfu];
        v >>= 4;
    } while (v != 0u && n < sizeof(tmp));
    for (size_t i = 0u; i < n; i++) dst[i] = tmp[n - 1u - i];
    return n;
}

static void on_fatal_sig(int sig, siginfo_t *si, void *uc)
{
    char buf[240];
    size_t n = 0u;
    const char *p1 = "CRASH sig=";
    while (*p1) buf[n++] = *p1++;
    n += vpu_fmt_u64_dec(buf + n, (uint64_t)(sig > 0 ? sig : 0));
    const char *p2 = " pid=";
    while (*p2) buf[n++] = *p2++;
    n += vpu_fmt_u64_dec(buf + n, (uint64_t)(getpid() > 0 ? getpid() : 0));
    const char *p3 = " addr=0x";
    while (*p3) buf[n++] = *p3++;
    n += vpu_fmt_u64_hex(buf + n, si ? (uint64_t)(uintptr_t)si->si_addr : 0ULL);
#if defined(__aarch64__)
    if (uc) {
        const ucontext_t *uctx = (const ucontext_t *)uc;
        const char *ppc = " pc=0x";
        while (*ppc) buf[n++] = *ppc++;
        n += vpu_fmt_u64_hex(buf + n, (uint64_t)uctx->uc_mcontext.pc);
        const char *plr = " lr=0x";
        while (*plr) buf[n++] = *plr++;
        n += vpu_fmt_u64_hex(buf + n, (uint64_t)uctx->uc_mcontext.regs[30]);
    }
#else
    (void)uc;
#endif
    const char *p4 = " build=dijun-vpu-bridge-w44-v2-20261127\n";
    while (*p4 && n < sizeof(buf) - 1u) buf[n++] = *p4++;
    vpu_diag_write_signal_safe(buf, n);
    /* W44-HOTFIX #2: ONLY unlink socket if this exact process owns the bound listener! */
    pid_t self_pid = getpid();
    if (g_sock_owner_pid > 0 && self_pid == g_sock_owner_pid && g_active_sock_path[0]) {
        (void)unlink(g_active_sock_path);
    }
    (void)kill(self_pid, sig);
}

static void vpu_atfork_child_reset(void)
{
    pthread_mutex_init(&g_diag_mu, NULL);
    g_sock_owner_pid = 0;
    g_active_sock_path[0] = '\0';
    struct sigaction dsa;
    memset(&dsa, 0, sizeof(dsa));
    dsa.sa_handler = SIG_DFL;
    (void)sigaction(SIGSEGV, &dsa, NULL);
    (void)sigaction(SIGBUS,  &dsa, NULL);
    (void)sigaction(SIGILL,  &dsa, NULL);
    (void)sigaction(SIGFPE,  &dsa, NULL);
    (void)sigaction(SIGABRT, &dsa, NULL);
}

static void vpu_register_atfork_once(void)
{
    (void)pthread_atfork(NULL, NULL, vpu_atfork_child_reset);
}

/* W44-HOTFIX #3: Single-instance non-blocking flock(<sock_path>.lock) preventing
 * dijun_sidecar_init auto-respawn and manual --watchdog from racing on vpu.v1! */
static int acquire_instance_lock(const char *sock_path)
{
    if (!sock_path || !sock_path[0]) return -EINVAL;
    if (g_instance_lock_fd >= 0) return 0; /* Inherited from --watchdog supervisor */
    int n = snprintf(g_instance_lock_path, sizeof(g_instance_lock_path), "%s.lock", sock_path);
    if (n <= 0 || (size_t)n >= sizeof(g_instance_lock_path)) return -ENAMETOOLONG;

    mode_t prev_mask = umask(0);
    int fd = open(g_instance_lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0666);
    umask(prev_mask);
    if (fd < 0) {
        int e = errno;
        vpu_diag_logf("instance_lock_open_fail: path=%s errno=%d", g_instance_lock_path, e);
        return -e;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        vpu_diag_logf("instance_locked: lock=%s held (errno=%d), exiting cleanly without unlinking %s",
                      g_instance_lock_path, e, sock_path);
        return -EALREADY;
    }
    g_instance_lock_fd = fd;
    return 0;
}

static void release_instance_lock(int unlink_lock_file)
{
    if (g_instance_lock_fd >= 0) {
        if (unlink_lock_file && g_instance_lock_path[0]) {
            (void)unlink(g_instance_lock_path);
        }
        (void)flock(g_instance_lock_fd, LOCK_UN);
        close(g_instance_lock_fd);
        g_instance_lock_fd = -1;
    }
}

static void vpu_install_crash_handlers(void)
{
    struct sigaction fsa;
    memset(&fsa, 0, sizeof(fsa));
    fsa.sa_sigaction = on_fatal_sig;
    fsa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigaction(SIGSEGV, &fsa, NULL);
    sigaction(SIGBUS,  &fsa, NULL);
    sigaction(SIGILL,  &fsa, NULL);
    sigaction(SIGFPE,  &fsa, NULL);
    sigaction(SIGABRT, &fsa, NULL);
}
#endif

static void execute_worker_job(struct vpu_work_job *job)
{
    switch (job->kind) {
    case VPU_JOB_CREATE_SESSION:
        job->rc = dijun_vpu_hw_session_create(job->hw, &job->create_req,
                                              &job->out_sess, &job->create_resp);
        break;
    case VPU_JOB_DESTROY_SESSION:
        dijun_vpu_hw_session_destroy(job->hw, job->sess);
        job->rc = 0;
        break;
    case VPU_JOB_PROCESS_FRAME:
        job->rc = dijun_vpu_hw_process_frame(job->sess, &job->proc_req,
                                             job->fd0, job->fd1, &job->proc_resp);
        if (job->rc == 0 && job->proc_resp.rpu_len > 0u) {
            job->rpu_copied = dijun_vpu_hw_copy_last_rpu(job->sess, job->rpu_buf,
                                                         sizeof(job->rpu_buf));
            job->proc_resp.rpu_len = job->rpu_copied;
        }
        break;
    case VPU_JOB_FLUSH_SESSION:
        job->rc = dijun_vpu_hw_flush(job->sess, job->port_mask);
        break;
    case VPU_JOB_DRAIN_EOS:
        job->rc = dijun_vpu_hw_drain_eos_fd(job->sess, &job->proc_req,
                                            job->fd0, &job->proc_resp);
        if (job->rc == 0 && job->proc_resp.rpu_len > 0u) {
            job->rpu_copied = dijun_vpu_hw_copy_last_rpu(job->sess, job->rpu_buf,
                                                         sizeof(job->rpu_buf));
            job->proc_resp.rpu_len = job->rpu_copied;
        }
        break;
    case VPU_JOB_REG_OUT_BUF:
        job->rc = dijun_vpu_hw_reg_out_buf(job->sess, &job->reg_req, job->fd0);
        break;
    case VPU_JOB_RETURN_OUT_BUF:
        job->rc = dijun_vpu_hw_return_out_buf(job->sess, job->pool_gen, job->buf_id);
        break;
    case VPU_JOB_UNREG_OUT_POOL:
        job->rc = dijun_vpu_hw_unreg_out_pool(job->sess, job->pool_gen);
        break;
    }
}

static void *affinity_worker_main(void *arg)
{
    struct vpu_affinity_worker *w = (struct vpu_affinity_worker *)arg;
    int attached = dijun_vpu_hw_thread_attach(&w->srv->hw);

    for (;;) {
        pthread_mutex_lock(&w->q_mu);
        while (!w->stop && w->head == NULL) {
            pthread_cond_wait(&w->q_cv, &w->q_mu);
        }
        struct vpu_work_job *job = w->head;
        if (job) {
            w->head = job->next;
            if (!w->head) w->tail = NULL;
            job->next = NULL;
        } else if (w->stop) {
            pthread_mutex_unlock(&w->q_mu);
            break;
        }
        pthread_mutex_unlock(&w->q_mu);

        if (job) {
            execute_worker_job(job);
            pthread_mutex_lock(&job->done_mu);
            job->done = 1;
            pthread_cond_signal(&job->done_cv);
            pthread_mutex_unlock(&job->done_mu);
        }
    }

    if (attached) {
        dijun_vpu_hw_thread_detach(&w->srv->hw);
    }
    return NULL;
}

static int submit_job_sync(struct dijun_vpu_server_state *srv, uint32_t worker_idx,
                           struct vpu_work_job *job)
{
    if (!srv || worker_idx >= DIJUN_VPU_TOTAL_WORKERS || !job) return -EINVAL;
    struct vpu_affinity_worker *w = &srv->workers[worker_idx];
    if (!w->started) {
        execute_worker_job(job);
        return job->rc;
    }

    pthread_mutex_init(&job->done_mu, NULL);
    pthread_cond_init(&job->done_cv, NULL);
    job->done = 0;
    job->next = NULL;

    pthread_mutex_lock(&w->q_mu);
    if (w->tail) w->tail->next = job;
    else w->head = job;
    w->tail = job;
    pthread_cond_signal(&w->q_cv);
    pthread_mutex_unlock(&w->q_mu);

    pthread_mutex_lock(&job->done_mu);
    while (!job->done) {
        pthread_cond_wait(&job->done_cv, &job->done_mu);
    }
    pthread_mutex_unlock(&job->done_mu);

    pthread_cond_destroy(&job->done_cv);
    pthread_mutex_destroy(&job->done_mu);
    return job->rc;
}

static void vpu_server_init_ext(struct dijun_vpu_server_state *srv,
                                const struct dijun_vpu_sys_ops *sys_ops,
                                const struct dijun_vpu_hw_ops *hw_ops)
{
    memset(srv, 0, sizeof(*srv));
    pthread_mutex_init(&srv->mu, NULL);
    pthread_cond_init(&srv->sess_cv, NULL);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        srv->sessions[i].owner_cfd = -1;
    }
    srv->next_session_id = 1u;
    srv->next_buf_id = 1u;

#ifdef DIJUN_VPU_BRIDGE_EMBED
    int in_proc = 1;
#else
    int in_proc = (hw_ops != NULL) ? 1 : 0;
#endif
    (void)dijun_vpu_hw_ctx_init(&srv->hw, sys_ops, hw_ops, vpu_diag_log_raw_str, in_proc);

    for (uint32_t i = 0u; i < DIJUN_VPU_TOTAL_WORKERS; i++) {
        struct vpu_affinity_worker *w = &srv->workers[i];
        w->srv = srv;
        w->worker_idx = i;
        pthread_mutex_init(&w->q_mu, NULL);
        pthread_cond_init(&w->q_cv, NULL);

        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, DIJUN_VPU_WORKER_STACK);
        if (pthread_create(&w->tid, &attr, affinity_worker_main, w) == 0) {
            w->started = 1;
        }
        pthread_attr_destroy(&attr);
    }
}

__attribute__((unused))
static void vpu_server_init(struct dijun_vpu_server_state *srv,
                            const struct dijun_vpu_sys_ops *sys_ops)
{
    vpu_server_init_ext(srv, sys_ops, NULL);
}

static uint32_t vpu_reap_client_sessions(struct dijun_vpu_server_state *srv, int cfd)
{
    if (!srv) return 0u;
    uint32_t reaped = 0u;
    for (;;) {
        struct vpu_ipc_session_slot *target = NULL;
        struct dijun_vpu_hw_session *hw_sess = NULL;
        uint32_t widx = 0u;

        pthread_mutex_lock(&srv->mu);
        for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
            struct vpu_ipc_session_slot *sl = &srv->sessions[i];
            if (sl->in_use && !sl->closing && (cfd < 0 || sl->owner_cfd == cfd)) {
                sl->closing = 1;
                while (sl->active_ops > 0u) {
                    pthread_cond_wait(&srv->sess_cv, &srv->mu);
                }
                hw_sess = sl->hw_sess;
                sl->hw_sess = NULL;
                widx = sl->worker_idx;
                target = sl;
                break;
            }
        }
        pthread_mutex_unlock(&srv->mu);
        if (!target) break;

        if (hw_sess) {
            struct vpu_work_job job;
            memset(&job, 0, sizeof(job));
            job.kind = VPU_JOB_DESTROY_SESSION;
            job.hw = &srv->hw;
            job.sess = hw_sess;
            (void)submit_job_sync(srv, widx, &job);
        }

        pthread_mutex_lock(&srv->mu);
        target->owner_cfd = -1;
        target->id = 0u;
        target->closing = 0;
        target->in_use = 0;
        pthread_mutex_unlock(&srv->mu);
        reaped++;
    }
    return reaped;
}

static void vpu_server_destroy(struct dijun_vpu_server_state *srv)
{
    if (!srv) return;
    (void)vpu_reap_client_sessions(srv, -1);

    for (uint32_t i = 0u; i < DIJUN_VPU_TOTAL_WORKERS; i++) {
        struct vpu_affinity_worker *w = &srv->workers[i];
        if (w->started) {
            pthread_mutex_lock(&w->q_mu);
            w->stop = 1;
            pthread_cond_broadcast(&w->q_cv);
            pthread_mutex_unlock(&w->q_mu);
            pthread_join(w->tid, NULL);
            w->started = 0;
        }
        pthread_cond_destroy(&w->q_cv);
        pthread_mutex_destroy(&w->q_mu);
    }

    dijun_vpu_hw_ctx_destroy(&srv->hw);
    pthread_cond_destroy(&srv->sess_cv);
    pthread_mutex_destroy(&srv->mu);
}

static struct vpu_ipc_session_slot *acquire_session_slot(struct dijun_vpu_server_state *srv,
                                                         uint32_t sid,
                                                         struct dijun_vpu_hw_session **out_hw_sess,
                                                         uint32_t *out_widx)
{
    struct vpu_ipc_session_slot *found = NULL;
    pthread_mutex_lock(&srv->mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (sl->in_use && !sl->closing && sl->id == sid && sl->hw_sess != NULL) {
            sl->active_ops++;
            found = sl;
            if (out_hw_sess) *out_hw_sess = sl->hw_sess;
            if (out_widx) *out_widx = sl->worker_idx;
            break;
        }
    }
    pthread_mutex_unlock(&srv->mu);
    return found;
}

static void release_session_slot(struct dijun_vpu_server_state *srv,
                                 struct vpu_ipc_session_slot *sl)
{
    if (!srv || !sl) return;
    pthread_mutex_lock(&srv->mu);
    if (sl->active_ops > 0u) sl->active_ops--;
    if (sl->active_ops == 0u && sl->closing) {
        pthread_cond_broadcast(&srv->sess_cv);
    }
    pthread_mutex_unlock(&srv->mu);
}

static int handle_probe_or_caps(struct dijun_vpu_server_state *srv,
                                const struct dijun_vpu_hdr *req, int cfd)
{
    struct dijun_vpu_probe_resp_v2 caps;
    memset(&caps, 0, sizeof(caps));
    (void)dijun_vpu_hw_probe(&srv->hw, &caps);

    struct dijun_vpu_hdr rh;
    if (req->opcode == DIJUN_VPU_OP_QUERY_CAPS) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, sizeof(caps), 0);
        return dijun_vpu_send_msg(cfd, &rh, &caps, NULL, 0u);
    }
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(caps.base), 0);
    return dijun_vpu_send_msg(cfd, &rh, &caps.base, NULL, 0u);
}

static int handle_alloc_dmabuf(struct dijun_vpu_server_state *srv,
                               const struct dijun_vpu_hdr *req,
                               const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len != sizeof(struct dijun_vpu_alloc_req)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_alloc_req ar;
    memcpy(&ar, payload, sizeof(ar));

    int out_fd = -1;
    uint32_t heap_used = 0u;
    int rc = dijun_vpu_alloc_dmabuf_with_ops(&srv->hw.sys_ops, ar.size, &out_fd, &heap_used);
    if (rc != 0 || out_fd < 0) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, rc ? rc : -ENOMEM);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct dijun_vpu_alloc_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.size = (ar.size + 4095u) & ~4095u;
    resp.heap_used = heap_used;
    pthread_mutex_lock(&srv->mu);
    resp.handle_id = srv->next_buf_id++;
    pthread_mutex_unlock(&srv->mu);

    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 1u, sizeof(resp), 0);
    int send_rc = dijun_vpu_send_msg(cfd, &rh, &resp, &out_fd, 1u);
    close(out_fd);
    return send_rc;
}

static int handle_create_session(struct dijun_vpu_server_state *srv,
                                 const struct dijun_vpu_hdr *req,
                                 const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    int is_v2_req = 0;
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));

    if (req->payload_len == sizeof(struct dijun_vpu_create_req_v2)) {
        memcpy(&cr, payload, sizeof(cr));
        is_v2_req = 1;
    } else if (req->payload_len == sizeof(struct dijun_vpu_create_req)) {
        struct dijun_vpu_create_req v1;
        memcpy(&v1, payload, sizeof(v1));
        cr.codec_type = v1.codec_type;
        cr.is_encoder = v1.is_encoder;
        cr.width = v1.width;
        cr.height = v1.height;
        cr.bitrate = v1.bitrate;
        cr.fps = v1.fps;
        cr.color_format = v1.color_format;
        cr.profile = v1.profile;
        cr.bit_depth = dijun_vpu_fmt_is_p010(v1.color_format) ? 10u : 8u;
    } else {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    pthread_mutex_lock(&srv->mu);
    struct vpu_ipc_session_slot *slot = NULL;
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (!srv->sessions[i].in_use) {
            slot = &srv->sessions[i];
            break;
        }
    }
    if (!slot) {
        pthread_mutex_unlock(&srv->mu);
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOSPC);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    uint32_t sid = srv->next_session_id++;
    if (sid == 0u) sid = srv->next_session_id++;
    uint32_t widx = cr.is_encoder
                        ? (DIJUN_VPU_DEC_WORKERS + ((srv->rr_enc_worker++) % DIJUN_VPU_ENC_WORKERS))
                        : ((srv->rr_dec_worker++) % DIJUN_VPU_DEC_WORKERS);

    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->closing = 0;
    slot->active_ops = 1u;
    slot->id = sid;
    slot->owner_cfd = cfd;
    slot->worker_idx = widx;
    slot->is_encoder = cr.is_encoder ? 1u : 0u;
    pthread_mutex_unlock(&srv->mu);

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_CREATE_SESSION;
    job.hw = &srv->hw;
    job.create_req = cr;
    int rc = submit_job_sync(srv, widx, &job);

    if (rc != 0 || !job.out_sess) {
        pthread_mutex_lock(&srv->mu);
        slot->active_ops = 0u;
        slot->closing = 0;
        slot->owner_cfd = -1;
        slot->id = 0u;
        slot->in_use = 0;
        pthread_cond_broadcast(&srv->sess_cv);
        pthread_mutex_unlock(&srv->mu);
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, rc ? rc : -ENODEV);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    job.out_sess->session_id = sid;
    job.create_resp.session_id = sid;
    job.create_resp.affinity_worker = widx;

    pthread_mutex_lock(&srv->mu);
    slot->hw_sess = job.out_sess;
    pthread_mutex_unlock(&srv->mu);
    release_session_slot(srv, slot);

    vpu_diag_logf("create_session: sid=%u enc=%u codec=%u %ux%u hw=%u worker=%u flags=0x%x",
                  sid, slot->is_encoder, cr.codec_type, cr.width, cr.height,
                  job.create_resp.hw_session_active, widx, job.create_resp.active_flags);

    if (is_v2_req) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, sizeof(job.create_resp), 0);
        return dijun_vpu_send_msg(cfd, &rh, &job.create_resp, NULL, 0u);
    }
    struct dijun_vpu_create_resp v1_resp;
    v1_resp.session_id = job.create_resp.session_id;
    v1_resp.in_buf_size = job.create_resp.in_buf_size;
    v1_resp.out_buf_size = job.create_resp.out_buf_size;
    v1_resp.hw_session_active = job.create_resp.hw_session_active;
    v1_resp.stride = job.create_resp.stride;
    v1_resp.slice_height = job.create_resp.slice_height;
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(v1_resp), 0);
    return dijun_vpu_send_msg(cfd, &rh, &v1_resp, NULL, 0u);
}

static int handle_process_frame(struct dijun_vpu_server_state *srv,
                                const struct dijun_vpu_hdr *req,
                                const uint8_t *payload,
                                const int *fds, uint16_t nfds, int cfd)
{
    struct dijun_vpu_hdr rh;
    int is_v2_req = 0;
    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));

    if (req->payload_len == sizeof(struct dijun_vpu_process_req_v2)) {
        memcpy(&pr, payload, sizeof(pr));
        is_v2_req = 1;
    } else if (req->payload_len == sizeof(struct dijun_vpu_process_req)) {
        memcpy(&pr, payload, sizeof(struct dijun_vpu_process_req));
    } else {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    if (nfds > 2u || (!is_v2_req && nfds != 2u)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, pr.session_id, &hw_sess, &widx);
    if (!slot) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOENT);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_PROCESS_FRAME;
    job.hw = &srv->hw;
    job.sess = hw_sess;
    job.proc_req = pr;
    job.fd0 = (nfds >= 1u) ? fds[0] : -1;
    job.fd1 = (nfds >= 2u) ? fds[1] : -1;

    int rc = submit_job_sync(srv, widx, &job);
    release_session_slot(srv, slot);

    if (rc != 0) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, rc);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    if (is_v2_req) {
        uint8_t out_pl[sizeof(struct dijun_vpu_process_resp_v2) + DIJUN_VPU_MAX_RPU_BYTES];
        uint32_t rpu_n = job.rpu_copied;
        if (rpu_n > DIJUN_VPU_MAX_RPU_BYTES) rpu_n = DIJUN_VPU_MAX_RPU_BYTES;
        job.proc_resp.rpu_len = rpu_n;
        memcpy(out_pl, &job.proc_resp, sizeof(job.proc_resp));
        if (rpu_n > 0u) {
            memcpy(out_pl + sizeof(job.proc_resp), job.rpu_buf, rpu_n);
        }
        uint32_t plen = (uint32_t)sizeof(job.proc_resp) + rpu_n;
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, plen, 0);
        return dijun_vpu_send_msg(cfd, &rh, out_pl, NULL, 0u);
    }

    struct dijun_vpu_process_resp v1_resp;
    memcpy(&v1_resp, &job.proc_resp, sizeof(v1_resp));
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(v1_resp), 0);
    return dijun_vpu_send_msg(cfd, &rh, &v1_resp, NULL, 0u);
}

static int handle_flush_session(struct dijun_vpu_server_state *srv,
                                const struct dijun_vpu_hdr *req,
                                const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len != sizeof(struct dijun_vpu_flush_req)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_flush_req fr;
    memcpy(&fr, payload, sizeof(fr));

    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, fr.session_id, &hw_sess, &widx);
    uint32_t flushed = 0u;
    if (slot) {
        struct vpu_work_job job;
        memset(&job, 0, sizeof(job));
        job.kind = VPU_JOB_FLUSH_SESSION;
        job.hw = &srv->hw;
        job.sess = hw_sess;
        job.port_mask = fr.port_mask;
        (void)submit_job_sync(srv, widx, &job);
        release_session_slot(srv, slot);
        flushed = 1u;
    }

    struct dijun_vpu_flush_resp resp = { .flushed = flushed, .reserved = 0u };
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(resp), flushed ? 0 : -ENOENT);
    return dijun_vpu_send_msg(cfd, &rh, &resp, NULL, 0u);
}

static int handle_drain_eos(struct dijun_vpu_server_state *srv,
                            const struct dijun_vpu_hdr *req,
                            const uint8_t *payload,
                            const int *fds, uint16_t nfds, int cfd)
{
    struct dijun_vpu_hdr rh;
    int is_v2_req = 0;
    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));

    if (req->payload_len == sizeof(struct dijun_vpu_process_req_v2)) {
        memcpy(&pr, payload, sizeof(pr));
        is_v2_req = 1;
    } else if (req->payload_len == sizeof(struct dijun_vpu_process_req)) {
        memcpy(&pr, payload, sizeof(struct dijun_vpu_process_req));
    } else {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    if (nfds > 1u || (!is_v2_req && nfds != 1u)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, pr.session_id, &hw_sess, &widx);
    if (!slot) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOENT);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_DRAIN_EOS;
    job.hw = &srv->hw;
    job.sess = hw_sess;
    job.proc_req = pr;
    job.fd0 = (nfds == 1u) ? fds[0] : -1;

    int rc = submit_job_sync(srv, widx, &job);
    release_session_slot(srv, slot);

    if (rc != 0) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, rc);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    if (is_v2_req) {
        uint8_t out_pl[sizeof(struct dijun_vpu_process_resp_v2) + DIJUN_VPU_MAX_RPU_BYTES];
        uint32_t rpu_n = job.rpu_copied;
        if (rpu_n > DIJUN_VPU_MAX_RPU_BYTES) rpu_n = DIJUN_VPU_MAX_RPU_BYTES;
        job.proc_resp.rpu_len = rpu_n;
        memcpy(out_pl, &job.proc_resp, sizeof(job.proc_resp));
        if (rpu_n > 0u) {
            memcpy(out_pl + sizeof(job.proc_resp), job.rpu_buf, rpu_n);
        }
        uint32_t plen = (uint32_t)sizeof(job.proc_resp) + rpu_n;
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, plen, 0);
        return dijun_vpu_send_msg(cfd, &rh, out_pl, NULL, 0u);
    }

    struct dijun_vpu_process_resp v1_resp;
    memcpy(&v1_resp, &job.proc_resp, sizeof(v1_resp));
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(v1_resp), 0);
    return dijun_vpu_send_msg(cfd, &rh, &v1_resp, NULL, 0u);
}

static int handle_reg_out_buf(struct dijun_vpu_server_state *srv,
                              const struct dijun_vpu_hdr *req,
                              const uint8_t *payload,
                              const int *fds, uint16_t nfds, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len != sizeof(struct dijun_vpu_reg_buf_req) || nfds != 1u || fds[0] < 0) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_reg_buf_req rr;
    memcpy(&rr, payload, sizeof(rr));

    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, rr.session_id, &hw_sess, &widx);
    if (!slot) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOENT);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_REG_OUT_BUF;
    job.hw = &srv->hw;
    job.sess = hw_sess;
    job.reg_req = rr;
    job.fd0 = fds[0];
    int rc = submit_job_sync(srv, widx, &job);

    struct dijun_vpu_reg_buf_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        resp.registered = 1u;
        pthread_mutex_lock(&hw_sess->buf_mu);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            if (hw_sess->ext_out_pool[i].state != EXT_BUF_FREE &&
                hw_sess->ext_out_pool[i].pool_gen == rr.pool_gen &&
                hw_sess->ext_out_pool[i].buf_id == rr.buf_id) {
                resp.slot_index = i;
                resp.iova = hw_sess->ext_out_pool[i].iova;
                break;
            }
        }
        pthread_mutex_unlock(&hw_sess->buf_mu);
    } else if (rc != -EEXIST) {
        vpu_diag_logf("ipc reg_out_buf failed: sid=%u gen=%u bid=%u sz=%u sb=%u fmt=%u rc=%d",
                      rr.session_id, rr.pool_gen, rr.buf_id, rr.size,
                      rr.stride_bytes, rr.color_format, rc);
    }
    release_session_slot(srv, slot);

    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, (rc == 0) ? sizeof(resp) : 0u, rc);
    return dijun_vpu_send_msg(cfd, &rh, (rc == 0) ? &resp : NULL, NULL, 0u);
}

static int handle_return_out_buf(struct dijun_vpu_server_state *srv,
                                 const struct dijun_vpu_hdr *req,
                                 const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len != sizeof(struct dijun_vpu_return_buf_req)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_return_buf_req rr;
    memcpy(&rr, payload, sizeof(rr));

    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, rr.session_id, &hw_sess, &widx);
    if (!slot) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOENT);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_RETURN_OUT_BUF;
    job.hw = &srv->hw;
    job.sess = hw_sess;
    job.pool_gen = rr.pool_gen;
    job.buf_id = rr.buf_id;
    int rc = submit_job_sync(srv, widx, &job);
    release_session_slot(srv, slot);

    struct dijun_vpu_return_buf_resp resp = { .returned = (rc == 0) ? 1u : 0u, .reserved = 0u };
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, (rc == 0) ? sizeof(resp) : 0u, rc);
    return dijun_vpu_send_msg(cfd, &rh, (rc == 0) ? &resp : NULL, NULL, 0u);
}

static int handle_unreg_out_pool(struct dijun_vpu_server_state *srv,
                                 const struct dijun_vpu_hdr *req,
                                 const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len != sizeof(struct dijun_vpu_unreg_pool_req)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_unreg_pool_req ur;
    memcpy(&ur, payload, sizeof(ur));

    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, ur.session_id, &hw_sess, &widx);
    if (!slot) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOENT);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_UNREG_OUT_POOL;
    job.hw = &srv->hw;
    job.sess = hw_sess;
    job.pool_gen = ur.pool_gen;
    int rc = submit_job_sync(srv, widx, &job);

    struct dijun_vpu_unreg_pool_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (rc >= 0) {
        resp.unmapped_count = (uint32_t)rc;
        resp.active_pool_gen = hw_sess->active_pool_gen;
        rc = 0;
    }
    release_session_slot(srv, slot);

    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, (rc == 0) ? sizeof(resp) : 0u, rc);
    return dijun_vpu_send_msg(cfd, &rh, (rc == 0) ? &resp : NULL, NULL, 0u);
}

static int handle_destroy_session(struct dijun_vpu_server_state *srv,
                                  const struct dijun_vpu_hdr *req,
                                  const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len != sizeof(struct dijun_vpu_destroy_req)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_destroy_req dr;
    memcpy(&dr, payload, sizeof(dr));

    uint32_t destroyed = 0u;
    struct vpu_ipc_session_slot *target = NULL;
    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;

    pthread_mutex_lock(&srv->mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (sl->in_use && !sl->closing && sl->id == dr.session_id &&
            (sl->owner_cfd == cfd || cfd < 0)) {
            sl->closing = 1;
            while (sl->active_ops > 0u) {
                pthread_cond_wait(&srv->sess_cv, &srv->mu);
            }
            hw_sess = sl->hw_sess;
            sl->hw_sess = NULL;
            widx = sl->worker_idx;
            target = sl;
            break;
        }
    }
    pthread_mutex_unlock(&srv->mu);

    if (target) {
        if (hw_sess) {
            struct vpu_work_job job;
            memset(&job, 0, sizeof(job));
            job.kind = VPU_JOB_DESTROY_SESSION;
            job.hw = &srv->hw;
            job.sess = hw_sess;
            (void)submit_job_sync(srv, widx, &job);
        }
        pthread_mutex_lock(&srv->mu);
        target->owner_cfd = -1;
        target->id = 0u;
        target->closing = 0;
        target->in_use = 0;
        pthread_mutex_unlock(&srv->mu);
        destroyed = 1u;
    }

    struct dijun_vpu_destroy_resp resp = { .destroyed = destroyed, .reserved = 0u };
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(resp), destroyed ? 0 : -ENOENT);
    return dijun_vpu_send_msg(cfd, &rh, &resp, NULL, 0u);
}

static int vpu_dispatch_client_once(struct dijun_vpu_server_state *srv, int cfd)
{
    struct dijun_vpu_hdr req;
    uint8_t payload[DIJUN_VPU_MAX_PAYLOAD];
    int fds[DIJUN_VPU_MAX_FDS];
    for (size_t i = 0u; i < DIJUN_VPU_MAX_FDS; i++) fds[i] = -1;
    uint16_t nfds = 0u;

    int rc = dijun_vpu_recv_msg(cfd, &req, payload, sizeof(payload), fds, &nfds);
    if (rc != 0) return rc;

    int send_rc = 0;
    if (req.msg_type == DIJUN_VPU_MSG_PING_PONG) {
        struct dijun_vpu_hdr rh;
        dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_PING_PONG,
                               req.opcode, req.req_id, 0u, 0u, 0);
        send_rc = dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    } else if (req.msg_type == DIJUN_VPU_MSG_REQ) {
        switch (req.opcode) {
        case DIJUN_VPU_OP_PROBE:
        case DIJUN_VPU_OP_QUERY_CAPS:
            send_rc = handle_probe_or_caps(srv, &req, cfd);
            break;
        case DIJUN_VPU_OP_ALLOC_DMABUF:
            send_rc = handle_alloc_dmabuf(srv, &req, payload, cfd);
            break;
        case DIJUN_VPU_OP_CREATE_SESSION:
            send_rc = handle_create_session(srv, &req, payload, cfd);
            break;
        case DIJUN_VPU_OP_PROCESS_FRAME:
            send_rc = handle_process_frame(srv, &req, payload, fds, nfds, cfd);
            break;
        case DIJUN_VPU_OP_DESTROY_SESSION:
            send_rc = handle_destroy_session(srv, &req, payload, cfd);
            break;
        case DIJUN_VPU_OP_FLUSH_SESSION:
            send_rc = handle_flush_session(srv, &req, payload, cfd);
            break;
        case DIJUN_VPU_OP_DRAIN_EOS:
            send_rc = handle_drain_eos(srv, &req, payload, fds, nfds, cfd);
            break;
        case DIJUN_VPU_OP_REG_OUT_BUF:
            send_rc = handle_reg_out_buf(srv, &req, payload, fds, nfds, cfd);
            break;
        case DIJUN_VPU_OP_RETURN_OUT_BUF:
            send_rc = handle_return_out_buf(srv, &req, payload, cfd);
            break;
        case DIJUN_VPU_OP_UNREG_OUT_POOL:
            send_rc = handle_unreg_out_pool(srv, &req, payload, cfd);
            break;
        default: {
            struct dijun_vpu_hdr rh;
            dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP,
                                   req.opcode, req.req_id, 0u, 0u, -ENOSYS);
            send_rc = dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
            break;
        }
        }
    } else {
        struct dijun_vpu_hdr rh;
        dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP,
                               req.opcode, req.req_id, 0u, 0u, -EPROTO);
        send_rc = dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    for (uint16_t i = 0u; i < nfds; i++) {
        if (fds[i] >= 0) close(fds[i]);
    }
    return send_rc;
}

#ifndef DIJUN_VPU_BRIDGE_EMBED
static int check_peer_cred(int cfd)
{
    struct ucred uc;
    socklen_t len = sizeof(uc);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &uc, &len) != 0) return -1;
    if (uc.uid == 0 || uc.uid < 10000 || uc.gid == 1000) return 0;
    return -1;
}

struct vpu_client_ctx {
    struct dijun_vpu_server_state *srv;
    int cfd;
};

static void *client_thread(void *arg)
{
    struct vpu_client_ctx *ctx = (struct vpu_client_ctx *)arg;
    struct dijun_vpu_server_state *srv = ctx->srv;
    int cfd = ctx->cfd;
    free(ctx);

    while (!g_stop) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 200);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;
        if (vpu_dispatch_client_once(srv, cfd) != 0) break;
    }

    (void)vpu_reap_client_sessions(srv, cfd);
    close(cfd);
    return NULL;
}

static int listen_seqpacket(const char *sock_path)
{
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(sa.sun_path)) {
        close(lfd);
        return -1;
    }
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    unlink(sock_path);
    mode_t prev_mask = umask(0);
    int brc = bind(lfd, (const struct sockaddr *)&sa, sizeof(sa));
    umask(prev_mask);
    if (brc != 0 || listen(lfd, 16) != 0) {
        close(lfd);
        return -1;
    }
    return lfd;
}

static int vpu_bridge_worker_main(const char *sock_path)
{
    pthread_once(&g_atfork_once, vpu_register_atfork_once);
    g_sock_owner_pid = 0;

    int inherited_wd_lock = (g_instance_lock_fd >= 0) ? 1 : 0;
    if (acquire_instance_lock(sock_path) != 0) {
        /* Another active daemon holds <sock_path>.lock; exit cleanly WITHOUT unlinking sock_path! */
        return 0;
    }

    snprintf(g_active_sock_path, sizeof(g_active_sock_path), "%s", sock_path);
    vpu_install_crash_handlers();

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* W44-HOTFIX #2: Initialize server + HW probe + forked smoke BEFORE binding sock_path! */
    struct dijun_vpu_server_state srv;
    vpu_server_init(&srv, NULL);

    int lfd = listen_seqpacket(sock_path);
    if (lfd < 0) {
        vpu_diag_logf("worker_fail: listen_seqpacket(%s) errno=%d", sock_path, errno);
        vpu_server_destroy(&srv);
        if (!inherited_wd_lock) release_instance_lock(0);
        return 1;
    }
    g_sock_owner_pid = getpid();

    vpu_diag_logf("worker_ready: build=%s rev=w48-p2 sock=%s hw_vdec=%d hw_venc=%d workers=%u tag=%s w48=%s diag=%s mirror=%s",
                  g_dijun_vpu_bridge_build_tag, sock_path,
                  srv.hw.hw_vdec_usable, srv.hw.hw_venc_usable,
                  DIJUN_VPU_TOTAL_WORKERS, g_dijun_vpu_bridge_r7_tag,
                  g_dijun_vpu_bridge_w48_tag,
                  g_diag_log_path[0] ? g_diag_log_path : "none",
                  g_diag_mirror_path[0] ? g_diag_mirror_path : "none");

    while (!g_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 250);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }
        if (check_peer_cred(cfd) != 0) {
            close(cfd);
            continue;
        }
        struct vpu_client_ctx *ctx = (struct vpu_client_ctx *)malloc(sizeof(*ctx));
        if (!ctx) {
            close(cfd);
            continue;
        }
        ctx->srv = &srv;
        ctx->cfd = cfd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, DIJUN_VPU_WORKER_STACK);
        if (pthread_create(&th, &attr, client_thread, ctx) != 0) {
            free(ctx);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }

    close(lfd);
    if (g_sock_owner_pid == getpid()) {
        (void)unlink(sock_path);
    }
    g_sock_owner_pid = 0;
    vpu_server_destroy(&srv);
    if (!inherited_wd_lock) {
        release_instance_lock(1);
    }
    vpu_diag_logf("worker_exit: clean stop sock=%s", sock_path);
    return 0;
}

static int vpu_bridge_watchdog_main(const char *sock_path)
{
    pthread_once(&g_atfork_once, vpu_register_atfork_once);
    if (acquire_instance_lock(sock_path) != 0) {
        /* Active instance already owns <sock_path>.lock; exit 0 WITHOUT unlinking sock_path! */
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    vpu_diag_logf("watchdog_start: build=%s sock=%s diag=%s mirror=%s",
                  g_dijun_vpu_bridge_build_tag, sock_path,
                  g_diag_log_path[0] ? g_diag_log_path : "none",
                  g_diag_mirror_path[0] ? g_diag_mirror_path : "none");
    int restarts = 0;

    while (!g_stop && restarts <= DIJUN_VPU_WD_MAX_RETRY) {
        (void)unlink(sock_path);
        uint64_t start_ms = vpu_monotonic_ms();
        pid_t child = fork();
        if (child == 0) {
            g_stop = 0;
            int wrc = vpu_bridge_worker_main(sock_path);
            (void)syscall(SYS_exit_group, (long)wrc);
            for (;;) (void)syscall(SYS_exit, (long)wrc);
        }
        if (child < 0) {
            vpu_diag_logf("watchdog_fork_fail: errno=%d", errno);
            struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
            nanosleep(&ts, NULL);
            restarts++;
            continue;
        }
        vpu_diag_logf("watchdog_spawned: worker_pid=%d attempt=%d/%d",
                      (int)child, restarts, DIJUN_VPU_WD_MAX_RETRY);

        int status = 0;
        for (;;) {
            if (g_stop) {
                (void)kill(child, SIGTERM);
                for (int w = 0; w < 20; w++) {
                    if (waitpid(child, &status, WNOHANG) == child) break;
                    struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
                    nanosleep(&ts, NULL);
                }
                (void)kill(child, SIGKILL);
                (void)waitpid(child, &status, 0);
                (void)unlink(sock_path);
                release_instance_lock(1);
                vpu_diag_logf("watchdog_exit: stop requested");
                return 0;
            }
            pid_t r = waitpid(child, &status, WNOHANG);
            if (r == child) break;
            if (r < 0 && errno != EINTR) break;
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000000L };
            nanosleep(&ts, NULL);
        }

        uint64_t ran_ms = vpu_monotonic_ms() - start_ms;
        if (ran_ms >= DIJUN_VPU_WD_STABLE_MS) {
            restarts = 0;
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            vpu_diag_logf("watchdog_worker_clean_exit: pid=%d ran_ms=%llu",
                          (int)child, (unsigned long long)ran_ms);
            release_instance_lock(1);
            return 0;
        }
        int sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        restarts++;
        vpu_diag_logf("watchdog_child_exit: pid=%d sig=%d exit=%d ran_ms=%llu restart=%d/%d",
                      (int)child, sig, code, (unsigned long long)ran_ms,
                      restarts, DIJUN_VPU_WD_MAX_RETRY);
        if (restarts > DIJUN_VPU_WD_MAX_RETRY) {
            vpu_diag_logf("watchdog_giveup: exceeded %d restarts", DIJUN_VPU_WD_MAX_RETRY);
            (void)unlink(sock_path);
            release_instance_lock(1);
            return 2;
        }
        long backoff_ns = (restarts <= 4) ? (200000000L * restarts) : 1000000000L;
        struct timespec ts = { .tv_sec = backoff_ns / 1000000000L, .tv_nsec = backoff_ns % 1000000000L };
        nanosleep(&ts, NULL);
    }
    release_instance_lock(1);
    return 0;
}

static void vpu_probe_diag_log_cb(const char *msg)
{
    if (!msg) return;
    fprintf(stderr, "vpu_probe_diag: %s\n", msg);
    fflush(stderr);
    vpu_diag_log_raw_str(msg);
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_VPU_SOCKET_PATH;
    const char *explicit_mirror = NULL;
    int mirror_explicit = 0;
    int probe_only = 0;
    int watchdog_mode = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--probe") == 0) {
            probe_only = 1;
        } else if (strcmp(argv[i], "--watchdog") == 0) {
            watchdog_mode = 1;
        } else if (strncmp(argv[i], "--socket=", 9) == 0) {
            sock_path = argv[i] + 9;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strncmp(argv[i], "--diag-log=", 11) == 0) {
            int dn = snprintf(g_diag_log_path, sizeof(g_diag_log_path), "%s", argv[i] + 11);
            if (dn < 0 || (size_t)dn >= sizeof(g_diag_log_path)) g_diag_log_path[0] = '\0';
        } else if (strcmp(argv[i], "--diag-log") == 0 && i + 1 < argc) {
            int dn = snprintf(g_diag_log_path, sizeof(g_diag_log_path), "%s", argv[++i]);
            if (dn < 0 || (size_t)dn >= sizeof(g_diag_log_path)) g_diag_log_path[0] = '\0';
        } else if (strncmp(argv[i], "--diag-mirror=", 14) == 0) {
            explicit_mirror = argv[i] + 14;
            mirror_explicit = 1;
        } else if (strcmp(argv[i], "--diag-mirror") == 0 && i + 1 < argc) {
            explicit_mirror = argv[++i];
            mirror_explicit = 1;
        }
    }
    vpu_diag_resolve_mirror_path(g_diag_log_path, explicit_mirror, mirror_explicit,
                                 DIJUN_VPU_DIAG_MIRROR_DIR, DIJUN_VPU_DIAG_MIRROR_DEFAULT,
                                 g_diag_mirror_path, sizeof(g_diag_mirror_path));

    if (probe_only) {
        struct dijun_vpu_hw_ctx hw;
        struct dijun_vpu_probe_resp_v2 pr;
        memset(&pr, 0, sizeof(pr));
        if (dijun_vpu_hw_ctx_init(&hw, NULL, NULL, vpu_probe_diag_log_cb, 0) == 0) {
            (void)dijun_vpu_hw_probe(&hw, &pr);
            dijun_vpu_hw_ctx_destroy(&hw);
        } else {
            (void)dijun_vpu_probe_hw(NULL, &pr.base);
        }
        printf("vpu_probe_v2: build=%s vdec=%u venc=%u vcmd=%u memmap=%u helper=%u heap=%u "
               "dec_cores=%u enc_cores=%u dec_asic=0x%llx enc_asic=0x%llx os4_sdk=%u "
               "dec_caps=0x%x enc_caps=0x%x max_dec=%ux%u max_enc=%ux%u desc=\"%s\"\n",
               g_dijun_vpu_bridge_build_tag,
               pr.base.hw_vdec_open, pr.base.hw_venc_open, pr.base.vcmd_supported,
               pr.base.hw_memmap_open, pr.base.hw_dmabuf_helper_open, pr.base.hw_dma_heap_open,
               pr.base.dec_mc_cores, pr.base.enc_mc_cores,
               (unsigned long long)pr.base.dec_asic_id, (unsigned long long)pr.base.enc_asic_id,
               pr.base.os4_vpusdk_ready, pr.dec_caps_mask, pr.enc_caps_mask,
               pr.dec_max_width, pr.dec_max_height, pr.enc_max_width, pr.enc_max_height,
               pr.base.backend_desc);
        return (pr.base.hw_vdec_open || pr.base.hw_venc_open || pr.base.hw_dma_heap_open) ? 0 : 2;
    }

    if (watchdog_mode) {
        return vpu_bridge_watchdog_main(sock_path);
    }
    return vpu_bridge_worker_main(sock_path);
}
#endif
