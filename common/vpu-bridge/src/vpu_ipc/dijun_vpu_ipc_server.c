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

#include <fcntl.h>
#include <limits.h>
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
/* P0-B: max_active_orphans is capped at MAX_VPU_SESSIONS, so at most (MAX_VPU_SESSIONS - 1)
 * pending orphans can already be queued while all MAX_VPU_SESSIONS live slots remain
 * occupied and later orphan simultaneously. */
#define DIJUN_VPU_EMERG_RING_CAP (MAX_VPU_SESSIONS + MAX_VPU_SESSIONS)
#define DIJUN_VPU_MAX_CLIENTS   64u
#define DIJUN_VPU_DEC_WORKERS   4u
#define DIJUN_VPU_ENC_WORKERS   2u
#define DIJUN_VPU_TOTAL_WORKERS (DIJUN_VPU_DEC_WORKERS + DIJUN_VPU_ENC_WORKERS)
#define DIJUN_VPU_WORKER_STACK  (1024u * 1024u) /* 1 MiB stack per worker & client thread */
#define DIJUN_VPU_LISTEN_BACKLOG 64

/* R3-M / R3.1-F2 Global Decoder CMA / DMA-BUF Budget & FIFO Backpressure Defaults:
 *   - 880 MiB CmaTotal * 3/4 = 660 MiB default budget: admits 2x 4K60 10-bit P010
 *     (~302 MiB each = ~604 MiB total) concurrently with zero quality drop, while
 *     queuing 3rd..20th+ burst Gallery thumbnail sessions in strict FIFO order.
 *   - Wait cap 3500 ms stays strictly below client SO_RCVTIMEO (5000 ms).
 *   - cma_low backpressure applies strictly to heavy 4K / 8K / 10-bit P010 decoders
 *     and requires BOTH CmaFree < 16 MiB AND (!has_mem_avail || MemAvailable < 1536 MiB),
 *     because Linux buddy allocator borrows reclaimable MIGRATE_CMA pages for pagecache.
 *   - Real hardware -ENOMEM arms a controlled short-term backoff (default 500 ms) so
 *     low-memory bursts fail closed without OOM-thrashing DWLMallocLinear. */
#define DIJUN_VPU_MIB                         (1024ULL * 1024ULL)
#define DIJUN_VPU_DEFAULT_DEC_BUDGET_BYTES    (960ULL * DIJUN_VPU_MIB)
#define DIJUN_VPU_MIN_DEC_BUDGET_BYTES        (64ULL * DIJUN_VPU_MIB)
#define DIJUN_VPU_AUTO_MIN_DEC_BUDGET_BYTES   (256ULL * DIJUN_VPU_MIB)
#define DIJUN_VPU_AUTO_MAX_DEC_BUDGET_BYTES   (2048ULL * DIJUN_VPU_MIB)
#define DIJUN_VPU_MAX_DEC_BUDGET_BYTES        (8192ULL * DIJUN_VPU_MIB)
#define DIJUN_VPU_DEFAULT_CMA_FREE_FLOOR_MB   16u
#define DIJUN_VPU_DEFAULT_MEM_AVAIL_FLOOR_MB  1536u
#define DIJUN_VPU_MIN_MEM_AVAIL_FLOOR_MB      64u
#define DIJUN_VPU_MAX_MEM_AVAIL_FLOOR_MB      65536u
#define DIJUN_VPU_DEFAULT_MAX_4K_DEC          3u
#define DIJUN_VPU_DEFAULT_MAX_8K_DEC          1u
#define DIJUN_VPU_DEFAULT_MAX_CONC_DEC        10u
#define DIJUN_VPU_DEFAULT_DEC_QUEUE_WAIT_MS   3500u
#define DIJUN_VPU_MAX_DEC_QUEUE_WAIT_MS       4500u
#define DIJUN_VPU_DEFAULT_ENOMEM_BACKOFF_MS   500u
#define DIJUN_VPU_MAX_ENOMEM_BACKOFF_MS       5000u
#define DIJUN_VPU_DEFAULT_LONG_IDLE_DEC_MS       120000u
#define DIJUN_VPU_MAX_LONG_IDLE_DEC_MS           3600000u
#define DIJUN_VPU_DEFAULT_JOB_TIMEOUT_MS         4000u
#define DIJUN_VPU_MIN_JOB_TIMEOUT_MS             50u
#define DIJUN_VPU_MAX_JOB_TIMEOUT_MS             30000u
#define DIJUN_VPU_DEFAULT_STUCK_TIMEOUT_LIMIT    3u
#define DIJUN_VPU_MAX_STUCK_TIMEOUT_LIMIT        32u
#define DIJUN_VPU_DEFAULT_MAX_ORPHANS            3u
#define DIJUN_VPU_DEFAULT_JOIN_TIMEOUT_MS        1000u
#define DIJUN_VPU_MIN_JOIN_TIMEOUT_MS            50u
#define DIJUN_VPU_MAX_JOIN_TIMEOUT_MS            10000u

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
    VPU_JOB_SET_DYN_HDR_RPU    = 9,
    VPU_JOB_QUERY_THERMAL   = 10,
};

struct vpu_work_job {
    struct vpu_work_job *next;
    enum vpu_job_kind    kind;
    pthread_mutex_t      done_mu;
    pthread_cond_t       done_cv;
    int                  cond_monotonic;
    int                  done;
    int                  abandoned;
    int                  owns_fd0;
    int                  owns_fd1;
    int                  rc;
    int                  orphan_counted;
    uint64_t             job_id;
    uint64_t             orphan_bytes;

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
    uint32_t                         rpu_profile;
    uint32_t                         rpu_verify_crc;
    uint32_t                         rpu_in_len;
    uint32_t                         rpu_out_profile;
    uint32_t                         rpu_out_len;
    uint8_t                          rpu_buf[DIJUN_VPU_MAX_RPU_BYTES];
    struct dijun_vpu_thermal_state_resp thermal_resp;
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
    int                  stuck;
    int                  q_cv_monotonic;
    int                  exited;
    int                  detached;
    uint32_t             worker_idx;
    uint64_t             next_job_id;
    uint64_t             last_done_id;
    struct vpu_work_job *cur_job;
    struct dijun_vpu_hw_session *emerg_destroy[DIJUN_VPU_EMERG_RING_CAP];
    uint64_t             emerg_orphan_bytes[DIJUN_VPU_EMERG_RING_CAP];
    uint8_t              emerg_orphan_counted[DIJUN_VPU_EMERG_RING_CAP];
    uint32_t             emerg_head;
    uint32_t             emerg_tail;
    uint32_t             emerg_cnt;
};

struct vpu_dec_waiter {
    uint64_t               ticket;
    uint64_t               est_bytes;
    int                    is_4k;
    int                    is_8k;
    int                    is_cma_gated;
    int                    blocked_by_cma_low;
    int                    owner_cfd;
    struct vpu_dec_waiter *prev;
    struct vpu_dec_waiter *next;
};

struct vpu_ipc_session_slot {
    int                          in_use;
    int                          closing;
    int                          pool_torn_down;
    int                          long_idle_logged;
    int                          orphaned;
    uint32_t                     consec_timeouts;
    uint32_t                     active_ops;
    uint32_t                     id;
    int                          owner_cfd;
    uint32_t                     worker_idx;
    uint32_t                     is_encoder;
    uint32_t                     codec_type;
    uint32_t                     create_flags;
    uint32_t                     width;
    uint32_t                     height;
    uint32_t                     bit_depth;
    int                          is_4k_dec;
    int                          is_8k_dec;
    uint64_t                     internal_cma_bytes;
    uint64_t                     reserved_dec_bytes;
    uint64_t                     reg_ext_bytes;
    uint64_t                     last_active_ms;
    struct dijun_vpu_hw_session *hw_sess;
};

struct vpu_client_slot {
    int       in_use;
    int       exited;
    int       cfd;
    pthread_t tid;
    uint32_t  inflight_req;
};

struct dijun_vpu_server_state {
    /* Level 1 standalone short session-table lock (ZERO global hw_mu!) */
    pthread_mutex_t             mu;
    pthread_cond_t              sess_cv;
    int                         sess_cv_monotonic;
    int                         shutting_down;
    struct vpu_ipc_session_slot sessions[MAX_VPU_SESSIONS];
    uint32_t                    next_session_id;
    uint64_t                    next_buf_id;
    uint32_t                    rr_dec_worker;
    uint32_t                    rr_enc_worker;

    /* Tracked client connections & in-flight requests (leaf lock, never held across I/O or mu) */
    pthread_mutex_t             client_mu;
    pthread_cond_t              client_cv;
    int                         clients_stopping;
    uint32_t                    active_clients;
    uint32_t                    inflight_client_reqs;
    struct vpu_client_slot      clients[DIJUN_VPU_MAX_CLIENTS];

    /* Global decoder CMA / DMA-BUF admission budget & FIFO waiter queue (under mu) */
    uint64_t                    dec_budget_bytes;
    uint64_t                    cma_free_floor_bytes;
    uint64_t                    mem_avail_floor_bytes;
    uint32_t                    max_concurrent_4k_dec;
    uint32_t                    max_concurrent_8k_dec;
    uint32_t                    max_concurrent_dec;
    uint32_t                    dec_queue_wait_ms;
    uint32_t                    dec_idle_reap_ms;
    uint32_t                    dec_enomem_backoff_ms;
    uint32_t                    dec_long_idle_log_ms;
    uint32_t                    job_timeout_ms;
    uint32_t                    dec_stuck_timeout_limit;
    uint32_t                    max_active_orphans;
    uint32_t                    worker_join_timeout_ms;
    uint32_t                    orphan_pending_cnt;
    uint64_t                    orphan_pending_bytes;
    uint32_t                    workers_detached_cnt;
    uint32_t                    emerg_overflow_cnt;
    uint64_t                    stat_circuit_open_rejects;
    int                         hw_enomem_backoff_active;
    uint64_t                    hw_enomem_backoff_set_ms;
    uint64_t                    hw_enomem_backoff_until_ms;
    uint64_t                    next_wait_ticket;
    uint32_t                    active_waiters;
    struct vpu_dec_waiter      *wait_head;
    struct vpu_dec_waiter      *wait_tail;

    /* Admission & reclamation telemetry (protected by mu) */
    uint64_t                    stat_dec_queued;
    uint64_t                    stat_dec_queue_timeout;
    uint64_t                    stat_dec_fast_reject;
    uint64_t                    stat_dec_cma_low_waits;
    uint64_t                    stat_dec_idle_reaped;
    uint64_t                    stat_dec_hw_enomem_events;
    uint64_t                    stat_dec_enomem_backoff_waits;
    uint64_t                    stat_dec_long_idle_logged;
    uint64_t                    stat_dec_orphaned;
    uint64_t                    stat_worker_job_timeouts;
    uint64_t                    stat_dec_peak_bytes;
    uint32_t                    stat_dec_peak_active;
    uint32_t                    stat_dec_peak_4k;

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

static uint64_t vpu_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

#if defined(DIJUN_VPU_BRIDGE_EMBED) && !defined(DIJUN_VPU_BRIDGE_EMBED_DAEMON)
typedef void (*vpu_embed_diag_sink_fn)(const char *line, void *userdata);
static pthread_mutex_t g_embed_diag_sink_mu = PTHREAD_MUTEX_INITIALIZER;
static vpu_embed_diag_sink_fn g_embed_diag_sink = NULL;
static void *g_embed_diag_sink_ud = NULL;

__attribute__((unused))
static void vpu_embed_set_diag_sink(vpu_embed_diag_sink_fn fn, void *userdata)
{
    pthread_mutex_lock(&g_embed_diag_sink_mu);
    g_embed_diag_sink = fn;
    g_embed_diag_sink_ud = userdata;
    pthread_mutex_unlock(&g_embed_diag_sink_mu);
}

__attribute__((format(printf, 1, 2)))
static void vpu_diag_logf(const char *fmt, ...)
{
    if (!fmt) return;
    pthread_mutex_lock(&g_embed_diag_sink_mu);
    vpu_embed_diag_sink_fn fn = g_embed_diag_sink;
    void *ud = g_embed_diag_sink_ud;
    pthread_mutex_unlock(&g_embed_diag_sink_mu);
    if (!fn) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    pthread_mutex_lock(&g_embed_diag_sink_mu);
    if (g_embed_diag_sink == fn && g_embed_diag_sink_ud == ud) {
        fn(buf, ud);
    }
    pthread_mutex_unlock(&g_embed_diag_sink_mu);
}
static void vpu_diag_log_raw_str(const char *msg)
{
    if (msg) vpu_diag_logf("%s", msg);
}
static int vpu_server_is_stopping_locked(const struct dijun_vpu_server_state *srv)
{
    return (srv && srv->shutting_down) ? 1 : 0;
}
static int vpu_client_should_stop(const struct dijun_vpu_server_state *srv)
{
    return (srv && __atomic_load_n(&srv->clients_stopping, __ATOMIC_ACQUIRE) != 0) ? 1 : 0;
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
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
}

static int vpu_server_is_stopping_locked(const struct dijun_vpu_server_state *srv)
{
    return (__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE) != 0 ||
            (srv && srv->shutting_down)) ? 1 : 0;
}
static int vpu_client_should_stop(const struct dijun_vpu_server_state *srv)
{
    return (__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE) != 0 ||
            (srv && __atomic_load_n(&srv->clients_stopping, __ATOMIC_ACQUIRE) != 0)) ? 1 : 0;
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

__attribute__((format(printf, 1, 2)))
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
    case VPU_JOB_SET_DYN_HDR_RPU:
        job->rc = dijun_vpu_hw_enc_set_dyn_hdr_rpu(job->sess, (uint8_t)job->rpu_profile,
                                                job->rpu_buf, job->rpu_in_len,
                                                job->rpu_verify_crc ? 1 : 0);
        if (job->rc == 0 && job->sess) {
            /* Capture under worker/op_mu before releasing back to IPC thread (zero race). */
            pthread_mutex_lock(&job->sess->op_mu);
            job->rpu_out_profile = job->sess->hw_dyn_hdr_profile;
            job->rpu_out_len = job->sess->hw_dyn_hdr_pending_rpu_len;
            pthread_mutex_unlock(&job->sess->op_mu);
        }
        break;
    case VPU_JOB_QUERY_THERMAL:
        job->rc = dijun_vpu_hw_thermal_query(job->hw, job->sess, &job->thermal_resp);
        break;
    }
}

static void vpu_cond_deadline_ms(int use_monotonic, uint32_t delta_ms, struct timespec *out_ts);

#ifdef DIJUN_VPU_BRIDGE_EMBED
static int g_vpu_test_fail_async_destroy_alloc = 0;
#endif

static void vpu_account_orphan_add(struct dijun_vpu_server_state *srv, uint64_t obytes)
{
    if (!srv) return;
    pthread_mutex_lock(&srv->mu);
    srv->orphan_pending_cnt++;
    srv->orphan_pending_bytes = (srv->orphan_pending_bytes > UINT64_MAX - obytes)
                                    ? UINT64_MAX
                                    : (srv->orphan_pending_bytes + obytes);
    pthread_mutex_unlock(&srv->mu);
}

static void vpu_account_orphan_done(struct dijun_vpu_server_state *srv, uint64_t obytes)
{
    if (!srv) return;
    pthread_mutex_lock(&srv->mu);
    if (srv->orphan_pending_cnt > 0u) {
        srv->orphan_pending_cnt--;
    }
    if (srv->orphan_pending_bytes >= obytes) {
        srv->orphan_pending_bytes -= obytes;
    } else {
        srv->orphan_pending_bytes = 0ULL;
    }
    pthread_cond_broadcast(&srv->sess_cv);
    pthread_mutex_unlock(&srv->mu);
}

static int vpu_job_has_fd0(enum vpu_job_kind kind)
{
    return (kind == VPU_JOB_PROCESS_FRAME ||
            kind == VPU_JOB_DRAIN_EOS ||
            kind == VPU_JOB_REG_OUT_BUF) ? 1 : 0;
}

static int vpu_job_has_fd1(enum vpu_job_kind kind)
{
    return (kind == VPU_JOB_PROCESS_FRAME) ? 1 : 0;
}

static void vpu_work_job_destroy(struct vpu_work_job *job)
{
    if (!job) return;
    if (job->owns_fd0 && job->fd0 >= 0) {
        close(job->fd0);
        job->fd0 = -1;
    }
    if (job->owns_fd1 && job->fd1 >= 0) {
        close(job->fd1);
        job->fd1 = -1;
    }
    pthread_cond_destroy(&job->done_cv);
    pthread_mutex_destroy(&job->done_mu);
    free(job);
}

static void *affinity_worker_main(void *arg)
{
    struct vpu_affinity_worker *w = (struct vpu_affinity_worker *)arg;
    int attached = dijun_vpu_hw_thread_attach(&w->srv->hw);

    for (;;) {
        pthread_mutex_lock(&w->q_mu);
        while (!w->stop && !w->detached && w->head == NULL && w->emerg_cnt == 0u) {
            if (__atomic_load_n(&w->stuck, __ATOMIC_ACQUIRE) != 0) {
                __atomic_store_n(&w->stuck, 0, __ATOMIC_RELEASE);
            }
            pthread_cond_wait(&w->q_cv, &w->q_mu);
        }
        if (w->detached) {
            pthread_mutex_unlock(&w->q_mu);
            break;
        }
        struct dijun_vpu_hw_session *emerg_sess = NULL;
        uint64_t emerg_ob = 0ULL;
        uint8_t emerg_cntd = 0u;
        struct vpu_work_job *job = NULL;
        uint64_t cur_job_id = 0ULL;
        /* P0-B: Always drain regular FIFO w->head before emerg_destroy so an OOM-deferred
         * session destroy can never overtake an earlier queued job referencing the same hw_sess. */
        if (w->head != NULL) {
            job = w->head;
            w->head = job->next;
            if (!w->head) w->tail = NULL;
            job->next = NULL;
            w->cur_job = job;
            cur_job_id = job->job_id;
        } else if (w->emerg_cnt > 0u) {
            emerg_sess = w->emerg_destroy[w->emerg_head];
            emerg_ob = w->emerg_orphan_bytes[w->emerg_head];
            emerg_cntd = w->emerg_orphan_counted[w->emerg_head];
            w->emerg_destroy[w->emerg_head] = NULL;
            w->emerg_orphan_bytes[w->emerg_head] = 0ULL;
            w->emerg_orphan_counted[w->emerg_head] = 0u;
            w->emerg_head = (w->emerg_head + 1u) % DIJUN_VPU_EMERG_RING_CAP;
            w->emerg_cnt--;
        } else if (w->stop) {
            pthread_mutex_unlock(&w->q_mu);
            break;
        }
        pthread_mutex_unlock(&w->q_mu);

        if (emerg_sess) {
            dijun_vpu_hw_session_destroy(&w->srv->hw, emerg_sess);
            pthread_mutex_lock(&w->q_mu);
            int det = w->detached;
            if (!det && w->head == NULL && w->emerg_cnt == 0u) {
                __atomic_store_n(&w->stuck, 0, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&w->q_mu);
            if (!det && emerg_cntd) {
                vpu_account_orphan_done(w->srv, emerg_ob);
            }
            continue;
        }

        if (job) {
            int abandoned = 0;
            int skip_exec = 0;
            pthread_mutex_lock(&job->done_mu);
            if (job->abandoned && job->kind != VPU_JOB_DESTROY_SESSION) {
                /* P0-B: Caller already timed out and relinquished ownership; never
                 * dereference job->sess for an abandoned non-destroy job. */
                abandoned = 1;
                skip_exec = 1;
                job->rc = -ECANCELED;
                job->done = 1;
                pthread_cond_signal(&job->done_cv);
            }
            pthread_mutex_unlock(&job->done_mu);

            if (!skip_exec) {
                execute_worker_job(job);
                pthread_mutex_lock(&job->done_mu);
                abandoned = job->abandoned;
                job->done = 1;
                pthread_cond_signal(&job->done_cv);
                pthread_mutex_unlock(&job->done_mu);
            }

            /* P1-19: Serialize w->stuck clearing with w->last_done_id under w->q_mu
             * so a racing timeout caller can never wedge an idle worker at stuck=1. */
            pthread_mutex_lock(&w->q_mu);
            w->cur_job = NULL;
            if (cur_job_id > w->last_done_id) {
                w->last_done_id = cur_job_id;
            }
            if (!abandoned || (w->head == NULL && w->emerg_cnt == 0u)) {
                __atomic_store_n(&w->stuck, 0, __ATOMIC_RELEASE);
            }
            int det = w->detached;
            pthread_mutex_unlock(&w->q_mu);

            if (abandoned) {
                if (!det) {
                    if (job->kind == VPU_JOB_CREATE_SESSION && job->rc == 0 && job->out_sess != NULL) {
                        dijun_vpu_hw_session_destroy(job->hw, job->out_sess);
                        job->out_sess = NULL;
                    }
                    if (job->orphan_counted) {
                        vpu_account_orphan_done(w->srv, job->orphan_bytes);
                    }
                }
                vpu_work_job_destroy(job);
            }
        }
    }

    pthread_mutex_lock(&w->q_mu);
    int det_at_exit = w->detached;
    pthread_mutex_unlock(&w->q_mu);
    if (attached && !det_at_exit) {
        dijun_vpu_hw_thread_detach(&w->srv->hw);
    }
    pthread_mutex_lock(&w->q_mu);
    w->exited = 1;
    pthread_cond_broadcast(&w->q_cv);
    pthread_mutex_unlock(&w->q_mu);
    return NULL;
}

static int submit_job_timed(struct dijun_vpu_server_state *srv, uint32_t worker_idx,
                            struct vpu_work_job *job_in, uint32_t timeout_ms)
{
    if (!srv || worker_idx >= DIJUN_VPU_TOTAL_WORKERS || !job_in) return -EINVAL;
    struct vpu_affinity_worker *w = &srv->workers[worker_idx];
    if (!w->started) {
        execute_worker_job(job_in);
        return job_in->rc;
    }

    struct vpu_work_job *job = (struct vpu_work_job *)calloc(1u, sizeof(*job));
    if (!job) return -ENOMEM;
    *job = *job_in;
    job->next = NULL;
    job->done = 0;
    job->abandoned = 0;
    job->owns_fd0 = 0;
    job->owns_fd1 = 0;
    job->cond_monotonic = 0;
    job->fd0 = -1;
    job->fd1 = -1;

    if (vpu_job_has_fd0(job_in->kind) && job_in->fd0 >= 0) {
        int dfd0 = fcntl(job_in->fd0, F_DUPFD_CLOEXEC, 0);
        if (dfd0 < 0) {
            int e = errno ? -errno : -EMFILE;
            free(job);
            return e;
        }
        job->fd0 = dfd0;
        job->owns_fd0 = 1;
    }
    if (vpu_job_has_fd1(job_in->kind) && job_in->fd1 >= 0) {
        int dfd1 = fcntl(job_in->fd1, F_DUPFD_CLOEXEC, 0);
        if (dfd1 < 0) {
            int e = errno ? -errno : -EMFILE;
            if (job->owns_fd0 && job->fd0 >= 0) close(job->fd0);
            free(job);
            return e;
        }
        job->fd1 = dfd1;
        job->owns_fd1 = 1;
    }

    pthread_mutex_init(&job->done_mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    if (pthread_condattr_setclock(&ca, CLOCK_MONOTONIC) == 0) {
        job->cond_monotonic = 1;
    }
    pthread_cond_init(&job->done_cv, &ca);
    pthread_condattr_destroy(&ca);

    pthread_mutex_lock(&w->q_mu);
    uint64_t my_job_id = ++w->next_job_id;
    job->job_id = my_job_id;
    if (w->tail) w->tail->next = job;
    else w->head = job;
    w->tail = job;
    pthread_cond_signal(&w->q_cv);
    pthread_mutex_unlock(&w->q_mu);

    uint32_t eff_ms = timeout_ms ? timeout_ms : DIJUN_VPU_DEFAULT_JOB_TIMEOUT_MS;
    struct timespec dl;
    vpu_cond_deadline_ms(job->cond_monotonic, eff_ms, &dl);

    int timed_out = 0;
    pthread_mutex_lock(&job->done_mu);
    while (!job->done) {
        int wrc = pthread_cond_timedwait(&job->done_cv, &job->done_mu, &dl);
        if (wrc == ETIMEDOUT && !job->done) {
            /* Account pending orphan BEFORE unlocking done_mu so worker cannot decrement first. */
            if (job->orphan_counted) {
                vpu_account_orphan_add(srv, job->orphan_bytes);
            }
            job->abandoned = 1;
            timed_out = 1;
            break;
        }
    }
    pthread_mutex_unlock(&job->done_mu);

    if (timed_out) {
        pthread_mutex_lock(&w->q_mu);
        if (w->last_done_id < my_job_id) {
            __atomic_store_n(&w->stuck, 1, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&w->q_mu);
        return -ETIMEDOUT;
    }

    job_in->rc = job->rc;
    job_in->out_sess = job->out_sess;
    job_in->create_resp = job->create_resp;
    job_in->proc_resp = job->proc_resp;
    job_in->thermal_resp = job->thermal_resp;
    job_in->rpu_out_profile = job->rpu_out_profile;
    job_in->rpu_out_len = job->rpu_out_len;
    job_in->rpu_copied = job->rpu_copied;
    if (job->rpu_copied > 0u) {
        uint32_t cn = (job->rpu_copied > DIJUN_VPU_MAX_RPU_BYTES)
                          ? DIJUN_VPU_MAX_RPU_BYTES : job->rpu_copied;
        memcpy(job_in->rpu_buf, job->rpu_buf, cn);
    }
    int rc = job->rc;
    vpu_work_job_destroy(job);
    return rc;
}

static int submit_job_sync(struct dijun_vpu_server_state *srv, uint32_t worker_idx,
                           struct vpu_work_job *job)
{
    uint32_t tmo = (srv && srv->job_timeout_ms > 0u)
                       ? srv->job_timeout_ms
                       : DIJUN_VPU_DEFAULT_JOB_TIMEOUT_MS;
    return submit_job_timed(srv, worker_idx, job, tmo);
}

static int enqueue_destroy_async_ex(struct dijun_vpu_server_state *srv, uint32_t worker_idx,
                                    struct dijun_vpu_hw_session *hw_sess,
                                    int counts_as_orphan, uint64_t orphan_bytes)
{
    if (!srv || !hw_sess || worker_idx >= DIJUN_VPU_TOTAL_WORKERS) return -EINVAL;
    struct vpu_affinity_worker *w = &srv->workers[worker_idx];
    if (!w->started) {
        /* If vpu_server_destroy() detached a wedged worker, it cleared w->started while
         * setting w->detached=1 and leaving w->q_mu alive; never free while !w->exited. */
        if (w->detached) {
            pthread_mutex_lock(&w->q_mu);
            int exited = w->exited;
            pthread_mutex_unlock(&w->q_mu);
            if (!exited) {
                if (!counts_as_orphan) {
                    vpu_account_orphan_add(srv, orphan_bytes);
                }
                vpu_diag_logf("vpu_destroy_defer_detached: worker=%u exited=0 orphan_counted=%d",
                              worker_idx, counts_as_orphan ? 1 : 0);
                return -ESHUTDOWN;
            }
        }
        dijun_vpu_hw_session_destroy(&srv->hw, hw_sess);
        if (counts_as_orphan) vpu_account_orphan_done(srv, orphan_bytes);
        return 0;
    }
    struct vpu_work_job *job = NULL;
#ifdef DIJUN_VPU_BRIDGE_EMBED
    if (__atomic_load_n(&g_vpu_test_fail_async_destroy_alloc, __ATOMIC_ACQUIRE) == 0) {
        job = (struct vpu_work_job *)calloc(1u, sizeof(*job));
    }
#else
    job = (struct vpu_work_job *)calloc(1u, sizeof(*job));
#endif
    if (!job) {
        /* P1-19 / P0-B: OOM-safe fallback -- store in pre-allocated embedded ring so hw_sess
         * never leaks and is never destroyed concurrently with an active affinity worker. */
        int queued = 0;
        int det = 0;
        int exited = 0;
        uint32_t ring_cnt = 0u;
        pthread_mutex_lock(&w->q_mu);
        det = w->detached;
        exited = w->exited;
        ring_cnt = w->emerg_cnt;
        if (!det && !exited && w->emerg_cnt < DIJUN_VPU_EMERG_RING_CAP) {
            w->emerg_destroy[w->emerg_tail] = hw_sess;
            w->emerg_orphan_bytes[w->emerg_tail] = orphan_bytes;
            w->emerg_orphan_counted[w->emerg_tail] = counts_as_orphan ? 1u : 0u;
            w->emerg_tail = (w->emerg_tail + 1u) % DIJUN_VPU_EMERG_RING_CAP;
            w->emerg_cnt++;
            pthread_cond_signal(&w->q_cv);
            queued = 1;
        }
        pthread_mutex_unlock(&w->q_mu);
        if (queued) return 0;
        if (exited) {
            dijun_vpu_hw_session_destroy(&srv->hw, hw_sess);
            if (counts_as_orphan) vpu_account_orphan_done(srv, orphan_bytes);
            return 0;
        }
        /* Never destroy hw_sess synchronously on the caller thread while !w->exited:
         * preserve orphan_pending accounting, log, and fail closed for watchdog restart. */
        if (!counts_as_orphan) {
            vpu_account_orphan_add(srv, orphan_bytes);
        }
        if (det) {
            vpu_diag_logf("vpu_destroy_defer_detached: worker=%u exited=0 oom=1 orphan_counted=%d",
                          worker_idx, counts_as_orphan ? 1 : 0);
            return -ESHUTDOWN;
        }
        __atomic_fetch_add(&srv->emerg_overflow_cnt, 1u, __ATOMIC_RELEASE);
        vpu_diag_logf("vpu_emerg_destroy_deferred: worker=%u exited=0 emerg_cnt=%u/%u orphan_counted=%d",
                      worker_idx, ring_cnt, (unsigned)DIJUN_VPU_EMERG_RING_CAP,
                      counts_as_orphan ? 1 : 0);
#ifndef DIJUN_VPU_BRIDGE_EMBED
        __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
#endif
        return -ENOSPC;
    }
    job->kind = VPU_JOB_DESTROY_SESSION;
    job->hw = &srv->hw;
    job->sess = hw_sess;
    job->fd0 = -1;
    job->fd1 = -1;
    job->abandoned = 1;
    job->orphan_counted = counts_as_orphan ? 1 : 0;
    job->orphan_bytes = orphan_bytes;
    pthread_mutex_init(&job->done_mu, NULL);
    pthread_cond_init(&job->done_cv, NULL);
    pthread_mutex_lock(&w->q_mu);
    int det = w->detached;
    int exited = w->exited;
    if (!det && !exited) {
        job->job_id = ++w->next_job_id;
        if (w->tail) w->tail->next = job;
        else w->head = job;
        w->tail = job;
        pthread_cond_signal(&w->q_cv);
        pthread_mutex_unlock(&w->q_mu);
        return 0;
    }
    pthread_mutex_unlock(&w->q_mu);
    /* F-P2-5: Avoid leaking a queued job onto a detached or exited worker. */
    vpu_work_job_destroy(job);
    if (exited) {
        dijun_vpu_hw_session_destroy(&srv->hw, hw_sess);
        if (counts_as_orphan) vpu_account_orphan_done(srv, orphan_bytes);
        return 0;
    }
    if (!counts_as_orphan) {
        vpu_account_orphan_add(srv, orphan_bytes);
    }
    vpu_diag_logf("vpu_destroy_defer_detached: worker=%u exited=0 oom=0 orphan_counted=%d",
                  worker_idx, counts_as_orphan ? 1 : 0);
    return -ESHUTDOWN;
}

static int vpu_parse_env_u64(const char *name, uint64_t *out_val)
{
    if (!name || !out_val) return 0;
    const char *s = getenv(name);
    if (!s || s[0] < '0' || s[0] > '9') return 0;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || (end && *end != '\0')) return 0;
    *out_val = (uint64_t)v;
    return 1;
}

struct vpu_meminfo_snap {
    int      has_cma_total;
    int      has_cma_free;
    int      has_mem_avail;
    uint64_t cma_total_bytes;
    uint64_t cma_free_bytes;
    uint64_t mem_avail_bytes;
};

static int vpu_parse_meminfo_kb_line(const char *buf, const char *key, uint64_t *out_kb)
{
    if (!buf || !key || !out_kb) return 0;
    size_t klen = strlen(key);
    const char *p = buf;
    while (*p != '\0') {
        if (strncmp(p, key, klen) == 0) {
            const char *q = p + klen;
            while (*q == ' ' || *q == '\t') q++;
            if (*q < '0' || *q > '9') return 0;
            uint64_t v = 0ULL;
            while (*q >= '0' && *q <= '9') {
                uint64_t d = (uint64_t)(*q - '0');
                if (v > (UINT64_MAX - d) / 10ULL) return 0;
                v = v * 10ULL + d;
                q++;
            }
            if (*q != '\0' && *q != '\n' && *q != '\r' && *q != ' ' && *q != '\t') {
                return 0;
            }
            while (*q == ' ' || *q == '\t') q++;
            if (q[0] == 'k' && q[1] == 'B') {
                q += 2;
                while (*q == ' ' || *q == '\t') q++;
            }
            if (*q != '\0' && *q != '\n' && *q != '\r') {
                return 0;
            }
            *out_kb = v;
            return 1;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int vpu_kb_to_bytes_checked(uint64_t kb, uint64_t *out_bytes)
{
    if (!out_bytes || kb > (UINT64_MAX / 1024ULL)) return 0;
    *out_bytes = kb * 1024ULL;
    return 1;
}

static const char *vpu_fmt_opt_mb(char *buf, size_t cap, int has_val, uint64_t bytes)
{
    if (!has_val || !buf || cap < 4u) return "-1";
    (void)snprintf(buf, cap, "%llu", (unsigned long long)(bytes / DIJUN_VPU_MIB));
    return buf;
}

/* Single-read atomic /proc/meminfo snapshot parser for CmaTotal, CmaFree, and MemAvailable.
 * Parses all fields from one 8 KiB buffer, rejects malformed/overflowing lines fail-closed,
 * and drops a partial trailing line if the file ever exceeds 8191 bytes. */
static int vpu_read_meminfo_snapshot(struct vpu_meminfo_snap *snap)
{
    if (!snap) return 0;
    memset(snap, 0, sizeof(*snap));
    const char *path = getenv("DIJUN_VPU_MEMINFO_PATH");
    if (!path || !path[0]) path = "/proc/meminfo";
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    char buf[8192];
    size_t used = 0u;
    int read_err = 0;
    int truncated = 0;
    while (used + 1u < sizeof(buf)) {
        ssize_t n = read(fd, buf + used, sizeof(buf) - 1u - used);
        if (n < 0) {
            if (errno == EINTR) continue;
            read_err = 1;
            break;
        }
        if (n == 0) break;
        used += (size_t)n;
    }
    if (!read_err && used + 1u == sizeof(buf)) {
        char extra = 0;
        ssize_t m;
        do {
            m = read(fd, &extra, 1u);
        } while (m < 0 && errno == EINTR);
        if (m > 0) {
            truncated = 1;
        } else if (m < 0 && errno != EAGAIN) {
            read_err = 1;
        }
    }
    close(fd);
    if (read_err) return 0;
    buf[used] = '\0';
    if (truncated) {
        char *last_nl = strrchr(buf, '\n');
        if (!last_nl) return 0;
        last_nl[1] = '\0';
    }

    uint64_t tot_kb = 0ULL, free_kb = 0ULL, avail_kb = 0ULL;
    uint64_t val_b = 0ULL;
    if (vpu_parse_meminfo_kb_line(buf, "CmaTotal:", &tot_kb) &&
        vpu_kb_to_bytes_checked(tot_kb, &val_b)) {
        snap->has_cma_total = 1;
        snap->cma_total_bytes = val_b;
    }
    if (vpu_parse_meminfo_kb_line(buf, "CmaFree:", &free_kb) &&
        vpu_kb_to_bytes_checked(free_kb, &val_b)) {
        snap->has_cma_free = 1;
        snap->cma_free_bytes = val_b;
    }
    if (vpu_parse_meminfo_kb_line(buf, "MemAvailable:", &avail_kb) &&
        vpu_kb_to_bytes_checked(avail_kb, &val_b)) {
        snap->has_mem_avail = 1;
        snap->mem_avail_bytes = val_b;
    }
    return 1;
}

/* Backward-compatible wrapper over vpu_read_meminfo_snapshot().
 * Returns 1 if CmaTotal parsed, 0 otherwise; sets *out_has_free=1 only when CmaFree was parsed
 * so a truncated or CmaFree-less meminfo never falsely reports CmaFree==0. */
__attribute__((unused))
static int vpu_read_meminfo_cma_bytes_ex(uint64_t *out_total_b, uint64_t *out_free_b,
                                         int *out_has_free)
{
    if (out_total_b) *out_total_b = 0ULL;
    if (out_free_b) *out_free_b = 0ULL;
    if (out_has_free) *out_has_free = 0;
    struct vpu_meminfo_snap snap;
    if (!vpu_read_meminfo_snapshot(&snap) || !snap.has_cma_total) return 0;
    if (out_total_b) *out_total_b = snap.cma_total_bytes;
    if (snap.has_cma_free) {
        if (out_free_b) *out_free_b = snap.cma_free_bytes;
        if (out_has_free) *out_has_free = 1;
    }
    return 1;
}

__attribute__((unused))
static int vpu_read_meminfo_cma_bytes(uint64_t *out_total_b, uint64_t *out_free_b)
{
    int has_free = 0;
    if (!vpu_read_meminfo_cma_bytes_ex(out_total_b, out_free_b, &has_free)) return 0;
    if (out_free_b != NULL && !has_free) return 0;
    return 1;
}

static uint64_t vpu_sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static int vpu_dims_is_8k(uint32_t w, uint32_t h)
{
    uint64_t px = (uint64_t)w * (uint64_t)h;
    return (w > 4096u || h > 4096u || px > 4096ULL * 2304ULL) ? 1 : 0;
}

static int vpu_dims_is_4k(uint32_t w, uint32_t h)
{
    uint64_t px = (uint64_t)w * (uint64_t)h;
    /* Orientation-symmetric 4K check: avoids misclassifying portrait 1080x2400 / 1280x2340 /
     * 1440x3200 phone videos as 4K while matching both 3840x2160 and 2160x3840. */
    return (w >= 3840u || h >= 3840u || px >= 3840ULL * 2160ULL) ? 1 : 0;
}

static void vpu_estimate_dec_bytes(uint32_t codec_type, uint32_t raw_w, uint32_t raw_h,
                                   int is_p010, int ext_pool_mode,
                                   int *out_is_4k, int *out_is_8k, int *out_is_heavy,
                                   uint64_t *out_internal_b, uint64_t *out_est_bytes)
{
    uint32_t w = (raw_w >= 16u) ? ((raw_w <= 8192u) ? raw_w : 8192u) : 320u;
    uint32_t h = (raw_h >= 16u) ? ((raw_h <= 8192u) ? raw_h : 8192u) : 240u;
    int is_8k = vpu_dims_is_8k(w, h);
    int is_4k = vpu_dims_is_4k(w, h);
    uint32_t fmt = is_p010 ? DIJUN_VPU_FMT_P010 : DIJUN_VPU_FMT_NV12;
    uint32_t sb = dijun_vpu_aligned_stride_bytes(w, fmt);
    uint32_t sh = (codec_type == DIJUN_VPU_CODEC_AVC)
                      ? ((h + 15u) & ~15u)
                      : ((h + 7u) & ~7u);
    uint64_t frame_b = (uint64_t)sb * (uint64_t)sh * 3ULL / 2ULL;
    uint64_t slots = (is_8k || (is_4k && is_p010)) ? 12ULL : 16ULL;
    if (!ext_pool_mode && slots > 12ULL) {
        slots = 12ULL;
    }
    uint32_t bs_alloc = dijun_vpu_dec_in_buf_bytes(w, h);
    if (bs_alloc < DIJUN_VPU_MAX_PKT_BYTES_V2) bs_alloc = DIJUN_VPU_MAX_PKT_BYTES_V2;
    uint64_t dpb_ctrl_b = is_8k ? (24ULL * DIJUN_VPU_MIB)
                                : (is_4k ? (12ULL * DIJUN_VPU_MIB) : (4ULL * DIJUN_VPU_MIB));
    uint64_t internal_b = 2ULL * (uint64_t)bs_alloc + dpb_ctrl_b;
    uint64_t est = vpu_sat_add_u64(frame_b * slots, internal_b);

    if (out_is_4k) *out_is_4k = is_4k;
    if (out_is_8k) *out_is_8k = is_8k;
    if (out_is_heavy) {
        /* R3.1-F2: Restrict cma_low-gated classification strictly to true 4K / 8K or
         * 10-bit P010 streams so ordinary 8-bit <=1080p / 864x1920 / 1080x2340 decoders
         * are governed by global dec_budget_bytes + slot caps rather than CmaFree. */
        *out_is_heavy = (is_4k || is_8k || is_p010) ? 1 : 0;
    }
    if (out_internal_b) *out_internal_b = internal_b;
    if (out_est_bytes) *out_est_bytes = est;
}

__attribute__((unused))
static void vpu_classify_dec_req(const struct dijun_vpu_create_req_v2 *cr,
                                 int *out_is_4k, int *out_is_8k,
                                 int *out_is_heavy, uint64_t *out_est_bytes)
{
    int is_p010 = (cr && (cr->bit_depth == 10u ||
                          dijun_vpu_fmt_is_p010(cr->color_format) != 0u ||
                          (cr->codec_type == DIJUN_VPU_CODEC_HEVC && (cr->profile & 0xFFFFu) == 2u)))
                      ? 1 : 0;
    int ext_mode = (cr && (cr->flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u) ? 1 : 0;
    vpu_estimate_dec_bytes(cr ? cr->codec_type : 0u,
                           cr ? cr->width : 0u,
                           cr ? cr->height : 0u,
                           is_p010, ext_mode,
                           out_is_4k, out_is_8k, out_is_heavy, NULL, out_est_bytes);
}

static int vpu_peer_disconnected(int cfd)
{
    if (cfd < 0) return 0;
    struct pollfd pfd;
    pfd.fd = cfd;
    pfd.events = 0;
    pfd.revents = 0;
    int prc = poll(&pfd, 1, 0);
    return (prc > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) ? 1 : 0;
}

static uint64_t vpu_sum_hw_ext_pool_bytes(struct dijun_vpu_hw_session *hw_sess)
{
    if (!hw_sess) return 0ULL;
    uint64_t total = 0ULL;
    pthread_mutex_lock(&hw_sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &hw_sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE && sl->local_fd >= 0) {
            total = vpu_sat_add_u64(total, (uint64_t)sl->size);
        }
    }
    pthread_mutex_unlock(&hw_sess->buf_mu);
    return total;
}

static uint64_t vpu_slot_eff_dec_bytes_locked(const struct vpu_ipc_session_slot *sl)
{
    uint64_t reg_plus_int = (sl->reg_ext_bytes > 0ULL)
                                ? vpu_sat_add_u64(sl->reg_ext_bytes, sl->internal_cma_bytes)
                                : 0ULL;
    return (reg_plus_int > sl->reserved_dec_bytes) ? reg_plus_int : sl->reserved_dec_bytes;
}

static void vpu_snapshot_dec_usage_locked(const struct dijun_vpu_server_state *srv,
                                          int req_cfd,
                                          uint32_t *out_act_dec,
                                          uint32_t *out_act_4k,
                                          uint32_t *out_act_8k,
                                          uint64_t *out_used_bytes,
                                          uint32_t *out_other_owners,
                                          uint32_t *out_closing_other)
{
    uint32_t act = 0u, a4 = 0u, a8 = 0u, oth = 0u, cl_oth = 0u;
    /* P1-19: Retain CMA budget of cleared-slot orphaned sessions whose deferred destroy
     * has not yet completed on a stuck worker, plus in-slot orphaned sessions below. */
    uint64_t used = srv->orphan_pending_bytes;
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        const struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (!sl->in_use || sl->is_encoder) continue;
        if (sl->orphaned) {
            if (!sl->pool_torn_down) {
                used = vpu_sat_add_u64(used, vpu_slot_eff_dec_bytes_locked(sl));
            }
            continue;
        }
        if (sl->closing && sl->owner_cfd != req_cfd) cl_oth++;
        /* Keep closing sessions counted until VPU_JOB_DESTROY_SESSION finishes freeing
         * hw_dec_inst/dwl/DMA-BUFs (unless unreg_out_pool(0xFFFFFFFFu) already tore down HW). */
        if (sl->pool_torn_down) continue;
        act++;
        if (sl->is_4k_dec) a4++;
        if (sl->is_8k_dec) a8++;
        used = vpu_sat_add_u64(used, vpu_slot_eff_dec_bytes_locked(sl));
        if (!sl->closing && sl->owner_cfd != req_cfd) oth++;
    }
    if (out_act_dec) *out_act_dec = act;
    if (out_act_4k) *out_act_4k = a4;
    if (out_act_8k) *out_act_8k = a8;
    if (out_used_bytes) *out_used_bytes = used;
    if (out_other_owners) *out_other_owners = oth;
    if (out_closing_other) *out_closing_other = cl_oth;
}

static uint32_t vpu_count_active_orphans_locked(const struct dijun_vpu_server_state *srv)
{
    uint32_t cnt = srv->orphan_pending_cnt;
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (srv->sessions[i].in_use && srv->sessions[i].orphaned) {
            cnt++;
        }
    }
    return cnt;
}

static int vpu_pool_all_workers_stuck(const struct dijun_vpu_server_state *srv, uint32_t is_encoder)
{
    uint32_t w_base = is_encoder ? DIJUN_VPU_DEC_WORKERS : 0u;
    uint32_t w_cnt  = is_encoder ? DIJUN_VPU_ENC_WORKERS : DIJUN_VPU_DEC_WORKERS;
    uint32_t started_cnt = 0u, stuck_cnt = 0u;
    for (uint32_t k = 0u; k < w_cnt; k++) {
        const struct vpu_affinity_worker *w = &srv->workers[w_base + k];
        if (!w->started) continue;
        started_cnt++;
        if (__atomic_load_n(&w->stuck, __ATOMIC_ACQUIRE) != 0) {
            stuck_cnt++;
        }
    }
    return (started_cnt > 0u && stuck_cnt == started_cnt) ? 1 : 0;
}

/* Exact per-resource usage owned by the requesting synchronous SEQPACKET client itself.
 * Used to fast-reject guaranteed self-deadlocks (including AB-BA deadlocks when another
 * client holds an unrelated stream or is waiting in the FIFO queue). */
static void vpu_snapshot_self_dec_locked(const struct dijun_vpu_server_state *srv,
                                         int req_cfd,
                                         uint32_t *out_self_total_slots,
                                         uint32_t *out_self_dec,
                                         uint32_t *out_self_4k,
                                         uint32_t *out_self_8k,
                                         uint64_t *out_self_used_bytes,
                                         uint32_t *out_self_reapable)
{
    uint32_t stot = 0u, sdec = 0u, s4 = 0u, s8 = 0u, sreap = 0u;
    uint64_t sused = 0ULL;
    if (req_cfd >= 0) {
        for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
            const struct vpu_ipc_session_slot *sl = &srv->sessions[i];
            if (!sl->in_use || sl->closing || sl->owner_cfd != req_cfd) continue;
            stot++;
            if (sl->is_encoder || sl->pool_torn_down || sl->orphaned) continue;
            sdec++;
            if (sl->is_4k_dec) s4++;
            if (sl->is_8k_dec) s8++;
            sused = vpu_sat_add_u64(sused, vpu_slot_eff_dec_bytes_locked(sl));
            if (srv->dec_idle_reap_ms > 0u && sl->active_ops == 0u &&
                sl->consec_timeouts == 0u && sl->hw_sess &&
                __atomic_load_n(&srv->workers[sl->worker_idx].stuck, __ATOMIC_ACQUIRE) == 0) {
                uint64_t em = __atomic_load_n(&sl->hw_sess->dec_pics_emitted, __ATOMIC_ACQUIRE);
                if (em == 0ULL && sl->hw_sess->hw_dec_in_flight == 0u) sreap++;
            }
        }
    }
    if (out_self_total_slots) *out_self_total_slots = stot;
    if (out_self_dec) *out_self_dec = sdec;
    if (out_self_4k) *out_self_4k = s4;
    if (out_self_8k) *out_self_8k = s8;
    if (out_self_used_bytes) *out_self_used_bytes = sused;
    if (out_self_reapable) *out_self_reapable = sreap;
}

static void vpu_update_dec_peaks_locked(struct dijun_vpu_server_state *srv)
{
    uint32_t act = 0u, a4 = 0u;
    uint64_t used = 0ULL;
    vpu_snapshot_dec_usage_locked(srv, -1, &act, &a4, NULL, &used, NULL, NULL);
    if (act > srv->stat_dec_peak_active) srv->stat_dec_peak_active = act;
    if (a4 > srv->stat_dec_peak_4k) srv->stat_dec_peak_4k = a4;
    if (used > srv->stat_dec_peak_bytes) srv->stat_dec_peak_bytes = used;
}

static void vpu_clear_session_slot_locked(struct vpu_ipc_session_slot *sl)
{
    if (!sl) return;
    sl->active_ops = 0u;
    sl->closing = 0;
    sl->pool_torn_down = 0;
    sl->long_idle_logged = 0;
    sl->orphaned = 0;
    sl->consec_timeouts = 0u;
    sl->owner_cfd = -1;
    sl->id = 0u;
    sl->is_encoder = 0u;
    sl->codec_type = 0u;
    sl->create_flags = 0u;
    sl->width = 0u;
    sl->height = 0u;
    sl->bit_depth = 0u;
    sl->is_4k_dec = 0;
    sl->is_8k_dec = 0;
    sl->internal_cma_bytes = 0ULL;
    sl->reserved_dec_bytes = 0ULL;
    sl->reg_ext_bytes = 0ULL;
    sl->last_active_ms = 0ULL;
    sl->hw_sess = NULL;
    sl->in_use = 0;
}

static void vpu_waiter_enqueue_locked(struct dijun_vpu_server_state *srv,
                                      struct vpu_dec_waiter *w)
{
    w->prev = srv->wait_tail;
    w->next = NULL;
    if (srv->wait_tail) {
        srv->wait_tail->next = w;
    } else {
        srv->wait_head = w;
    }
    srv->wait_tail = w;
}

static void vpu_waiter_remove_locked(struct dijun_vpu_server_state *srv,
                                     struct vpu_dec_waiter *w)
{
    if (w->prev) {
        w->prev->next = w->next;
    } else if (srv->wait_head == w) {
        srv->wait_head = w->next;
    }
    if (w->next) {
        w->next->prev = w->prev;
    } else if (srv->wait_tail == w) {
        srv->wait_tail = w->prev;
    }
    w->prev = NULL;
    w->next = NULL;
}

static int vpu_waiter_has_earlier_peer_ex_locked(const struct dijun_vpu_server_state *srv,
                                                 const struct vpu_dec_waiter *self,
                                                 int req_is_4k, int req_is_8k,
                                                 int req_is_cma_gated,
                                                 uint64_t req_est_bytes,
                                                 uint32_t act_4k, uint32_t act_8k)
{
    for (const struct vpu_dec_waiter *w = srv->wait_head; w != NULL && w != self; w = w->next) {
        if (w->is_cma_gated && w->blocked_by_cma_low && !req_is_cma_gated) {
            /* A 4K/8K/P010 waiter blocked on cma_low must not HoL-block 8-bit <=1080p decoders. */
            continue;
        }
        if (req_is_8k && w->is_8k) return 1;
        /* An 8K waiter (which also has is_4k==1) blocked on max_8k must not block a 4K request. */
        if (w->is_8k && !req_is_8k && act_8k >= srv->max_concurrent_8k_dec) continue;
        if (req_is_4k && w->is_4k) return 1;
        if (w->est_bytes <= req_est_bytes) {
            if (w->is_4k && !req_is_4k && act_4k >= srv->max_concurrent_4k_dec) continue;
            return 1;
        }
    }
    return 0;
}

__attribute__((unused))
static int vpu_waiter_has_earlier_peer_locked(const struct dijun_vpu_server_state *srv,
                                              const struct vpu_dec_waiter *self,
                                              int req_is_4k, int req_is_8k,
                                              uint64_t req_est_bytes,
                                              uint32_t act_4k, uint32_t act_8k)
{
    return vpu_waiter_has_earlier_peer_ex_locked(srv, self, req_is_4k, req_is_8k,
                                                 (req_is_4k || req_is_8k) ? 1 : 0,
                                                 req_est_bytes, act_4k, act_8k);
}

static void vpu_arm_enomem_backoff_locked(struct dijun_vpu_server_state *srv, uint64_t now_ms)
{
    if (!srv) return;
    srv->stat_dec_hw_enomem_events++;
    if (srv->dec_enomem_backoff_ms == 0u) return;
    uint64_t until_ms = vpu_sat_add_u64(now_ms, (uint64_t)srv->dec_enomem_backoff_ms);
    if (!srv->hw_enomem_backoff_active ||
        now_ms < srv->hw_enomem_backoff_set_ms ||
        now_ms >= srv->hw_enomem_backoff_until_ms ||
        until_ms > srv->hw_enomem_backoff_until_ms) {
        srv->hw_enomem_backoff_set_ms = now_ms;
        srv->hw_enomem_backoff_until_ms = until_ms;
        srv->hw_enomem_backoff_active = 1;
    }
}

static uint64_t vpu_enomem_backoff_rem_ms_locked(struct dijun_vpu_server_state *srv,
                                                 uint64_t now_ms)
{
    if (!srv || !srv->hw_enomem_backoff_active) return 0ULL;
    if (now_ms < srv->hw_enomem_backoff_set_ms ||
        now_ms >= srv->hw_enomem_backoff_until_ms) {
        srv->hw_enomem_backoff_active = 0;
        srv->hw_enomem_backoff_set_ms = 0ULL;
        srv->hw_enomem_backoff_until_ms = 0ULL;
        return 0ULL;
    }
    uint64_t rem = srv->hw_enomem_backoff_until_ms - now_ms;
    if (rem > (uint64_t)srv->dec_enomem_backoff_ms) {
        srv->hw_enomem_backoff_active = 0;
        srv->hw_enomem_backoff_set_ms = 0ULL;
        srv->hw_enomem_backoff_until_ms = 0ULL;
        return 0ULL;
    }
    return rem;
}

static void vpu_log_hw_enomem_backoff(const char *stage, uint32_t w, uint32_t h,
                                      int rc, uint32_t backoff_ms,
                                      uint32_t act_dec, uint64_t used_b)
{
    struct vpu_meminfo_snap snap;
    (void)vpu_read_meminfo_snapshot(&snap);
    char cma_s[24], avail_s[24];
    const char *cma_mb = vpu_fmt_opt_mb(cma_s, sizeof(cma_s),
                                        snap.has_cma_free, snap.cma_free_bytes);
    const char *avail_mb = vpu_fmt_opt_mb(avail_s, sizeof(avail_s),
                                          snap.has_mem_avail, snap.mem_avail_bytes);
    vpu_diag_logf("dec_hw_enomem_backoff: stage=%s %ux%u rc=%d backoff_ms=%u act=%u used_mb=%llu cma_free_mb=%s mem_avail_mb=%s",
                  stage ? stage : "unknown", w, h, rc, backoff_ms, act_dec,
                  (unsigned long long)(used_b / DIJUN_VPU_MIB), cma_mb, avail_mb);
}

struct vpu_long_idle_evt {
    uint32_t sid;
    uint32_t codec_type;
    uint32_t width;
    uint32_t height;
    uint32_t bit_depth;
    uint64_t idle_ms;
    uint64_t emitted;
    uint64_t eff_bytes;
};

/* Non-destructive one-shot diagnostic scanner for paused/long-idle decoders
 * (active_ops==0 && hw_dec_in_flight==0 && emitted>0 && idle >= dec_long_idle_log_ms).
 * Logs strictly once per session outside srv->mu and NEVER kills or modifies playback. */
static uint32_t vpu_scan_log_long_idle_decoders(struct dijun_vpu_server_state *srv,
                                                uint64_t now_ms)
{
    if (!srv) return 0u;
    struct vpu_long_idle_evt evts[MAX_VPU_SESSIONS];
    uint32_t cnt = 0u;

    pthread_mutex_lock(&srv->mu);
    uint64_t thresh_ms = (uint64_t)srv->dec_long_idle_log_ms;
    if (thresh_ms == 0ULL) {
        pthread_mutex_unlock(&srv->mu);
        return 0u;
    }
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (!sl->in_use || sl->closing || sl->orphaned || sl->is_encoder || sl->pool_torn_down ||
            sl->long_idle_logged || sl->active_ops != 0u || sl->consec_timeouts != 0u ||
            !sl->hw_sess ||
            __atomic_load_n(&srv->workers[sl->worker_idx].stuck, __ATOMIC_ACQUIRE) != 0) {
            continue;
        }
        if (sl->last_active_ms == 0ULL || now_ms < sl->last_active_ms) continue;
        uint64_t age_ms = now_ms - sl->last_active_ms;
        if (age_ms < thresh_ms) continue;
        uint64_t emitted = __atomic_load_n(&sl->hw_sess->dec_pics_emitted, __ATOMIC_ACQUIRE);
        if (emitted == 0ULL || sl->hw_sess->hw_dec_in_flight != 0u) continue;
        sl->long_idle_logged = 1;
        srv->stat_dec_long_idle_logged++;
        evts[cnt].sid = sl->id;
        evts[cnt].codec_type = sl->codec_type;
        evts[cnt].width = sl->width;
        evts[cnt].height = sl->height;
        evts[cnt].bit_depth = sl->bit_depth;
        evts[cnt].idle_ms = age_ms;
        evts[cnt].emitted = emitted;
        evts[cnt].eff_bytes = vpu_slot_eff_dec_bytes_locked(sl);
        cnt++;
    }
    pthread_mutex_unlock(&srv->mu);

    for (uint32_t i = 0u; i < cnt; i++) {
        vpu_diag_logf("long_idle_dec: sid=%u codec=%u %ux%u bd=%u idle_ms=%llu emitted=%llu est_mb=%llu",
                      evts[i].sid, evts[i].codec_type, evts[i].width, evts[i].height,
                      evts[i].bit_depth, (unsigned long long)evts[i].idle_ms,
                      (unsigned long long)evts[i].emitted,
                      (unsigned long long)(evts[i].eff_bytes / DIJUN_VPU_MIB));
    }
    return cnt;
}

static struct vpu_ipc_session_slot *vpu_find_free_slot_locked(struct dijun_vpu_server_state *srv)
{
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (!srv->sessions[i].in_use) {
            return &srv->sessions[i];
        }
    }
    return NULL;
}

static int vpu_has_idle_reap_candidate_locked(const struct dijun_vpu_server_state *srv,
                                              uint64_t now_ms)
{
    if (!srv || srv->dec_idle_reap_ms == 0u) return 0;
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        const struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (!sl->in_use || sl->closing || sl->orphaned || sl->is_encoder ||
            sl->active_ops != 0u || sl->consec_timeouts != 0u || !sl->hw_sess ||
            __atomic_load_n(&srv->workers[sl->worker_idx].stuck, __ATOMIC_ACQUIRE) != 0) {
            continue;
        }
        if (now_ms < sl->last_active_ms) continue;
        if ((now_ms - sl->last_active_ms) < (uint64_t)srv->dec_idle_reap_ms) continue;
        uint64_t emitted = __atomic_load_n(&sl->hw_sess->dec_pics_emitted, __ATOMIC_ACQUIRE);
        if (sl->pool_torn_down || (emitted == 0ULL && sl->hw_sess->hw_dec_in_flight == 0u)) {
            return 1;
        }
    }
    return 0;
}

/* Reap ONE strictly-abandoned idle decoder session (zero emitted frames or already
 * full-teardown) when dec_idle_reap_ms > 0 and admission is blocked. Never touches
 * paused playback sessions that have already decoded >=1 picture. */
static int vpu_try_reap_one_idle_decoder(struct dijun_vpu_server_state *srv, uint64_t now_ms)
{
    if (!srv || srv->dec_idle_reap_ms == 0u) return 0;
    struct vpu_ipc_session_slot *target = NULL;
    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    uint32_t reaped_sid = 0u;
    uint64_t idle_for = 0ULL;
    uint64_t slot_ob = 0ULL;

    pthread_mutex_lock(&srv->mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (!sl->in_use || sl->closing || sl->orphaned || sl->is_encoder ||
            sl->active_ops != 0u || sl->consec_timeouts != 0u || !sl->hw_sess ||
            __atomic_load_n(&srv->workers[sl->worker_idx].stuck, __ATOMIC_ACQUIRE) != 0) {
            continue;
        }
        if (now_ms < sl->last_active_ms) continue;
        uint64_t age = now_ms - sl->last_active_ms;
        if (age < (uint64_t)srv->dec_idle_reap_ms) continue;
        uint64_t emitted = __atomic_load_n(&sl->hw_sess->dec_pics_emitted, __ATOMIC_ACQUIRE);
        if (!sl->pool_torn_down && (emitted > 0ULL || sl->hw_sess->hw_dec_in_flight > 0u)) {
            continue;
        }
        sl->closing = 1;
        slot_ob = (!sl->is_encoder && !sl->pool_torn_down) ? vpu_slot_eff_dec_bytes_locked(sl) : 0ULL;
        hw_sess = sl->hw_sess;
        sl->hw_sess = NULL;
        widx = sl->worker_idx;
        reaped_sid = sl->id;
        idle_for = age;
        target = sl;
        break;
    }
    pthread_mutex_unlock(&srv->mu);

    if (!target) return 0;
    if (hw_sess) {
        struct vpu_work_job job;
        memset(&job, 0, sizeof(job));
        job.kind = VPU_JOB_DESTROY_SESSION;
        job.hw = &srv->hw;
        job.sess = hw_sess;
        job.orphan_counted = 1;
        job.orphan_bytes = slot_ob;
        int drc = submit_job_sync(srv, widx, &job);
        if (drc == -ETIMEDOUT) {
            pthread_mutex_lock(&srv->mu);
            srv->stat_worker_job_timeouts++;
            srv->stat_dec_orphaned++;
            vpu_clear_session_slot_locked(target);
            pthread_cond_broadcast(&srv->sess_cv);
            pthread_mutex_unlock(&srv->mu);
            vpu_diag_logf("dec_session_orphaned: sid=%u worker=%u reason=idle_reap_destroy_timeout",
                          reaped_sid, widx);
            return 1;
        }
    }
    pthread_mutex_lock(&srv->mu);
    vpu_clear_session_slot_locked(target);
    srv->stat_dec_idle_reaped++;
    pthread_cond_broadcast(&srv->sess_cv);
    pthread_mutex_unlock(&srv->mu);
    vpu_diag_logf("dec_idle_reap: sid=%u idle_ms=%llu", reaped_sid, (unsigned long long)idle_for);
    return 1;
}

static void vpu_server_init_budget_config(struct dijun_vpu_server_state *srv)
{
    struct vpu_meminfo_snap init_snap;
    int snap_ok = vpu_read_meminfo_snapshot(&init_snap);

    uint64_t budget_b = DIJUN_VPU_DEFAULT_DEC_BUDGET_BYTES;
    if (snap_ok && init_snap.has_cma_total && init_snap.cma_total_bytes > 0ULL) {
        uint64_t auto_b = (init_snap.cma_total_bytes / 4ULL) * 3ULL;
        /* #7C-2: When abundant system RAM is available (>= 3 GiB MemAvailable, e.g. 16 GiB dijun),
         * VC8000D external zero-copy buffers allocate from system-uncached heap rather than CMA.
         * Expand auto budget to at least 960 MiB so 2x background 4K thumbnails never starve a
         * 3rd foreground 4K video preview preroll frame. */
        if (init_snap.has_mem_avail &&
            init_snap.mem_avail_bytes >= (3072ULL * DIJUN_VPU_MIB) &&
            auto_b < DIJUN_VPU_DEFAULT_DEC_BUDGET_BYTES) {
            auto_b = DIJUN_VPU_DEFAULT_DEC_BUDGET_BYTES;
        }
        if (auto_b < DIJUN_VPU_AUTO_MIN_DEC_BUDGET_BYTES) auto_b = DIJUN_VPU_AUTO_MIN_DEC_BUDGET_BYTES;
        if (auto_b > DIJUN_VPU_AUTO_MAX_DEC_BUDGET_BYTES) auto_b = DIJUN_VPU_AUTO_MAX_DEC_BUDGET_BYTES;
        budget_b = auto_b;
    }
    uint64_t env_val = 0ULL;
    if (vpu_parse_env_u64("DIJUN_VPU_DEC_BUDGET_MB", &env_val) && env_val > 0ULL) {
        uint64_t req_b = (env_val <= (DIJUN_VPU_MAX_DEC_BUDGET_BYTES / DIJUN_VPU_MIB))
                             ? (env_val * DIJUN_VPU_MIB)
                             : DIJUN_VPU_MAX_DEC_BUDGET_BYTES;
        if (req_b < DIJUN_VPU_MIN_DEC_BUDGET_BYTES) req_b = DIJUN_VPU_MIN_DEC_BUDGET_BYTES;
        budget_b = req_b;
    }
    srv->dec_budget_bytes = budget_b;

    uint64_t floor_mb = DIJUN_VPU_DEFAULT_CMA_FREE_FLOOR_MB;
    if (vpu_parse_env_u64("DIJUN_VPU_CMA_FREE_FLOOR_MB", &env_val)) {
        floor_mb = (env_val <= 2048ULL) ? env_val : 2048ULL;
    }
    srv->cma_free_floor_bytes = floor_mb * DIJUN_VPU_MIB;

    uint64_t avail_floor_mb = DIJUN_VPU_DEFAULT_MEM_AVAIL_FLOOR_MB;
    if (vpu_parse_env_u64("DIJUN_VPU_MEM_AVAIL_FLOOR_MB", &env_val) && env_val > 0ULL) {
        if (env_val < (uint64_t)DIJUN_VPU_MIN_MEM_AVAIL_FLOOR_MB) {
            avail_floor_mb = (uint64_t)DIJUN_VPU_MIN_MEM_AVAIL_FLOOR_MB;
        } else if (env_val > (uint64_t)DIJUN_VPU_MAX_MEM_AVAIL_FLOOR_MB) {
            avail_floor_mb = (uint64_t)DIJUN_VPU_MAX_MEM_AVAIL_FLOOR_MB;
        } else {
            avail_floor_mb = env_val;
        }
    }
    srv->mem_avail_floor_bytes = avail_floor_mb * DIJUN_VPU_MIB;

    uint32_t max_4k = DIJUN_VPU_DEFAULT_MAX_4K_DEC;
    if (vpu_parse_env_u64("DIJUN_VPU_MAX_4K_DEC", &env_val) && env_val >= 1ULL) {
        max_4k = (env_val <= 16ULL) ? (uint32_t)env_val : 16u;
    }
    srv->max_concurrent_4k_dec = max_4k;

    uint32_t max_8k = DIJUN_VPU_DEFAULT_MAX_8K_DEC;
    if (vpu_parse_env_u64("DIJUN_VPU_MAX_8K_DEC", &env_val) && env_val >= 1ULL) {
        max_8k = (env_val <= 4ULL) ? (uint32_t)env_val : 4u;
    }
    srv->max_concurrent_8k_dec = max_8k;

    uint32_t max_conc = DIJUN_VPU_DEFAULT_MAX_CONC_DEC;
    if (vpu_parse_env_u64("DIJUN_VPU_MAX_CONCURRENT_DEC", &env_val) && env_val >= 1ULL) {
        max_conc = (env_val <= MAX_VPU_SESSIONS) ? (uint32_t)env_val : MAX_VPU_SESSIONS;
    }
    srv->max_concurrent_dec = max_conc;

    uint32_t wait_ms = DIJUN_VPU_DEFAULT_DEC_QUEUE_WAIT_MS;
    if (vpu_parse_env_u64("DIJUN_VPU_DEC_QUEUE_WAIT_MS", &env_val)) {
        wait_ms = (env_val <= DIJUN_VPU_MAX_DEC_QUEUE_WAIT_MS)
                      ? (uint32_t)env_val
                      : DIJUN_VPU_MAX_DEC_QUEUE_WAIT_MS;
    }
    srv->dec_queue_wait_ms = wait_ms;

    uint32_t reap_ms = 0u;
    if (vpu_parse_env_u64("DIJUN_VPU_DEC_IDLE_REAP_MS", &env_val)) {
        reap_ms = (env_val <= 3600000ULL) ? (uint32_t)env_val : 3600000u;
    }
    srv->dec_idle_reap_ms = reap_ms;

    uint32_t backoff_ms = DIJUN_VPU_DEFAULT_ENOMEM_BACKOFF_MS;
    if (vpu_parse_env_u64("DIJUN_VPU_ENOMEM_BACKOFF_MS", &env_val)) {
        backoff_ms = (env_val <= DIJUN_VPU_MAX_ENOMEM_BACKOFF_MS)
                         ? (uint32_t)env_val
                         : DIJUN_VPU_MAX_ENOMEM_BACKOFF_MS;
    }
    srv->dec_enomem_backoff_ms = backoff_ms;

    uint32_t long_idle_ms = DIJUN_VPU_DEFAULT_LONG_IDLE_DEC_MS;
    if (vpu_parse_env_u64("DIJUN_VPU_LONG_IDLE_DEC_MS", &env_val)) {
        long_idle_ms = (env_val <= DIJUN_VPU_MAX_LONG_IDLE_DEC_MS)
                           ? (uint32_t)env_val
                           : DIJUN_VPU_MAX_LONG_IDLE_DEC_MS;
    }
    srv->dec_long_idle_log_ms = long_idle_ms;

    uint32_t job_tmo_ms = DIJUN_VPU_DEFAULT_JOB_TIMEOUT_MS;
    if (vpu_parse_env_u64("DIJUN_VPU_JOB_TIMEOUT_MS", &env_val)) {
        if (env_val < (uint64_t)DIJUN_VPU_MIN_JOB_TIMEOUT_MS) {
            job_tmo_ms = DIJUN_VPU_MIN_JOB_TIMEOUT_MS;
        } else if (env_val > (uint64_t)DIJUN_VPU_MAX_JOB_TIMEOUT_MS) {
            job_tmo_ms = DIJUN_VPU_MAX_JOB_TIMEOUT_MS;
        } else {
            job_tmo_ms = (uint32_t)env_val;
        }
    }
    srv->job_timeout_ms = job_tmo_ms;

    uint32_t stuck_lim = DIJUN_VPU_DEFAULT_STUCK_TIMEOUT_LIMIT;
    if (vpu_parse_env_u64("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT", &env_val) && env_val >= 1ULL) {
        stuck_lim = (env_val <= (uint64_t)DIJUN_VPU_MAX_STUCK_TIMEOUT_LIMIT)
                        ? (uint32_t)env_val
                        : DIJUN_VPU_MAX_STUCK_TIMEOUT_LIMIT;
    }
    srv->dec_stuck_timeout_limit = stuck_lim;

    uint32_t max_orph = DIJUN_VPU_DEFAULT_MAX_ORPHANS;
    if (vpu_parse_env_u64("DIJUN_VPU_MAX_ORPHANS", &env_val) && env_val >= 1ULL) {
        max_orph = (env_val <= (uint64_t)MAX_VPU_SESSIONS) ? (uint32_t)env_val : MAX_VPU_SESSIONS;
    }
    srv->max_active_orphans = max_orph;

    uint32_t join_tmo_ms = DIJUN_VPU_DEFAULT_JOIN_TIMEOUT_MS;
    if (vpu_parse_env_u64("DIJUN_VPU_JOIN_TIMEOUT_MS", &env_val)) {
        if (env_val < (uint64_t)DIJUN_VPU_MIN_JOIN_TIMEOUT_MS) {
            join_tmo_ms = DIJUN_VPU_MIN_JOIN_TIMEOUT_MS;
        } else if (env_val > (uint64_t)DIJUN_VPU_MAX_JOIN_TIMEOUT_MS) {
            join_tmo_ms = DIJUN_VPU_MAX_JOIN_TIMEOUT_MS;
        } else {
            join_tmo_ms = (uint32_t)env_val;
        }
    }
    srv->worker_join_timeout_ms = join_tmo_ms;
    srv->next_wait_ticket = 1ULL;
}

static void vpu_cond_deadline_ms(int use_monotonic, uint32_t delta_ms, struct timespec *out_ts)
{
    memset(out_ts, 0, sizeof(*out_ts));
    clockid_t cid = use_monotonic ? CLOCK_MONOTONIC : CLOCK_REALTIME;
    (void)clock_gettime(cid, out_ts);
    uint64_t add_ns = (uint64_t)delta_ms * 1000000ULL;
    uint64_t total_ns = (uint64_t)out_ts->tv_nsec + add_ns;
    out_ts->tv_sec += (time_t)(total_ns / 1000000000ULL);
    out_ts->tv_nsec = (long)(total_ns % 1000000000ULL);
}

static void vpu_server_init_ext(struct dijun_vpu_server_state *srv,
                                const struct dijun_vpu_sys_ops *sys_ops,
                                const struct dijun_vpu_hw_ops *hw_ops)
{
    memset(srv, 0, sizeof(*srv));
    pthread_mutex_init(&srv->mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    if (pthread_condattr_setclock(&ca, CLOCK_MONOTONIC) == 0) {
        srv->sess_cv_monotonic = 1;
    }
    pthread_cond_init(&srv->sess_cv, &ca);
    pthread_condattr_destroy(&ca);
    pthread_mutex_init(&srv->client_mu, NULL);
    pthread_cond_init(&srv->client_cv, NULL);
    for (size_t i = 0u; i < DIJUN_VPU_MAX_CLIENTS; i++) {
        srv->clients[i].cfd = -1;
    }
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        srv->sessions[i].owner_cfd = -1;
    }
    srv->next_session_id = 1u;
    srv->next_buf_id = 1u;
    vpu_server_init_budget_config(srv);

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
        pthread_condattr_t wca;
        pthread_condattr_init(&wca);
        if (pthread_condattr_setclock(&wca, CLOCK_MONOTONIC) == 0) {
            w->q_cv_monotonic = 1;
        }
        pthread_cond_init(&w->q_cv, &wca);
        pthread_condattr_destroy(&wca);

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
        uint32_t sid = 0u;
        int was_orphaned = 0;
        int deferred_orphan = 0;
        int shutting_down_snap = 0;
        uint64_t slot_ob = 0ULL;

        pthread_mutex_lock(&srv->mu);
        shutting_down_snap = srv->shutting_down;
        for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
            struct vpu_ipc_session_slot *sl = &srv->sessions[i];
            if (sl->in_use && !sl->closing && (cfd < 0 || sl->owner_cfd == cfd)) {
                sl->closing = 1;
                sid = sl->id;
                widx = sl->worker_idx;
                was_orphaned = sl->orphaned;
                if (sl->active_ops > 0u) {
                    struct timespec dl;
                    vpu_cond_deadline_ms(srv->sess_cv_monotonic, srv->job_timeout_ms, &dl);
                    while (sl->active_ops > 0u) {
                        if (pthread_cond_timedwait(&srv->sess_cv, &srv->mu, &dl) == ETIMEDOUT) {
                            break;
                        }
                    }
                }
                if (sl->active_ops > 0u) {
                    if (!sl->orphaned) {
                        sl->orphaned = 1;
                        srv->stat_dec_orphaned++;
                    }
                    sl->owner_cfd = -1;
                    pthread_cond_broadcast(&srv->sess_cv);
                    deferred_orphan = 1;
                    target = sl;
                    break;
                }
                slot_ob = (!sl->is_encoder && !sl->pool_torn_down) ? vpu_slot_eff_dec_bytes_locked(sl) : 0ULL;
                hw_sess = sl->hw_sess;
                sl->hw_sess = NULL;
                target = sl;
                break;
            }
        }
        pthread_mutex_unlock(&srv->mu);
        if (!target) break;
        if (deferred_orphan) {
            vpu_diag_logf("dec_session_orphaned: sid=%u worker=%u reason=reap_active_ops_timeout",
                          sid, widx);
            reaped++;
            continue;
        }

        int drc = 0;
        if (hw_sess) {
            if (shutting_down_snap &&
                __atomic_load_n(&srv->workers[widx].stuck, __ATOMIC_ACQUIRE) != 0) {
                vpu_account_orphan_add(srv, slot_ob);
                (void)enqueue_destroy_async_ex(srv, widx, hw_sess, 1, slot_ob);
                drc = -ETIMEDOUT;
            } else {
                struct vpu_work_job job;
                memset(&job, 0, sizeof(job));
                job.kind = VPU_JOB_DESTROY_SESSION;
                job.hw = &srv->hw;
                job.sess = hw_sess;
                job.orphan_counted = 1;
                job.orphan_bytes = slot_ob;
                drc = submit_job_sync(srv, widx, &job);
            }
        }

        pthread_mutex_lock(&srv->mu);
        if (drc == -ETIMEDOUT) {
            srv->stat_worker_job_timeouts++;
            if (!was_orphaned) {
                srv->stat_dec_orphaned++;
            }
        }
        vpu_clear_session_slot_locked(target);
        pthread_cond_broadcast(&srv->sess_cv);
        pthread_mutex_unlock(&srv->mu);
        if (drc == -ETIMEDOUT) {
            vpu_diag_logf("dec_session_orphaned: sid=%u worker=%u reason=reap_destroy_timeout",
                          sid, widx);
        }
        reaped++;
    }
    return reaped;
}

static void vpu_server_stop_and_drain_clients(struct dijun_vpu_server_state *srv)
{
    if (!srv) return;

    /* 1. Wake any decoder CMA FIFO waiters blocked on srv->sess_cv */
    pthread_mutex_lock(&srv->mu);
    srv->shutting_down = 1;
    pthread_cond_broadcast(&srv->sess_cv);
    pthread_mutex_unlock(&srv->mu);

    /* 2. Reject new clients, wake every active client socket via shutdown(SHUT_RDWR),
     *    and wait until all client threads and in-flight requests have exited. */
    pthread_t join_tids[DIJUN_VPU_MAX_CLIENTS];
    size_t join_cnt = 0u;

    pthread_mutex_lock(&srv->client_mu);
    __atomic_store_n(&srv->clients_stopping, 1, __ATOMIC_RELEASE);
    for (size_t i = 0u; i < DIJUN_VPU_MAX_CLIENTS; i++) {
        if (srv->clients[i].in_use && srv->clients[i].cfd >= 0) {
            (void)shutdown(srv->clients[i].cfd, SHUT_RDWR);
        }
    }
    while (srv->active_clients > 0u || srv->inflight_client_reqs > 0u) {
        pthread_cond_wait(&srv->client_cv, &srv->client_mu);
    }
    for (size_t i = 0u; i < DIJUN_VPU_MAX_CLIENTS; i++) {
        if (srv->clients[i].in_use) {
            join_tids[join_cnt++] = srv->clients[i].tid;
            srv->clients[i].in_use = 0;
            srv->clients[i].exited = 0;
            srv->clients[i].cfd = -1;
            srv->clients[i].inflight_req = 0u;
        }
    }
    pthread_mutex_unlock(&srv->client_mu);

    for (size_t i = 0u; i < join_cnt; i++) {
        (void)pthread_join(join_tids[i], NULL);
    }
}

/* Contract: if srv->workers_detached_cnt > 0u upon return, one or more affinity
 * worker threads remain alive and detached referencing srv (w->q_mu, w->q_cv,
 * w->exited, w->srv). Standalone callers MUST terminate immediately via _exit()
 * (bypassing exit() destructors and stack unwinding of srv). DIJUN_VPU_BRIDGE_EMBED
 * callers MUST NOT free(), destroy, or unwind the stack frame containing srv when
 * srv->workers_detached_cnt > 0u (unless a test explicitly unblocks and waits for
 * every detached worker's w->exited == 1 before teardown). */
static void vpu_server_destroy(struct dijun_vpu_server_state *srv)
{
    if (!srv) return;
    vpu_server_stop_and_drain_clients(srv);

    pthread_mutex_lock(&srv->mu);
    srv->shutting_down = 1;
    pthread_cond_broadcast(&srv->sess_cv);
    if (srv->active_waiters > 0u) {
        struct timespec dl;
        vpu_cond_deadline_ms(srv->sess_cv_monotonic, 500u, &dl);
        while (srv->active_waiters > 0u) {
            if (pthread_cond_timedwait(&srv->sess_cv, &srv->mu, &dl) == ETIMEDOUT) {
                break;
            }
        }
    }
    pthread_mutex_unlock(&srv->mu);
    (void)vpu_reap_client_sessions(srv, -1);

    for (uint32_t i = 0u; i < DIJUN_VPU_TOTAL_WORKERS; i++) {
        struct vpu_affinity_worker *w = &srv->workers[i];
        if (w->started) {
            pthread_mutex_lock(&w->q_mu);
            w->stop = 1;
            pthread_cond_broadcast(&w->q_cv);
            pthread_mutex_unlock(&w->q_mu);
        }
    }

    uint32_t join_budget = srv->worker_join_timeout_ms
                               ? srv->worker_join_timeout_ms
                               : DIJUN_VPU_DEFAULT_JOIN_TIMEOUT_MS;
    uint64_t join_end_ms = vpu_monotonic_ms() + (uint64_t)join_budget;
    for (uint32_t i = 0u; i < DIJUN_VPU_TOTAL_WORKERS; i++) {
        struct vpu_affinity_worker *w = &srv->workers[i];
        if (w->started) {
            pthread_mutex_lock(&w->q_mu);
            while (!w->exited) {
                uint64_t now_j = vpu_monotonic_ms();
                if (now_j >= join_end_ms) {
                    break;
                }
                uint32_t rem = (uint32_t)(join_end_ms - now_j);
                struct timespec dl;
                vpu_cond_deadline_ms(w->q_cv_monotonic, rem, &dl);
                int wrc = pthread_cond_timedwait(&w->q_cv, &w->q_mu, &dl);
                if (wrc == ETIMEDOUT && !w->exited) {
                    break;
                }
            }
            int did_exit = w->exited;
            if (!did_exit) {
                w->detached = 1;
            }
            pthread_mutex_unlock(&w->q_mu);
            if (did_exit) {
                pthread_join(w->tid, NULL);
                w->started = 0;
                pthread_cond_destroy(&w->q_cv);
                pthread_mutex_destroy(&w->q_mu);
            } else {
                /* P1-19: Worker wedged in ioctl — detach so shutdown never hangs permanently. */
                pthread_detach(w->tid);
                w->started = 0;
                srv->workers_detached_cnt++;
                vpu_diag_logf("worker_join_timeout_detached: worker=%u timeout_ms=%u",
                              i, join_budget);
            }
        } else {
            pthread_cond_destroy(&w->q_cv);
            pthread_mutex_destroy(&w->q_mu);
        }
    }

    if (srv->workers_detached_cnt == 0u) {
        dijun_vpu_hw_ctx_destroy(&srv->hw);
        pthread_cond_destroy(&srv->client_cv);
        pthread_mutex_destroy(&srv->client_mu);
        pthread_cond_destroy(&srv->sess_cv);
        pthread_mutex_destroy(&srv->mu);
    }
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
        if (sl->in_use && !sl->closing && !sl->orphaned && sl->id == sid && sl->hw_sess != NULL) {
            sl->active_ops++;
            sl->last_active_ms = vpu_monotonic_ms();
            found = sl;
            if (out_hw_sess) *out_hw_sess = sl->hw_sess;
            if (out_widx) *out_widx = sl->worker_idx;
            break;
        }
    }
    pthread_mutex_unlock(&srv->mu);
    return found;
}

static void vpu_note_slot_job_result(struct dijun_vpu_server_state *srv,
                                     struct vpu_ipc_session_slot *sl,
                                     uint32_t widx, int rc)
{
    if (!srv || !sl) return;
    int emit_orphan = 0;
    uint32_t sid = 0u;
    uint32_t cnt = 0u;
    pthread_mutex_lock(&srv->mu);
    if (rc == -ETIMEDOUT) {
        srv->stat_worker_job_timeouts++;
        sl->consec_timeouts++;
        if (!sl->is_encoder && !sl->orphaned &&
            sl->consec_timeouts >= srv->dec_stuck_timeout_limit) {
            sl->orphaned = 1;
            srv->stat_dec_orphaned++;
            sid = sl->id;
            cnt = sl->consec_timeouts;
            emit_orphan = 1;
            pthread_cond_broadcast(&srv->sess_cv);
        }
    } else if (sl->consec_timeouts != 0u) {
        sl->consec_timeouts = 0u;
    }
    pthread_mutex_unlock(&srv->mu);
    if (emit_orphan) {
        vpu_diag_logf("dec_session_orphaned: sid=%u worker=%u consec_timeouts=%u reason=timeout_limit",
                      sid, widx, cnt);
    }
}

static void release_session_slot(struct dijun_vpu_server_state *srv,
                                 struct vpu_ipc_session_slot *sl)
{
    if (!srv || !sl) return;
    struct dijun_vpu_hw_session *deferred_hw = NULL;
    uint32_t deferred_widx = 0u;
    uint64_t deferred_ob = 0ULL;
    pthread_mutex_lock(&srv->mu);
    if (sl->active_ops > 0u) sl->active_ops--;
    sl->last_active_ms = vpu_monotonic_ms();
    if (sl->active_ops == 0u && sl->closing) {
        if (sl->orphaned && sl->owner_cfd == -1) {
            deferred_hw = sl->hw_sess;
            deferred_widx = sl->worker_idx;
            deferred_ob = (!sl->is_encoder && !sl->pool_torn_down)
                              ? vpu_slot_eff_dec_bytes_locked(sl) : 0ULL;
            if (deferred_hw) {
                srv->orphan_pending_cnt++;
                srv->orphan_pending_bytes = vpu_sat_add_u64(srv->orphan_pending_bytes, deferred_ob);
            }
            sl->hw_sess = NULL;
            vpu_clear_session_slot_locked(sl);
        }
        pthread_cond_broadcast(&srv->sess_cv);
    }
    pthread_mutex_unlock(&srv->mu);
    if (deferred_hw) {
        (void)enqueue_destroy_async_ex(srv, deferred_widx, deferred_hw, 1, deferred_ob);
    }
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
    uint32_t heap_used = DIJUN_VPU_HEAP_NONE;
    int rc = dijun_vpu_alloc_dmabuf_with_ops(&srv->hw.sys_ops, ar.size, &out_fd, &heap_used);
    if (rc != 0 || out_fd < 0) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, rc ? rc : -ENOMEM);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct dijun_vpu_alloc_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.size = (ar.size + 4095u) & ~4095u;
    /* P0-3-C (R2): Forward exact DIJUN_VPU_HEAP_* enum (4=system-uncached, 3=system-cached, 2=memfd; 1=legacy-cached). */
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

    int req_is_4k = 0, req_is_8k = 0, req_is_heavy = 0;
    int req_is_p010 = 0;
    uint64_t req_internal_bytes = 0ULL;
    uint64_t req_est_bytes = 0ULL;
    if (!cr.is_encoder) {
        req_is_p010 = (cr.bit_depth == 10u ||
                       dijun_vpu_fmt_is_p010(cr.color_format) != 0u ||
                       (cr.codec_type == DIJUN_VPU_CODEC_HEVC && (cr.profile & 0xFFFFu) == 2u))
                          ? 1 : 0;
        vpu_estimate_dec_bytes(cr.codec_type, cr.width, cr.height, req_is_p010,
                               (cr.flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u,
                               &req_is_4k, &req_is_8k, &req_is_heavy,
                               &req_internal_bytes, &req_est_bytes);
    }

    struct vpu_ipc_session_slot *slot = NULL;
    int admit_err = 0;
    int peer_dead = 0;
    uint32_t act_dec_after = 0u;

    if (cr.is_encoder) {
        /* Encoders (camera 4K60 / screen recorder) bypass decoder thumbnail CMA queue. */
        pthread_mutex_lock(&srv->mu);
        if (vpu_pool_all_workers_stuck(srv, 1u) ||
            vpu_count_active_orphans_locked(srv) >= srv->max_active_orphans) {
            uint32_t oc = vpu_count_active_orphans_locked(srv);
            srv->stat_circuit_open_rejects++;
            pthread_mutex_unlock(&srv->mu);
            vpu_diag_logf("enc_circuit_open: orphans=%u max=%u", oc, srv->max_active_orphans);
            dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                   req->req_id, 0u, 0u, -EBUSY);
            return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
        }
        slot = vpu_find_free_slot_locked(srv);
        if (!slot) {
            pthread_mutex_unlock(&srv->mu);
            dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                   req->req_id, 0u, 0u, -ENOSPC);
            return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
        }
    } else {
        uint64_t wait_start_ms = vpu_monotonic_ms();
        uint64_t last_cma_sample_ms = 0ULL;
        struct vpu_meminfo_snap mem_snap;
        memset(&mem_snap, 0, sizeof(mem_snap));
        int mem_snap_sampled = 0;
        int req_cma_gated = (req_is_4k || req_is_8k || req_is_p010) ? 1 : 0;
        (void)req_is_heavy;

        (void)vpu_scan_log_long_idle_decoders(srv, wait_start_ms);

        pthread_mutex_lock(&srv->mu);
        uint64_t cma_floor_b = srv->cma_free_floor_bytes;
        pthread_mutex_unlock(&srv->mu);

        if (cma_floor_b > 0ULL && req_cma_gated) {
            (void)vpu_read_meminfo_snapshot(&mem_snap);
            mem_snap_sampled = 1;
            last_cma_sample_ms = wait_start_ms;
        }

        struct vpu_dec_waiter waiter;
        memset(&waiter, 0, sizeof(waiter));
        waiter.est_bytes = req_est_bytes;
        waiter.is_4k = req_is_4k;
        waiter.is_8k = req_is_8k;
        waiter.is_cma_gated = req_cma_gated;
        waiter.blocked_by_cma_low = 0;
        waiter.owner_cfd = cfd;
        int enqueued = 0;
        int counted_cma_wait = 0;
        int counted_enomem_wait = 0;
        int reap_miss_once = 0;

        int rej_kind = 0; /* 1=self_cfd, 2=timeout, 3=circuit_open */
        uint32_t rej_orphan_cnt = 0u;
        uint32_t rej_all_stuck = 0u;
        uint64_t rej_elapsed_ms = 0ULL;
        uint64_t rej_used_b = 0ULL;
        uint64_t rej_self_used_b = 0ULL;
        uint32_t rej_act_dec = 0u;
        uint32_t rej_act_4k = 0u;
        uint32_t rej_self_4k = 0u;
        int rej_cma_low = 0;
        int rej_enomem_backoff = 0;

        pthread_mutex_lock(&srv->mu);
        srv->active_waiters++;
        for (;;) {
            if (vpu_server_is_stopping_locked(srv)) {
                admit_err = -ESHUTDOWN;
                break;
            }
            if (enqueued && vpu_peer_disconnected(cfd)) {
                peer_dead = 1;
                admit_err = -EPIPE;
                break;
            }
            uint32_t act_dec = 0u, act_4k = 0u, act_8k = 0u, other_own = 0u, cl_other = 0u;
            uint64_t used_b = 0ULL;
            vpu_snapshot_dec_usage_locked(srv, cfd, &act_dec, &act_4k, &act_8k,
                                          &used_b, &other_own, &cl_other);
            uint32_t orphan_cnt = vpu_count_active_orphans_locked(srv);
            int all_stuck = vpu_pool_all_workers_stuck(srv, 0u);
            if (all_stuck || orphan_cnt >= srv->max_active_orphans) {
                srv->stat_dec_fast_reject++;
                srv->stat_circuit_open_rejects++;
                admit_err = -EBUSY;
                rej_kind = 3;
                rej_used_b = used_b;
                rej_act_dec = act_dec;
                rej_orphan_cnt = orphan_cnt;
                rej_all_stuck = (uint32_t)all_stuck;
                break;
            }
            int eff_cma_gated = (req_cma_gated || orphan_cnt > 0u) ? 1 : 0;
            if (eff_cma_gated && !mem_snap_sampled && srv->cma_free_floor_bytes > 0ULL) {
                pthread_mutex_unlock(&srv->mu);
                (void)vpu_read_meminfo_snapshot(&mem_snap);
                mem_snap_sampled = 1;
                last_cma_sample_ms = vpu_monotonic_ms();
                pthread_mutex_lock(&srv->mu);
                continue;
            }
            struct vpu_ipc_session_slot *free_sl = vpu_find_free_slot_locked(srv);

            uint64_t now_loop_ms = vpu_monotonic_ms();
            uint64_t backoff_rem_ms = vpu_enomem_backoff_rem_ms_locked(srv, now_loop_ms);
            int enomem_backoff = (backoff_rem_ms > 0ULL) ? 1 : 0;

            int over_slots = (free_sl == NULL) ? 1 : 0;
            int over_conc = (act_dec > 0u && act_dec >= srv->max_concurrent_dec) ? 1 : 0;
            int over_8k = (act_dec > 0u && req_is_8k && act_8k >= srv->max_concurrent_8k_dec) ? 1 : 0;
            int over_4k = (act_dec > 0u && req_is_4k && act_4k >= srv->max_concurrent_4k_dec) ? 1 : 0;
            int over_budget = ((act_dec > 0u || orphan_cnt > 0u) &&
                               (req_est_bytes > srv->dec_budget_bytes ||
                                used_b > srv->dec_budget_bytes - req_est_bytes)) ? 1 : 0;
            int mem_avail_low = (!mem_snap.has_mem_avail ||
                                 mem_snap.mem_avail_bytes < srv->mem_avail_floor_bytes) ? 1 : 0;
            int cma_low = ((act_dec > 0u || orphan_cnt > 0u) && eff_cma_gated &&
                           srv->cma_free_floor_bytes > 0ULL &&
                           mem_snap.has_cma_total && mem_snap.has_cma_free &&
                           mem_snap.cma_total_bytes > 0ULL &&
                           mem_snap.cma_free_bytes < srv->cma_free_floor_bytes &&
                           mem_avail_low) ? 1 : 0;
            int behind_peer = vpu_waiter_has_earlier_peer_ex_locked(
                                  srv, enqueued ? &waiter : NULL,
                                  req_is_4k, req_is_8k, req_cma_gated,
                                  req_est_bytes, act_4k, act_8k);

            if (!over_slots && !over_conc && !over_8k && !over_4k &&
                !over_budget && !cma_low && !enomem_backoff && !behind_peer) {
                if (vpu_peer_disconnected(cfd)) {
                    peer_dead = 1;
                    admit_err = -EPIPE;
                    break;
                }
                slot = free_sl;
                act_dec_after = act_dec + 1u;
                break;
            }

            if (!reap_miss_once && srv->dec_idle_reap_ms > 0u &&
                (over_slots || over_conc || over_8k || over_4k || over_budget ||
                 cma_low || enomem_backoff)) {
                uint64_t now_r = vpu_monotonic_ms();
                if (vpu_has_idle_reap_candidate_locked(srv, now_r)) {
                    uint64_t reap_cma_floor_b = srv->cma_free_floor_bytes;
                    pthread_mutex_unlock(&srv->mu);
                    int did_reap = vpu_try_reap_one_idle_decoder(srv, now_r);
                    if (reap_cma_floor_b > 0ULL && eff_cma_gated) {
                        (void)vpu_read_meminfo_snapshot(&mem_snap);
                        mem_snap_sampled = 1;
                        last_cma_sample_ms = now_r;
                    }
                    pthread_mutex_lock(&srv->mu);
                    reap_miss_once = did_reap ? 0 : 1;
                    /* Always re-snapshot under srv->mu after releasing the lock. */
                    continue;
                }
            }
            reap_miss_once = 0;

            /* Exact per-resource fast-reject when the same synchronous SEQPACKET client itself
             * already holds enough live sessions to make admission impossible even if every other
             * client closes immediately (prevents both single-client stalls and AB-BA deadlocks). */
            uint32_t self_tot = 0u, self_dec = 0u, self_4k = 0u, self_8k = 0u, self_reap = 0u;
            uint64_t self_used_b = 0ULL;
            vpu_snapshot_self_dec_locked(srv, cfd, &self_tot, &self_dec, &self_4k, &self_8k,
                                         &self_used_b, &self_reap);
            int self_impossible =
                ((over_slots && self_tot >= MAX_VPU_SESSIONS) ||
                 (over_conc && self_dec >= srv->max_concurrent_dec) ||
                 (over_8k && self_8k >= srv->max_concurrent_8k_dec) ||
                 (over_4k && self_4k >= srv->max_concurrent_4k_dec) ||
                 (over_budget && self_dec > 0u &&
                  (req_est_bytes > srv->dec_budget_bytes ||
                   self_used_b > srv->dec_budget_bytes - req_est_bytes)))
                    ? 1 : 0;
            (void)other_own;
            (void)cl_other;
            if (self_impossible && self_reap == 0u) {
                srv->stat_dec_fast_reject++;
                admit_err = over_slots ? -ENOSPC : -EBUSY;
                rej_kind = 1;
                rej_used_b = used_b;
                rej_self_used_b = self_used_b;
                rej_act_dec = act_dec;
                rej_act_4k = act_4k;
                rej_self_4k = self_4k;
                rej_cma_low = cma_low;
                rej_enomem_backoff = enomem_backoff;
                break;
            }

            if (vpu_peer_disconnected(cfd)) {
                peer_dead = 1;
                admit_err = -EPIPE;
                break;
            }

            uint64_t now_wait_ms = vpu_monotonic_ms();
            uint64_t elapsed_ms = (now_wait_ms >= wait_start_ms) ? (now_wait_ms - wait_start_ms) : 0ULL;
            if (srv->dec_queue_wait_ms == 0u || elapsed_ms >= (uint64_t)srv->dec_queue_wait_ms) {
                srv->stat_dec_queue_timeout++;
                admit_err = over_slots ? -ENOSPC : -EBUSY;
                rej_kind = 2;
                rej_elapsed_ms = elapsed_ms;
                rej_used_b = used_b;
                rej_act_dec = act_dec;
                rej_act_4k = act_4k;
                rej_cma_low = cma_low;
                rej_enomem_backoff = enomem_backoff;
                break;
            }

            if (cma_low && !counted_cma_wait) {
                srv->stat_dec_cma_low_waits++;
                counted_cma_wait = 1;
            }
            if (enomem_backoff && !counted_enomem_wait) {
                srv->stat_dec_enomem_backoff_waits++;
                counted_enomem_wait = 1;
            }

            if (!enqueued) {
                waiter.ticket = srv->next_wait_ticket++;
                waiter.is_cma_gated = eff_cma_gated;
                waiter.blocked_by_cma_low = cma_low;
                vpu_waiter_enqueue_locked(srv, &waiter);
                enqueued = 1;
                srv->stat_dec_queued++;

                uint64_t log_ticket = waiter.ticket;
                uint64_t log_used_b = used_b;
                uint64_t log_budget_b = srv->dec_budget_bytes;
                uint32_t log_act_dec = act_dec;
                uint32_t log_act_4k = act_4k;
                int log_cma_low = cma_low;
                int log_enomem_bo = enomem_backoff;
                pthread_mutex_unlock(&srv->mu);

                struct vpu_meminfo_snap log_snap = mem_snap;
                if (!mem_snap_sampled) {
                    (void)vpu_read_meminfo_snapshot(&log_snap);
                }
                char cma_s[24], avail_s[24];
                const char *cma_mb = vpu_fmt_opt_mb(cma_s, sizeof(cma_s),
                                                    log_snap.has_cma_free, log_snap.cma_free_bytes);
                const char *avail_mb = vpu_fmt_opt_mb(avail_s, sizeof(avail_s),
                                                      log_snap.has_mem_avail, log_snap.mem_avail_bytes);
                vpu_diag_logf("dec_budget_wait: ticket=%llu %ux%u est_mb=%llu used_mb=%llu budget_mb=%llu act=%u a4k=%u cma_low=%d enomem_backoff=%d cma_free_mb=%s mem_avail_mb=%s",
                              (unsigned long long)log_ticket, cr.width, cr.height,
                              (unsigned long long)(req_est_bytes / DIJUN_VPU_MIB),
                              (unsigned long long)(log_used_b / DIJUN_VPU_MIB),
                              (unsigned long long)(log_budget_b / DIJUN_VPU_MIB),
                              log_act_dec, log_act_4k, log_cma_low, log_enomem_bo,
                              cma_mb, avail_mb);

                pthread_mutex_lock(&srv->mu);
                /* Re-check admission after unlocking for diag I/O to avoid missed wakeups. */
                continue;
            }
            waiter.is_cma_gated = eff_cma_gated;
            waiter.blocked_by_cma_low = cma_low;

            uint32_t rem_ms = (elapsed_ms < (uint64_t)srv->dec_queue_wait_ms)
                                  ? (srv->dec_queue_wait_ms - (uint32_t)elapsed_ms)
                                  : 0u;
            uint32_t step_ms = (cma_low || enomem_backoff) ? 50u : 200u;
            if (enomem_backoff && backoff_rem_ms > 0ULL && backoff_rem_ms < (uint64_t)step_ms) {
                step_ms = (uint32_t)backoff_rem_ms;
            }
            if (step_ms > rem_ms) step_ms = rem_ms;
            if (step_ms == 0u) step_ms = 1u;
            struct timespec dl;
            vpu_cond_deadline_ms(srv->sess_cv_monotonic, step_ms, &dl);
            (void)pthread_cond_timedwait(&srv->sess_cv, &srv->mu, &dl);

            if (srv->cma_free_floor_bytes > 0ULL && eff_cma_gated &&
                !vpu_server_is_stopping_locked(srv) && !vpu_peer_disconnected(cfd)) {
                uint64_t now_s = vpu_monotonic_ms();
                if (cma_low || now_s < last_cma_sample_ms || (now_s - last_cma_sample_ms) >= 25ULL) {
                    pthread_mutex_unlock(&srv->mu);
                    (void)vpu_read_meminfo_snapshot(&mem_snap);
                    mem_snap_sampled = 1;
                    last_cma_sample_ms = now_s;
                    pthread_mutex_lock(&srv->mu);
                }
            }
        }
        if (enqueued) {
            vpu_waiter_remove_locked(srv, &waiter);
            if (srv->wait_head != NULL) {
                pthread_cond_broadcast(&srv->sess_cv);
            }
        }
        if (srv->active_waiters > 0u) srv->active_waiters--;
        if (srv->shutting_down && srv->active_waiters == 0u) {
            pthread_cond_broadcast(&srv->sess_cv);
        }
        uint64_t rej_budget_b = srv->dec_budget_bytes;
        if (!slot) {
            pthread_mutex_unlock(&srv->mu);
            if (peer_dead) {
                vpu_diag_logf("dec_budget_drop: reason=peer_closed %ux%u", cr.width, cr.height);
                return -1;
            }
            if (rej_kind != 0) {
                struct vpu_meminfo_snap log_snap = mem_snap;
                if (!mem_snap_sampled) {
                    (void)vpu_read_meminfo_snapshot(&log_snap);
                }
                char cma_s[24], avail_s[24];
                const char *cma_mb = vpu_fmt_opt_mb(cma_s, sizeof(cma_s),
                                                    log_snap.has_cma_free, log_snap.cma_free_bytes);
                const char *avail_mb = vpu_fmt_opt_mb(avail_s, sizeof(avail_s),
                                                      log_snap.has_mem_avail, log_snap.mem_avail_bytes);
                if (rej_kind == 1) {
                    vpu_diag_logf("dec_budget_reject: reason=self_cfd %ux%u est_mb=%llu used_mb=%llu self_mb=%llu budget_mb=%llu act=%u a4k=%u s4k=%u cma_free_mb=%s mem_avail_mb=%s",
                                  cr.width, cr.height,
                                  (unsigned long long)(req_est_bytes / DIJUN_VPU_MIB),
                                  (unsigned long long)(rej_used_b / DIJUN_VPU_MIB),
                                  (unsigned long long)(rej_self_used_b / DIJUN_VPU_MIB),
                                  (unsigned long long)(rej_budget_b / DIJUN_VPU_MIB),
                                  rej_act_dec, rej_act_4k, rej_self_4k,
                                  cma_mb, avail_mb);
                } else if (rej_kind == 3) {
                    vpu_diag_logf("dec_circuit_open: %ux%u orphans=%u all_stuck=%u used_mb=%llu budget_mb=%llu act=%u",
                                  cr.width, cr.height, rej_orphan_cnt, rej_all_stuck,
                                  (unsigned long long)(rej_used_b / DIJUN_VPU_MIB),
                                  (unsigned long long)(rej_budget_b / DIJUN_VPU_MIB),
                                  rej_act_dec);
                } else {
                    vpu_diag_logf("dec_budget_reject: reason=timeout %ux%u waited_ms=%llu est_mb=%llu used_mb=%llu budget_mb=%llu act=%u a4k=%u cma_low=%d enomem_backoff=%d cma_free_mb=%s mem_avail_mb=%s",
                                  cr.width, cr.height, (unsigned long long)rej_elapsed_ms,
                                  (unsigned long long)(req_est_bytes / DIJUN_VPU_MIB),
                                  (unsigned long long)(rej_used_b / DIJUN_VPU_MIB),
                                  (unsigned long long)(rej_budget_b / DIJUN_VPU_MIB),
                                  rej_act_dec, rej_act_4k, rej_cma_low, rej_enomem_backoff,
                                  cma_mb, avail_mb);
                }
            }
            dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                   req->req_id, 0u, 0u, admit_err ? admit_err : -EBUSY);
            return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
        }
    }

    uint32_t sid = srv->next_session_id++;
    if (sid == 0u) sid = srv->next_session_id++;
    /* Least-loaded affinity worker selection with round-robin tie-breaking so two
     * concurrent encoders (e.g. system screen recorder + camera 4K60) ALWAYS run on
     * separate dedicated encoder workers rather than colliding on the same queue. */
    uint32_t w_base = cr.is_encoder ? DIJUN_VPU_DEC_WORKERS : 0u;
    uint32_t w_cnt  = cr.is_encoder ? DIJUN_VPU_ENC_WORKERS : DIJUN_VPU_DEC_WORKERS;
    uint32_t rr_off = (cr.is_encoder ? (srv->rr_enc_worker++) : (srv->rr_dec_worker++)) % w_cnt;
    uint32_t widx = w_base + rr_off;
    uint32_t best_load = 0xFFFFFFFFu;
    for (uint32_t k = 0u; k < w_cnt; k++) {
        uint32_t cand = w_base + ((rr_off + k) % w_cnt);
        uint32_t load = 0u;
        for (size_t si = 0u; si < MAX_VPU_SESSIONS; si++) {
            if (srv->sessions[si].in_use && !srv->sessions[si].closing &&
                !srv->sessions[si].orphaned &&
                srv->sessions[si].worker_idx == cand) {
                load++;
            }
        }
        if (__atomic_load_n(&srv->workers[cand].stuck, __ATOMIC_ACQUIRE) != 0) {
            load += 1024u;
        }
        if (load < best_load) {
            best_load = load;
            widx = cand;
            if (load == 0u) break;
        }
    }
    if (best_load >= 1024u) {
        srv->stat_circuit_open_rejects++;
        if (!cr.is_encoder) srv->stat_dec_fast_reject++;
        pthread_mutex_unlock(&srv->mu);
        vpu_diag_logf("vpu_circuit_open: enc=%u all_workers_stuck=1", cr.is_encoder ? 1u : 0u);
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EBUSY);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->closing = 0;
    slot->pool_torn_down = 0;
    slot->active_ops = 1u;
    slot->id = sid;
    slot->owner_cfd = cfd;
    slot->worker_idx = widx;
    slot->is_encoder = cr.is_encoder ? 1u : 0u;
    slot->codec_type = cr.codec_type;
    slot->create_flags = cr.flags;
    slot->width = cr.width;
    slot->height = cr.height;
    slot->bit_depth = (cr.is_encoder
                           ? ((cr.bit_depth == 10u || dijun_vpu_fmt_is_p010(cr.color_format) != 0u) ? 10u : 8u)
                           : (req_is_p010 ? 10u : 8u));
    slot->is_4k_dec = cr.is_encoder ? 0 : req_is_4k;
    slot->is_8k_dec = cr.is_encoder ? 0 : req_is_8k;
    slot->internal_cma_bytes = cr.is_encoder ? 0ULL : req_internal_bytes;
    slot->reserved_dec_bytes = cr.is_encoder ? 0ULL : req_est_bytes;
    slot->reg_ext_bytes = 0ULL;
    slot->last_active_ms = vpu_monotonic_ms();
    if (!cr.is_encoder) {
        vpu_update_dec_peaks_locked(srv);
    }
    pthread_mutex_unlock(&srv->mu);

    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_CREATE_SESSION;
    job.hw = &srv->hw;
    job.create_req = cr;
    int rc = submit_job_sync(srv, widx, &job);

    if (rc != 0 || !job.out_sess) {
        int arm_enomem = (!cr.is_encoder && rc == -ENOMEM) ? 1 : 0;
        uint32_t bo_act = 0u, bo_ms = 0u;
        uint64_t bo_used_b = 0ULL;
        pthread_mutex_lock(&srv->mu);
        if (rc == -ETIMEDOUT) {
            srv->stat_worker_job_timeouts++;
        }
        vpu_clear_session_slot_locked(slot);
        if (arm_enomem) {
            vpu_arm_enomem_backoff_locked(srv, vpu_monotonic_ms());
            vpu_snapshot_dec_usage_locked(srv, -1, &bo_act, NULL, NULL, &bo_used_b, NULL, NULL);
            bo_ms = srv->dec_enomem_backoff_ms;
        }
        pthread_cond_broadcast(&srv->sess_cv);
        pthread_mutex_unlock(&srv->mu);
        if (arm_enomem) {
            vpu_log_hw_enomem_backoff("create_session", cr.width, cr.height,
                                      rc, bo_ms, bo_act, bo_used_b);
        }
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, rc ? rc : -ENODEV);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    job.out_sess->session_id = sid;
    job.create_resp.session_id = sid;
    job.create_resp.affinity_worker = widx;

    pthread_mutex_lock(&srv->mu);
    slot->hw_sess = job.out_sess;
    slot->last_active_ms = vpu_monotonic_ms();
    uint32_t log_is_enc = slot->is_encoder;
    pthread_mutex_unlock(&srv->mu);
    release_session_slot(srv, slot);

    vpu_diag_logf("create_session: sid=%u enc=%u codec=%u %ux%u hw=%u worker=%u flags=0x%x br=%u fps=%u est_mb=%llu act_dec=%u",
                  sid, log_is_enc, cr.codec_type, cr.width, cr.height,
                  job.create_resp.hw_session_active, widx, job.create_resp.active_flags,
                  cr.bitrate, cr.fps,
                  (unsigned long long)(req_est_bytes / DIJUN_VPU_MIB), act_dec_after);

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
    vpu_note_slot_job_result(srv, slot, widx, rc);
    if (rc == 0 &&
        ((job.proc_resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u ||
         dijun_vpu_fmt_is_p010(job.proc_resp.out_color_format) != 0u ||
         (job.proc_resp.out_width >= 3840u || job.proc_resp.out_height >= 3840u))) {
        pthread_mutex_lock(&srv->mu);
        if (!slot->is_encoder && !slot->pool_torn_down) {
            uint32_t nw = (job.proc_resp.out_width >= 16u && job.proc_resp.out_width <= 8192u)
                              ? job.proc_resp.out_width : slot->width;
            uint32_t nh = (job.proc_resp.out_height >= 16u && job.proc_resp.out_height <= 8192u)
                              ? job.proc_resp.out_height : slot->height;
            uint32_t nbd = (dijun_vpu_fmt_is_p010(job.proc_resp.out_color_format) != 0u)
                               ? 10u : slot->bit_depth;
            if (nw != slot->width || nh != slot->height || nbd != slot->bit_depth) {
                int i4 = 0, i8 = 0;
                uint64_t int_b = 0ULL, est_b = 0ULL;
                vpu_estimate_dec_bytes(slot->codec_type, nw, nh, (nbd == 10u),
                                       (slot->create_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u,
                                       &i4, &i8, NULL, &int_b, &est_b);
                slot->width = nw;
                slot->height = nh;
                slot->bit_depth = nbd;
                slot->is_4k_dec = i4;
                slot->is_8k_dec = i8;
                slot->internal_cma_bytes = int_b;
                slot->reserved_dec_bytes = est_b;
                vpu_update_dec_peaks_locked(srv);
            }
        }
        pthread_mutex_unlock(&srv->mu);
    }
    int proc_enomem_log = 0;
    uint32_t proc_bo_w = 0u, proc_bo_h = 0u, proc_bo_ms = 0u, proc_bo_act = 0u;
    uint64_t proc_bo_used_b = 0ULL;
    if (rc == -ENOMEM) {
        pthread_mutex_lock(&srv->mu);
        if (!slot->is_encoder) {
            vpu_arm_enomem_backoff_locked(srv, vpu_monotonic_ms());
            vpu_snapshot_dec_usage_locked(srv, -1, &proc_bo_act, NULL, NULL, &proc_bo_used_b, NULL, NULL);
            proc_bo_w = slot->width;
            proc_bo_h = slot->height;
            proc_bo_ms = srv->dec_enomem_backoff_ms;
            proc_enomem_log = 1;
        }
        pthread_mutex_unlock(&srv->mu);
    }
    release_session_slot(srv, slot);
    if (proc_enomem_log) {
        vpu_log_hw_enomem_backoff("process_frame", proc_bo_w, proc_bo_h,
                                  rc, proc_bo_ms, proc_bo_act, proc_bo_used_b);
    }

    if (rc != 0) {
        if (rc == -ESHUTDOWN || (job.proc_resp.out_flags & DIJUN_VPU_FLAG_THERMAL_STOP) != 0u) {
            if (is_v2_req) {
                dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                       req->req_id, 0u, (uint32_t)sizeof(job.proc_resp), rc);
                return dijun_vpu_send_msg(cfd, &rh, &job.proc_resp, NULL, 0u);
            }
            struct dijun_vpu_process_resp v1_err;
            memcpy(&v1_err, &job.proc_resp, sizeof(v1_err));
            dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                   req->req_id, 0u, (uint32_t)sizeof(v1_err), rc);
            return dijun_vpu_send_msg(cfd, &rh, &v1_err, NULL, 0u);
        }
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
        int frc = submit_job_sync(srv, widx, &job);
        vpu_note_slot_job_result(srv, slot, widx, frc);
        release_session_slot(srv, slot);
        if (frc == -ETIMEDOUT) {
            dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                   req->req_id, 0u, 0u, -ETIMEDOUT);
            return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
        }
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
    vpu_note_slot_job_result(srv, slot, widx, rc);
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
    vpu_note_slot_job_result(srv, slot, widx, rc);

    struct dijun_vpu_reg_buf_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        resp.registered = 1u;
        uint64_t reg_total = 0ULL;
        pthread_mutex_lock(&hw_sess->buf_mu);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            const struct dijun_ext_out_slot *esl = &hw_sess->ext_out_pool[i];
            if (esl->state != EXT_BUF_FREE && esl->local_fd >= 0) {
                reg_total = vpu_sat_add_u64(reg_total, (uint64_t)esl->size);
            }
            if (esl->state != EXT_BUF_FREE &&
                esl->pool_gen == rr.pool_gen &&
                esl->buf_id == rr.buf_id) {
                resp.slot_index = i;
                resp.iova = esl->iova;
            }
        }
        pthread_mutex_unlock(&hw_sess->buf_mu);
        pthread_mutex_lock(&srv->mu);
        slot->reg_ext_bytes = reg_total;
        if (!slot->is_encoder) {
            int was_torn = slot->pool_torn_down;
            int upg_p010 = (dijun_vpu_fmt_is_p010(rr.color_format) != 0u && slot->bit_depth != 10u) ? 1 : 0;
            uint32_t eff_bd = (upg_p010 || slot->bit_depth == 10u) ? 10u : 8u;
            uint32_t bpp = (eff_bd == 10u) ? 2u : 1u;
            uint32_t inf_w = (rr.stride_bytes >= 16u * bpp && rr.stride_bytes <= 32768u)
                                 ? (rr.stride_bytes / bpp) : 0u;
            uint32_t inf_h = (rr.slice_height >= 16u && rr.slice_height <= 8192u)
                                 ? rr.slice_height : 0u;
            uint32_t nw = slot->width;
            uint32_t nh = slot->height;
            int upg_dim = 0;
            if (inf_w >= 16u && inf_h >= 16u &&
                (uint64_t)rr.size >= (uint64_t)inf_w * (uint64_t)inf_h * (uint64_t)bpp * 3ULL / 2ULL) {
                if ((inf_w >= slot->width + 128u || inf_h >= slot->height + 64u) ||
                    (vpu_dims_is_4k(inf_w, inf_h) && !slot->is_4k_dec &&
                     (uint64_t)rr.size >= 3840ULL * 2160ULL * 3ULL / 2ULL)) {
                    if (inf_w > nw) nw = inf_w;
                    if (inf_h > nh) nh = inf_h;
                    upg_dim = (nw != slot->width || nh != slot->height) ? 1 : 0;
                }
            }
            if (was_torn || upg_p010 || upg_dim) {
                int i4 = 0, i8 = 0;
                uint64_t int_b = 0ULL, est_b = 0ULL;
                vpu_estimate_dec_bytes(slot->codec_type, nw, nh, (eff_bd == 10u), 1,
                                       &i4, &i8, NULL, &int_b, &est_b);
                slot->width = nw;
                slot->height = nh;
                slot->bit_depth = eff_bd;
                slot->is_4k_dec = i4;
                slot->is_8k_dec = i8;
                slot->internal_cma_bytes = int_b;
                if (was_torn || est_b > slot->reserved_dec_bytes) {
                    slot->reserved_dec_bytes = est_b;
                }
            }
        }
        slot->pool_torn_down = 0;
        slot->last_active_ms = vpu_monotonic_ms();
        vpu_update_dec_peaks_locked(srv);
        pthread_mutex_unlock(&srv->mu);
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
    vpu_note_slot_job_result(srv, slot, widx, rc);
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
    vpu_note_slot_job_result(srv, slot, widx, rc);

    struct dijun_vpu_unreg_pool_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (rc >= 0) {
        resp.unmapped_count = (uint32_t)rc;
        resp.active_pool_gen = hw_sess->active_pool_gen;
        uint64_t rem_reg = vpu_sum_hw_ext_pool_bytes(hw_sess);
        int hw_released = 0;
        if (ur.pool_gen == 0xFFFFFFFFu && rem_reg == 0ULL) {
            pthread_mutex_lock(&hw_sess->op_mu);
            hw_released = (hw_sess->hw_dec_inst == NULL && hw_sess->hw_dwl_inst == NULL) ? 1 : 0;
            pthread_mutex_unlock(&hw_sess->op_mu);
        }
        pthread_mutex_lock(&srv->mu);
        slot->reg_ext_bytes = rem_reg;
        slot->last_active_ms = vpu_monotonic_ms();
        if (ur.pool_gen == 0xFFFFFFFFu && rem_reg == 0ULL && hw_released) {
            /* Full-pool teardown verified hw_dec_inst/dwl and all DMA-BUF fds released;
             * return CMA budget immediately so the next queued thumbnail session starts now. */
            slot->pool_torn_down = 1;
            slot->internal_cma_bytes = 0ULL;
            slot->reserved_dec_bytes = 0ULL;
            slot->is_4k_dec = 0;
            slot->is_8k_dec = 0;
            pthread_cond_broadcast(&srv->sess_cv);
        }
        pthread_mutex_unlock(&srv->mu);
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
    uint32_t sid = 0u;
    int was_orphaned = 0;
    int deferred_orphan = 0;
    uint64_t slot_ob = 0ULL;

    pthread_mutex_lock(&srv->mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        struct vpu_ipc_session_slot *sl = &srv->sessions[i];
        if (sl->in_use && !sl->closing && sl->id == dr.session_id &&
            (sl->owner_cfd == cfd || cfd < 0)) {
            sl->closing = 1;
            sid = sl->id;
            widx = sl->worker_idx;
            was_orphaned = sl->orphaned;
            if (sl->active_ops > 0u) {
                struct timespec dl;
                vpu_cond_deadline_ms(srv->sess_cv_monotonic, srv->job_timeout_ms, &dl);
                while (sl->active_ops > 0u) {
                    if (pthread_cond_timedwait(&srv->sess_cv, &srv->mu, &dl) == ETIMEDOUT) {
                        break;
                    }
                }
            }
            if (sl->active_ops > 0u) {
                if (!sl->orphaned) {
                    sl->orphaned = 1;
                    srv->stat_dec_orphaned++;
                }
                sl->owner_cfd = -1;
                pthread_cond_broadcast(&srv->sess_cv);
                deferred_orphan = 1;
                target = sl;
                break;
            }
            slot_ob = (!sl->is_encoder && !sl->pool_torn_down) ? vpu_slot_eff_dec_bytes_locked(sl) : 0ULL;
            hw_sess = sl->hw_sess;
            sl->hw_sess = NULL;
            target = sl;
            break;
        }
    }
    pthread_mutex_unlock(&srv->mu);

    if (target) {
        if (deferred_orphan) {
            vpu_diag_logf("dec_session_orphaned: sid=%u worker=%u reason=destroy_active_ops_timeout",
                          sid, widx);
            destroyed = 1u;
        } else {
            int drc = 0;
            if (hw_sess) {
                struct vpu_work_job job;
                memset(&job, 0, sizeof(job));
                job.kind = VPU_JOB_DESTROY_SESSION;
                job.hw = &srv->hw;
                job.sess = hw_sess;
                job.orphan_counted = 1;
                job.orphan_bytes = slot_ob;
                drc = submit_job_sync(srv, widx, &job);
            }
            pthread_mutex_lock(&srv->mu);
            if (drc == -ETIMEDOUT) {
                srv->stat_worker_job_timeouts++;
                if (!was_orphaned) {
                    srv->stat_dec_orphaned++;
                }
            }
            vpu_clear_session_slot_locked(target);
            pthread_cond_broadcast(&srv->sess_cv);
            pthread_mutex_unlock(&srv->mu);
            if (drc == -ETIMEDOUT) {
                vpu_diag_logf("dec_session_orphaned: sid=%u worker=%u reason=destroy_timeout",
                              sid, widx);
            }
            destroyed = 1u;
        }
    }

    struct dijun_vpu_destroy_resp resp = { .destroyed = destroyed, .reserved = 0u };
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, sizeof(resp), destroyed ? 0 : -ENOENT);
    return dijun_vpu_send_msg(cfd, &rh, &resp, NULL, 0u);
}

static int handle_set_dyn_hdr_rpu(struct dijun_vpu_server_state *srv,
                               const struct dijun_vpu_hdr *req,
                               const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    if (req->payload_len < sizeof(struct dijun_vpu_set_dyn_hdr_rpu_req)) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_set_dyn_hdr_rpu_req sr;
    memcpy(&sr, payload, sizeof(sr));
    if (sr.rpu_len == 0u || sr.rpu_len > DIJUN_VPU_MAX_RPU_BYTES ||
        req->payload_len != sizeof(sr) + sr.rpu_len) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct dijun_vpu_hw_session *hw_sess = NULL;
    uint32_t widx = 0u;
    struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, sr.session_id, &hw_sess, &widx);
    if (!slot) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -ENOENT);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }
    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_SET_DYN_HDR_RPU;
    job.hw = &srv->hw;
    job.sess = hw_sess;
    job.rpu_profile = sr.profile;
    job.rpu_verify_crc = sr.verify_crc;
    job.rpu_in_len = sr.rpu_len;
    memcpy(job.rpu_buf, payload + sizeof(sr), sr.rpu_len);
    int rc = submit_job_sync(srv, widx, &job);
    vpu_note_slot_job_result(srv, slot, widx, rc);
    struct dijun_vpu_set_dyn_hdr_rpu_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        resp.accepted = 1u;
        resp.profile = job.rpu_out_profile;
        resp.rpu_len = job.rpu_out_len;
    }
    release_session_slot(srv, slot);
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, (rc == 0) ? sizeof(resp) : 0u, rc);
    return dijun_vpu_send_msg(cfd, &rh, (rc == 0) ? &resp : NULL, NULL, 0u);
}

static int handle_query_thermal(struct dijun_vpu_server_state *srv,
                                const struct dijun_vpu_hdr *req,
                                const uint8_t *payload, int cfd)
{
    struct dijun_vpu_hdr rh;
    uint32_t sid = 0u;
    if (req->payload_len == sizeof(uint32_t)) {
        memcpy(&sid, payload, sizeof(sid));
    } else if (req->payload_len != 0u) {
        dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                               req->req_id, 0u, 0u, -EINVAL);
        return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
    }

    struct dijun_vpu_thermal_state_resp resp;
    memset(&resp, 0, sizeof(resp));
    int rc = 0;
    if (sid != 0u) {
        struct dijun_vpu_hw_session *hw_sess = NULL;
        uint32_t widx = 0u;
        struct vpu_ipc_session_slot *slot = acquire_session_slot(srv, sid, &hw_sess, &widx);
        if (!slot) {
            dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                                   req->req_id, 0u, 0u, -ENOENT);
            return dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
        }
        struct vpu_work_job job;
        memset(&job, 0, sizeof(job));
        job.kind = VPU_JOB_QUERY_THERMAL;
        job.hw = &srv->hw;
        job.sess = hw_sess;
        rc = submit_job_sync(srv, widx, &job);
        vpu_note_slot_job_result(srv, slot, widx, rc);
        if (rc == 0) resp = job.thermal_resp;
        release_session_slot(srv, slot);
    } else {
        rc = dijun_vpu_hw_thermal_query(&srv->hw, NULL, &resp);
    }
    dijun_vpu_hdr_init_ver(&rh, req->version, DIJUN_VPU_MSG_RESP, req->opcode,
                           req->req_id, 0u, (rc == 0) ? sizeof(resp) : 0u, rc);
    return dijun_vpu_send_msg(cfd, &rh, (rc == 0) ? &resp : NULL, NULL, 0u);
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
        case DIJUN_VPU_OP_SET_DYN_HDR_RPU:
            send_rc = handle_set_dyn_hdr_rpu(srv, &req, payload, cfd);
            break;
        case DIJUN_VPU_OP_QUERY_THERMAL:
            send_rc = handle_query_thermal(srv, &req, payload, cfd);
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

struct vpu_client_ctx {
    struct dijun_vpu_server_state *srv;
    int                            cfd;
    size_t                         slot;
};

static void *client_thread(void *arg)
{
    struct vpu_client_ctx *ctx = (struct vpu_client_ctx *)arg;
    struct dijun_vpu_server_state *srv = ctx->srv;
    int cfd = ctx->cfd;
    size_t slot = ctx->slot;
    free(ctx);

    while (!vpu_client_should_stop(srv)) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 200);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;

        pthread_mutex_lock(&srv->client_mu);
        if (__atomic_load_n(&srv->clients_stopping, __ATOMIC_ACQUIRE) != 0) {
            pthread_mutex_unlock(&srv->client_mu);
            break;
        }
        srv->clients[slot].inflight_req++;
        srv->inflight_client_reqs++;
        pthread_mutex_unlock(&srv->client_mu);

        int drc = vpu_dispatch_client_once(srv, cfd);

        pthread_mutex_lock(&srv->client_mu);
        if (srv->clients[slot].inflight_req > 0u) srv->clients[slot].inflight_req--;
        if (srv->inflight_client_reqs > 0u) srv->inflight_client_reqs--;
        if (srv->inflight_client_reqs == 0u) {
            pthread_cond_broadcast(&srv->client_cv);
        }
        pthread_mutex_unlock(&srv->client_mu);

        if (drc != 0) break;
    }

    (void)vpu_reap_client_sessions(srv, cfd);

    /* Clear slot cfd under client_mu BEFORE close(cfd) so shutdown() can never hit a reused fd. */
    pthread_mutex_lock(&srv->client_mu);
    srv->clients[slot].cfd = -1;
    pthread_mutex_unlock(&srv->client_mu);

    close(cfd);

    pthread_mutex_lock(&srv->client_mu);
    srv->clients[slot].exited = 1;
    if (srv->active_clients > 0u) srv->active_clients--;
    pthread_cond_broadcast(&srv->client_cv);
    pthread_mutex_unlock(&srv->client_mu);
    return NULL;
}

static void vpu_server_reap_exited_clients(struct dijun_vpu_server_state *srv)
{
    if (!srv) return;
    pthread_t done_tids[DIJUN_VPU_MAX_CLIENTS];
    size_t done_cnt = 0u;

    pthread_mutex_lock(&srv->client_mu);
    for (size_t i = 0u; i < DIJUN_VPU_MAX_CLIENTS; i++) {
        if (srv->clients[i].in_use && srv->clients[i].exited) {
            done_tids[done_cnt++] = srv->clients[i].tid;
            srv->clients[i].in_use = 0;
            srv->clients[i].exited = 0;
            srv->clients[i].cfd = -1;
            srv->clients[i].inflight_req = 0u;
        }
    }
    pthread_mutex_unlock(&srv->client_mu);

    for (size_t i = 0u; i < done_cnt; i++) {
        (void)pthread_join(done_tids[i], NULL);
    }
}

__attribute__((unused))
static int vpu_server_spawn_client(struct dijun_vpu_server_state *srv, int cfd)
{
    if (!srv || cfd < 0) return -EINVAL;
    vpu_server_reap_exited_clients(srv);

    struct vpu_client_ctx *ctx = (struct vpu_client_ctx *)malloc(sizeof(*ctx));
    if (!ctx) {
        close(cfd);
        return -ENOMEM;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, DIJUN_VPU_WORKER_STACK);

    int rc = 0;
    pthread_mutex_lock(&srv->client_mu);
    if (__atomic_load_n(&srv->clients_stopping, __ATOMIC_ACQUIRE) != 0) {
        rc = -ESHUTDOWN;
    } else {
        size_t slot = DIJUN_VPU_MAX_CLIENTS;
        for (size_t i = 0u; i < DIJUN_VPU_MAX_CLIENTS; i++) {
            if (!srv->clients[i].in_use) {
                slot = i;
                break;
            }
        }
        if (slot == DIJUN_VPU_MAX_CLIENTS) {
            rc = -EAGAIN;
        } else {
            ctx->srv = srv;
            ctx->cfd = cfd;
            ctx->slot = slot;
            srv->clients[slot].in_use = 1;
            srv->clients[slot].exited = 0;
            srv->clients[slot].cfd = cfd;
            srv->clients[slot].inflight_req = 0u;
            srv->active_clients++;
            int trc = pthread_create(&srv->clients[slot].tid, &attr, client_thread, ctx);
            if (trc != 0) {
                srv->clients[slot].in_use = 0;
                srv->clients[slot].cfd = -1;
                srv->active_clients--;
                rc = -trc;
            }
        }
    }
    pthread_mutex_unlock(&srv->client_mu);
    pthread_attr_destroy(&attr);

    if (rc != 0) {
        free(ctx);
        close(cfd);
    }
    return rc;
}

#if !defined(DIJUN_VPU_BRIDGE_EMBED) || defined(DIJUN_VPU_BRIDGE_EMBED_DAEMON)
static int check_peer_cred(int cfd)
{
    struct ucred uc;
    socklen_t len = sizeof(uc);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &uc, &len) != 0) return -1;
    if (uc.uid == 0 || uc.uid < 10000 || uc.gid == 1000) return 0;
    return -1;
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
    if (brc != 0 || listen(lfd, DIJUN_VPU_LISTEN_BACKLOG) != 0) {
        close(lfd);
        return -1;
    }
    return lfd;
}

static int vpu_bridge_worker_main_ext(const char *sock_path,
                                      const struct dijun_vpu_sys_ops *sys_ops,
                                      const struct dijun_vpu_hw_ops *hw_ops)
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
    vpu_server_init_ext(&srv, sys_ops, hw_ops);

    int lfd = listen_seqpacket(sock_path);
    if (lfd < 0) {
        vpu_diag_logf("worker_fail: listen_seqpacket(%s) errno=%d", sock_path, errno);
        vpu_server_destroy(&srv);
        uint32_t det_cnt = srv.workers_detached_cnt;
        if (!inherited_wd_lock) release_instance_lock(0);
        if (det_cnt > 0u) {
            vpu_diag_logf("worker_fail_exit: listen_seqpacket detached=%u", det_cnt);
            _exit(1);
        }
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

    uint64_t last_long_idle_scan_ms = vpu_monotonic_ms();
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 250);
        uint64_t now_loop_ms = vpu_monotonic_ms();
        if (now_loop_ms < last_long_idle_scan_ms ||
            (now_loop_ms - last_long_idle_scan_ms) >= 1000ULL) {
            (void)vpu_scan_log_long_idle_decoders(&srv, now_loop_ms);
            if (srv.dec_idle_reap_ms > 0u) {
                (void)vpu_try_reap_one_idle_decoder(&srv, now_loop_ms);
            }
            last_long_idle_scan_ms = now_loop_ms;
        }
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
        (void)vpu_server_spawn_client(&srv, cfd);
    }

    close(lfd);
    if (g_sock_owner_pid == getpid()) {
        (void)unlink(sock_path);
    }
    g_sock_owner_pid = 0;
    vpu_server_stop_and_drain_clients(&srv);
    vpu_server_destroy(&srv);
    uint32_t det_cnt = srv.workers_detached_cnt;
    if (!inherited_wd_lock) {
        release_instance_lock(1);
    }
    uint32_t ovf_cnt = __atomic_load_n(&srv.emerg_overflow_cnt, __ATOMIC_ACQUIRE);
    int exit_code = (ovf_cnt > 0u) ? 1 : 0;
    if (ovf_cnt > 0u) {
        vpu_diag_logf("worker_exit: emerg_overflow_restart sock=%s detached=%u overflow=%u",
                      sock_path, det_cnt, ovf_cnt);
    } else {
        vpu_diag_logf("worker_exit: clean stop sock=%s detached=%u", sock_path, det_cnt);
    }
    if (det_cnt > 0u) {
        _exit(exit_code);
    }
    return exit_code;
}
#endif

#ifndef DIJUN_VPU_BRIDGE_EMBED
static int vpu_bridge_worker_main(const char *sock_path)
{
    return vpu_bridge_worker_main_ext(sock_path, NULL, NULL);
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

    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE) && restarts <= DIJUN_VPU_WD_MAX_RETRY) {
        (void)unlink(sock_path);
        uint64_t start_ms = vpu_monotonic_ms();
        pid_t child = fork();
        if (child == 0) {
            __atomic_store_n(&g_stop, 0, __ATOMIC_RELEASE);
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
            if (__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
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
