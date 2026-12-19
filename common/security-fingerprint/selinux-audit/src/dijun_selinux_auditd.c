/* SPDX-License-Identifier: Apache-2.0
 * dijun_selinux_auditd.c - #01.4 Phase-1 Lossless SELinux AVC & 4-Point Hilog Ledger
 *
 * Phase-1 (selinux_phase=1, Permissive=0 + -D policy):
 *   - Opens /dev/kmsg at SEEK_SET 0 (ring-head, non-blocking) to capture 100% of early
 *     kernel type=1400 AVC + correlated type=1300 SYSCALL / type=1302 PATH / ioctlcmd.
 *   - Resolves (dev="dm-X", ino=NNN) to full filesystem path via static
 *     /vendor/etc/dijun/super_inode_map.tsv + live /sys/block/dm-X/dm/name.
 *   - Captures all 5 userspace SELinux enforcement points (SAMGR service_check,
 *     init/param_watcher parameter_service, hdf_devmgr, security_component, and
 *     userspace_selinux) via a persistent non-blocking server-filtered /system/bin/hilog
 *     child (-t core,init -D 0xD005A03,0xD001800,0xD002510,0xD002CFF,0xD005A05; no -x,
 *     no -e regex; zero-allocation in-process 256B rare-anchor prefilter + safe bare fallback).
 *   - Persists deduplicated JSONL records directly under the canonical directory
 *     /data/vendor/dijun/selinux_audit/avc_ledger_boot_<N>.jsonl (does not rely on
 *     the /data/log/selinux_audit symlink, which system log cleanup may purge).
 * Phase-2 (selinux_phase=2, Day-0 Enforcing=1):
 *   - Exits 0 immediately (0 background CPU/memory overhead).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define AUDITD_RING_DEDUP_SLOTS      2048U
#define AUDITD_SERIAL_SLOTS          64U
#define AUDITD_MAX_AVCS_PER_SERIAL   32U
#define AUDITD_MAX_PENDING_AVCS      512U
#define AUDITD_MAX_PATHS_PER_SERIAL  8U
#define AUDITD_SERIAL_TTL_MS         500ULL
#define AUDITD_SERIAL_MAX_AGE_MS     2000ULL
#define AUDITD_HILOG_MIN_INTERVAL_MS 500ULL
#define AUDITD_HILOG_FAIL_BASE_MS    500ULL
#define AUDITD_HILOG_FAIL_MAX_MS     60000ULL
#define AUDITD_HILOG_STABLE_RESET_MS        30000ULL
#define AUDITD_HILOG_REAP_GRACE_MS          200ULL
#define AUDITD_HILOG_FILTER_FALLBACK_STREAK 5U
#define AUDITD_HILOG_LINE_BUF_SIZE          4608U /* > OHOS hilog 0x1100 (4352B) max formatted line */
#define AUDITD_HILOG_READ_BUF_SIZE          32768U /* 32 KiB pipe read buffer (cuts read() syscalls 8x) */
#define AUDITD_HILOG_MAX_READS_PER_TICK     512U   /* <= 16 MiB/tick cap to prevent kmsg/SIGTERM starvation */
#define AUDITD_HILOG_SHUTDOWN_MAX_READS     64U
#define AUDITD_HILOG_SHUTDOWN_MAX_BYTES     (256U * 1024U)
#define AUDITD_POLL_IDLE_MS                 2000
#define AUDITD_MAX_DM_MAPS                  64U
#define AUDITD_KMSG_BUF_SIZE                8192U
#define AUDITD_MAX_READS_PER_TICK           4096U
#define AUDITD_MAX_EPIPE_PER_TICK           16U
#define AUDITD_EARLY_KMSG_MAX_RECORDS       4096U
#define AUDITD_EARLY_KMSG_MAX_BYTES         (2U * 1024U * 1024U)

/* OHOS 7.0 hilog / hilogd / libhilog_inner.so instruction-level server-side filter contract:
 *   1. OutputRqst (0x17a = 378 B) is sent to hilogd via LogIoctl::RequestOutput (libhilog_inner:0x28484);
 *      hilogd::HilogBuffer::Query (0x341a4) evaluates ConditionMatch (0x3452c) on every ring-buffer entry
 *      BEFORE memcpy_s (0x34510) and Socket::WriteV (0x2acd0), eliminating socket/pipe wakeups for
 *      non-matching logs (>96.8% corpus / 96.2%..99.8% idle traffic cut).
 *   2. ConditionMatch (0x3452c) applies OR within -t/-D and strict AND across -t/-D/-T/-L/-P, enforces
 *      domainCount <= 5 (hilog:0xf368, hilogd:0x2a5e8), and natively supports low-byte 0xFF 256-subdomain
 *      wildcards (0x34678..0x34690: ((~fd)&0xff)==0 && (fd^w9)<=0xff).
 *   3. Domain whitelist (5/5 slots, 0 blind spots across all 5 enforcement-point donor binaries):
 *      - 0xD005A03: libservice_checker.z.so (Selinux: avc: denied for samgr/hdf_devmgr/appspawn/etc.)
 *      - 0xD001800: /system/bin/samgr (SA/SAMGR/SA_SELINUX permission/check denials)
 *      - 0xD002510: /system/bin/hdf_devmgr (devsvc_manager_stub [selinux] permission denials)
 *      - 0xD002CFF: 0xD002C00..0xD002CFF wildcard covering init (0xD002C01, LOG_INIT+LOG_CORE),
 *                   PARAM (0xD002C02), PARAM_WATCHER (0xD002C03), BEGET (0xD002C0B), APPSPAWN (0xD002C11)
 *      - 0xD005A05: security_component_service* (all 18 SecComp* tags; exceeds max 10 -T tags)
 *   4. No -e regex (skips libhilog_inner::GetFormattedLog 0x2ed90 regcomp/regexec/regfree, minflt=0),
 *      no -T (avoids AND-intersection drops & 10-tag cap), no -L (SelinuxHilog can log INFO). */
#define AUDITD_HILOG_SERVER_TYPES   "core,init"
#define AUDITD_HILOG_SERVER_DOMAINS "0xD005A03,0xD001800,0xD002510,0xD002CFF,0xD005A05"

struct audit_inode_entry {
    char part[32];
    uint64_t ino;
    char path[256];
};

struct audit_dm_map {
    char dm_dev[24];
    char part[64];
};

struct audit_path_item {
    uint64_t ino;
    bool has_ino;
    char path[256];
};

struct audit_pending_avc {
    char scon[256];
    char tcon[256];
    char tcls[64];
    char comm[64];
    char dev_s[32];
    char path_s[256];
    char ioctl_s[32];
    char perms[128];
    uint64_t ino_val;
    bool has_explicit_path;
    struct audit_pending_avc *next;
};

struct audit_serial_ctx {
    bool in_use;
    bool has_syscall;
    char serial[48];
    int syscall_nr;
    unsigned int expected_items;
    unsigned int seen_items;
    char path[256];
    uint64_t path_ino;
    bool path_has_ino;
    struct audit_path_item paths[AUDITD_MAX_PATHS_PER_SERIAL];
    size_t path_cnt;
    char comm[64];
    uint64_t seq_age;
    uint64_t first_seen_ms;
    uint64_t last_update_ms;
    struct audit_pending_avc *avc_head;
    struct audit_pending_avc *avc_tail;
    size_t avc_cnt;
};

struct audit_flush_batch {
    char serial[48];
    int syscall_nr;
    char path[256];
    uint64_t path_ino;
    bool path_has_ino;
    struct audit_path_item paths[AUDITD_MAX_PATHS_PER_SERIAL];
    size_t path_cnt;
    char comm[64];
    struct audit_pending_avc *avc_head;
};

struct audit_hilog_backoff {
    bool has_attempted;
    uint64_t last_attempt_ms;
    uint64_t next_allowed_ms;
    uint32_t fail_streak;
    uint64_t min_interval_ms;
    uint64_t fail_base_ms;
    uint64_t fail_max_ms;
};

enum audit_hilog_filter_state {
    AUDITD_HILOG_FILTER_ACTIVE = 0,
    AUDITD_HILOG_BARE_PROBING = 1,
    AUDITD_HILOG_FILTER_RECHECK = 2,
    AUDITD_HILOG_BARE_CONFIRMED = 3,
};

struct audit_hilog_stream {
    pid_t pid;
    int fd;
    uint64_t started_ms;
    uint64_t stable_reset_ms;
    uint64_t reap_grace_ms;
    uint64_t spawn_count;
    uint64_t session_bytes;
    uint32_t filter_fallback_streak;
    uint32_t filtered_fail_streak;
    char line_buf[AUDITD_HILOG_LINE_BUF_SIZE];
    size_t line_len;
    bool skip_long_line;
    bool last_forced_kill;
    bool use_bare_fallback;
    bool last_spawn_used_filter;
    uint8_t filter_state;
};

struct audit_userspace_fields {
    char scon[256];
    char tcon[256];
    char tcls[64];
    char perms[128];
    char service[128];
};

struct auditd_run_opts {
    const char *hilog_cmd_override; /* internal unit-test hook; production uses /system/bin/hilog */
    uint64_t hilog_fail_base_ms;
    uint64_t hilog_fail_max_ms;
    uint64_t hilog_stable_reset_ms;
    uint64_t hilog_reap_grace_ms;
    uint32_t hilog_filter_fallback_streak;
    uint64_t *out_spawn_count;
    uint32_t *out_final_fail_streak;
    bool *out_used_bare_fallback;
    bool *out_last_spawn_used_filter;
    bool force_early_kmsg_snapshot; /* unit-test hook to exercise pre-TSV kmsg snapshot on regular files */
    uint64_t *out_early_snap_lines;
};

struct auditd_early_kmsg_snap {
    char **lines;
    size_t count;
    size_t cap;
    size_t total_bytes;
};

static void auditd_early_snap_free(struct auditd_early_kmsg_snap *snap)
{
    if (!snap) return;
    for (size_t i = 0; i < snap->count; ++i) {
        free(snap->lines[i]);
    }
    free(snap->lines);
    memset(snap, 0, sizeof(*snap));
}

static bool auditd_early_snap_push(struct auditd_early_kmsg_snap *snap, const char *line, size_t len)
{
    if (!snap || !line) return false;
    if (snap->count >= AUDITD_EARLY_KMSG_MAX_RECORDS) return false;
    if (len + 1U > AUDITD_EARLY_KMSG_MAX_BYTES - snap->total_bytes) return false;
    if (snap->count == snap->cap) {
        size_t ncap = (snap->cap == 0U) ? 64U : (snap->cap * 2U);
        if (ncap > AUDITD_EARLY_KMSG_MAX_RECORDS) ncap = AUDITD_EARLY_KMSG_MAX_RECORDS;
        char **nl = (char **)realloc(snap->lines, ncap * sizeof(char *));
        if (!nl) return false;
        snap->lines = nl;
        snap->cap = ncap;
    }
    char *copy = (char *)malloc(len + 1U);
    if (!copy) return false;
    memcpy(copy, line, len);
    copy[len] = '\0';
    snap->lines[snap->count++] = copy;
    snap->total_bytes += len + 1U;
    return true;
}

/* Pre-drain /dev/kmsg ring immediately at SEEK_SET 0 BEFORE spending time parsing
 * multi-MB super_inode_map.tsv so ultra-early audit serials (e.g. serial 1..523 in
 * 128 KiB CONFIG_LOG_BUF_SHIFT=17 ring) are locked in memory before ring wrap. */
static void auditd_snapshot_early_kmsg_fd(int kfd,
                                          bool is_chr,
                                          bool force_reg_snap,
                                          struct auditd_early_kmsg_snap *snap)
{
    if (kfd < 0 || !snap) return;
    if (!is_chr && !force_reg_snap) return;
    char rbuf[AUDITD_KMSG_BUF_SIZE];
    if (is_chr) {
        unsigned int epipe_cnt = 0U;
        while (snap->count < AUDITD_EARLY_KMSG_MAX_RECORDS &&
               snap->total_bytes < AUDITD_EARLY_KMSG_MAX_BYTES) {
            ssize_t n = read(kfd, rbuf, sizeof(rbuf) - 1U);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EPIPE) {
                    (void)lseek(kfd, 0, SEEK_SET);
                    if (++epipe_cnt >= AUDITD_MAX_EPIPE_PER_TICK) break;
                    continue;
                }
                if (errno == EINVAL) {
                    (void)lseek(kfd, 0, SEEK_END);
                }
                break;
            }
            if (n == 0) break;
            rbuf[n] = '\0';
            char *nl = strchr(rbuf, '\n');
            size_t len = nl ? (size_t)(nl - rbuf) : (size_t)n;
            if (!auditd_early_snap_push(snap, rbuf, len)) break;
        }
        return;
    }

    /* Regular-file unit-test path (force_reg_snap=true) */
    char acc[AUDITD_KMSG_BUF_SIZE];
    size_t acc_len = 0U;
    bool skip_long = false;
    while (snap->count < AUDITD_EARLY_KMSG_MAX_RECORDS &&
           snap->total_bytes < AUDITD_EARLY_KMSG_MAX_BYTES) {
        ssize_t n = read(kfd, rbuf, sizeof(rbuf) - 1U);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            char ch = rbuf[i];
            if (skip_long) {
                if (ch == '\n') skip_long = false;
                continue;
            }
            if (ch == '\n') {
                (void)auditd_early_snap_push(snap, acc, acc_len);
                acc_len = 0U;
            } else if (acc_len + 1U < sizeof(acc)) {
                acc[acc_len++] = ch;
            } else {
                (void)auditd_early_snap_push(snap, acc, acc_len);
                acc_len = 0U;
                skip_long = true;
            }
        }
    }
    if (acc_len > 0U) {
        (void)auditd_early_snap_push(snap, acc, acc_len);
    }
}

struct audit_dedup_ring {
    pthread_mutex_t mu;
    uint64_t hashes[AUDITD_RING_DEDUP_SLOTS];
    size_t next_pos;
};

struct auditd_state {
    struct audit_inode_entry *inodes;
    size_t inode_cnt;
    size_t inode_cap;
    struct audit_dm_map dm_maps[AUDITD_MAX_DM_MAPS];
    size_t dm_cnt;
    pthread_mutex_t serial_mu;
    bool serial_mu_inited;
    pthread_mutex_t ledger_mu;
    bool ledger_mu_inited;
    struct audit_serial_ctx *serials;
    uint64_t serial_clock;
    size_t total_pending_avcs;
    uint64_t serial_ttl_ms;
    uint64_t serial_max_age_ms;
    uint64_t serial_evictions;
    uint64_t serial_ttl_flushes;
    uint64_t serial_eoe_flushes;
    struct audit_dedup_ring dedup;
    uint64_t kernel_avc_written;
    uint64_t userspace_avc_written;
};

static uint64_t auditd_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    if (ts.tv_sec < 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void auditd_lock_serial(struct auditd_state *st)
{
    if (st->serial_mu_inited) pthread_mutex_lock(&st->serial_mu);
}

static void auditd_unlock_serial(struct auditd_state *st)
{
    if (st->serial_mu_inited) pthread_mutex_unlock(&st->serial_mu);
}

static void auditd_lock_ledger(struct auditd_state *st)
{
    if (st->ledger_mu_inited) pthread_mutex_lock(&st->ledger_mu);
}

static void auditd_unlock_ledger(struct auditd_state *st)
{
    if (st->ledger_mu_inited) pthread_mutex_unlock(&st->ledger_mu);
}

static void auditd_state_init(struct auditd_state *st)
{
    memset(st, 0, sizeof(*st));
    pthread_mutex_init(&st->dedup.mu, NULL);
    pthread_mutex_init(&st->serial_mu, NULL);
    st->serial_mu_inited = true;
    pthread_mutex_init(&st->ledger_mu, NULL);
    st->ledger_mu_inited = true;
    st->serial_ttl_ms = AUDITD_SERIAL_TTL_MS;
    st->serial_max_age_ms = AUDITD_SERIAL_MAX_AGE_MS;
}

static void hilog_backoff_init(struct audit_hilog_backoff *b)
{
    memset(b, 0, sizeof(*b));
    b->min_interval_ms = AUDITD_HILOG_MIN_INTERVAL_MS;
    b->fail_base_ms = AUDITD_HILOG_FAIL_BASE_MS;
    b->fail_max_ms = AUDITD_HILOG_FAIL_MAX_MS;
}

static bool hilog_backoff_should_run(const struct audit_hilog_backoff *b, uint64_t now_ms)
{
    if (!b) return false;
    if (!b->has_attempted) return true;
    if (now_ms < b->last_attempt_ms) return false;
    return now_ms >= b->next_allowed_ms;
}

static uint64_t hilog_backoff_compute_delay(const struct audit_hilog_backoff *b, bool ok)
{
    uint64_t min_iv = b->min_interval_ms ? b->min_interval_ms : AUDITD_HILOG_MIN_INTERVAL_MS;
    if (ok) return min_iv;
    uint64_t base = b->fail_base_ms ? b->fail_base_ms : AUDITD_HILOG_FAIL_BASE_MS;
    uint64_t cap = b->fail_max_ms ? b->fail_max_ms : AUDITD_HILOG_FAIL_MAX_MS;
    if (cap < base) cap = base;
    uint32_t exp = (b->fail_streak > 64U) ? 64U : b->fail_streak;
    uint64_t delay = base;
    for (uint32_t i = 0; i < exp; ++i) {
        if (delay > cap - delay) {
            delay = cap;
            break;
        }
        delay *= 2ULL;
    }
    if (delay < min_iv) delay = min_iv;
    if (delay > cap) delay = cap;
    return delay;
}

static void hilog_backoff_record(struct audit_hilog_backoff *b, uint64_t now_ms, bool ok)
{
    if (!b) return;
    uint64_t delay;
    if (ok) {
        b->fail_streak = 0U;
        delay = hilog_backoff_compute_delay(b, true);
    } else {
        delay = hilog_backoff_compute_delay(b, false);
        if (b->fail_streak < UINT32_MAX) b->fail_streak++;
    }
    b->has_attempted = true;
    b->last_attempt_ms = now_ms;
    b->next_allowed_ms = (UINT64_MAX - now_ms < delay) ? UINT64_MAX : (now_ms + delay);
}

static uint64_t hilog_backoff_remaining_ms(const struct audit_hilog_backoff *b, uint64_t now_ms)
{
    if (!b || !b->has_attempted) return 0ULL;
    if (now_ms < b->last_attempt_ms) {
        return b->fail_base_ms ? b->fail_base_ms : AUDITD_HILOG_FAIL_BASE_MS;
    }
    if (now_ms >= b->next_allowed_ms) return 0ULL;
    return b->next_allowed_ms - now_ms;
}

static volatile sig_atomic_t g_auditd_stop = 0;

static void auditd_sig_handler(int sig)
{
    (void)sig;
    g_auditd_stop = 1;
}

static uint64_t fnv1a64_str(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    if (!s) return h;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    return h;
}

static bool dedup_seen_or_insert(struct audit_dedup_ring *r, const char *key)
{
    uint64_t h = fnv1a64_str(key);
    if (h == 0ULL) h = 1ULL;
    bool seen = false;
    pthread_mutex_lock(&r->mu);
    for (size_t i = 0; i < AUDITD_RING_DEDUP_SLOTS; ++i) {
        if (r->hashes[i] == h) {
            seen = true;
            break;
        }
    }
    if (!seen) {
        r->hashes[r->next_pos] = h;
        r->next_pos = (r->next_pos + 1U) % AUDITD_RING_DEDUP_SLOTS;
    }
    pthread_mutex_unlock(&r->mu);
    return seen;
}

static void join_audit_path(char *dst, size_t cap, const char *sysroot, const char *rel)
{
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
        return;
    }
    size_t rlen = strlen(sysroot);
    while (rlen > 0 && sysroot[rlen - 1] == '/') rlen--;
    snprintf(dst, cap, "%.*s%s", (int)rlen, sysroot, rel);
}

static int mkdir_p_mode(const char *dir_path, mode_t mode)
{
    if (!dir_path || !dir_path[0]) return -1;
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", dir_path);
    if (n <= 0 || n >= (int)sizeof(tmp)) return -1;
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, mode);
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* Parse selinux_phase (1=Phase-1 Permissive Audit, 2=Phase-2 Day-0 Enforcing)
 * strictly decoupled from developer_mode (1|0). */
static int auditd_parse_selinux_phase(const char *conf_path)
{
    FILE *fp = fopen(conf_path, "re");
    if (!fp) return 2; /* #12.3 Default: Phase 2 (Day-0 Enforcing=1) */
    int phase = 2;
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0' || *p == '#') continue;
        char *end = p + strlen(p);
        while (end > p && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
            *--end = '\0';
        }
        if (strcmp(p, "phase=2") == 0 || strcmp(p, "selinux_phase=2") == 0 ||
            strcmp(p, "enforcing=1") == 0 || strcmp(p, "mode=normal") == 0 ||
            strcmp(p, "0") == 0) {
            phase = 2;
        } else if (strcmp(p, "phase=1") == 0 || strcmp(p, "selinux_phase=1") == 0 ||
                   strcmp(p, "enforcing=0") == 0) {
            phase = 1;
        }
    }
    fclose(fp);
    return phase;
}

static int inode_entry_cmp(const void *a, const void *b)
{
    const struct audit_inode_entry *ea = (const struct audit_inode_entry *)a;
    const struct audit_inode_entry *eb = (const struct audit_inode_entry *)b;
    int c = strcmp(ea->part, eb->part);
    if (c != 0) return c;
    if (ea->ino < eb->ino) return -1;
    if (ea->ino > eb->ino) return 1;
    return 0;
}

static int auditd_push_inode(struct auditd_state *st, const char *part, uint64_t ino, const char *full_path)
{
    if (st->inode_cnt == st->inode_cap) {
        if (st->inode_cap > SIZE_MAX / (2U * sizeof(*st->inodes))) return -1;
        size_t ncap = st->inode_cap ? (st->inode_cap * 2U) : 1024U;
        struct audit_inode_entry *nb = (struct audit_inode_entry *)realloc(
            st->inodes, ncap * sizeof(*nb));
        if (!nb) return -1;
        st->inodes = nb;
        st->inode_cap = ncap;
    }
    struct audit_inode_entry *e = &st->inodes[st->inode_cnt++];
    snprintf(e->part, sizeof(e->part), "%s", part);
    e->ino = ino;
    snprintf(e->path, sizeof(e->path), "%s", full_path);
    return 0;
}

static bool parse_u64_dec(const char *s, uint64_t *out);
static bool path_basename_matches(const char *cand, const char *hint);

static size_t auditd_load_inode_map(struct auditd_state *st, const char *tsv_path)
{
    if (!tsv_path || !tsv_path[0]) return 0;
    FILE *fp = fopen(tsv_path, "re");
    if (!fp) return 0;
    char line[768];
    size_t added = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\0') continue;
        char *c1 = strchr(line, '\t');
        if (!c1) continue;
        *c1++ = '\0';
        char *c2 = strchr(c1, '\t');
        if (!c2) continue;
        *c2++ = '\0';
        char *c3 = strchr(c2, '\t');
        if (!c3) continue;
        *c3++ = '\0';
        char *c4 = strchr(c3, '\t');
        if (!c4) continue;
        *c4++ = '\0';
        char *c5 = strchr(c4, '\t');
        if (!c5) continue;
        *c5++ = '\0';
        size_t plen = strlen(c5);
        while (plen > 0 && (c5[plen - 1] == '\n' || c5[plen - 1] == '\r')) c5[--plen] = '\0';
        uint64_t nid = 0ULL;
        if (!parse_u64_dec(c2, &nid) || nid == 0ULL || !line[0] || !c5[0]) continue;
        if (auditd_push_inode(st, line, nid, c5) == 0) added++;
    }
    fclose(fp);
    if (st->inode_cnt > 1) {
        qsort(st->inodes, st->inode_cnt, sizeof(st->inodes[0]), inode_entry_cmp);
    }
    return added;
}

static void auditd_scan_dm_names(struct auditd_state *st, const char *sysroot)
{
    char sblk[512];
    join_audit_path(sblk, sizeof(sblk), sysroot, "/sys/block");
    DIR *d = opendir(sblk);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && st->dm_cnt < AUDITD_MAX_DM_MAPS) {
        if (strncmp(de->d_name, "dm-", 3) != 0) continue;
        char np[640], buf[64];
        snprintf(np, sizeof(np), "%s/%s/dm/name", sblk, de->d_name);
        FILE *fp = fopen(np, "re");
        if (!fp) continue;
        if (fgets(buf, sizeof(buf), fp) != NULL) {
            size_t n = strlen(buf);
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = '\0';
            if (n > 0) {
                snprintf(st->dm_maps[st->dm_cnt].dm_dev, sizeof(st->dm_maps[0].dm_dev), "%s", de->d_name);
                snprintf(st->dm_maps[st->dm_cnt].part, sizeof(st->dm_maps[0].part), "%s", buf);
                st->dm_cnt++;
            }
        }
        fclose(fp);
    }
    closedir(d);
}

static const char *auditd_lookup_inode_part(const struct auditd_state *st,
                                            const char *part,
                                            uint64_t ino,
                                            const char *name_hint,
                                            bool *exact_name_matched)
{
    if (exact_name_matched) *exact_name_matched = false;
    if (!part || !part[0] || st->inode_cnt == 0) return "";
    struct audit_inode_entry key;
    memset(&key, 0, sizeof(key));
    snprintf(key.part, sizeof(key.part), "%s", part);
    key.ino = ino;
    const struct audit_inode_entry *hit = (const struct audit_inode_entry *)bsearch(
        &key, st->inodes, st->inode_cnt, sizeof(st->inodes[0]), inode_entry_cmp);
    if (!hit) return "";

    size_t idx = (size_t)(hit - st->inodes);
    size_t lo = idx;
    while (lo > 0 && st->inodes[lo - 1U].ino == ino && strcmp(st->inodes[lo - 1U].part, part) == 0) {
        lo--;
    }
    size_t hi = idx + 1U;
    while (hi < st->inode_cnt && st->inodes[hi].ino == ino && strcmp(st->inodes[hi].part, part) == 0) {
        hi++;
    }
    if (name_hint && name_hint[0]) {
        for (size_t i = lo; i < hi; ++i) {
            if (path_basename_matches(st->inodes[i].path, name_hint)) {
                if (exact_name_matched) *exact_name_matched = true;
                return st->inodes[i].path;
            }
        }
    }
    return st->inodes[lo].path;
}

static const char *auditd_resolve_inode_hint(const struct auditd_state *st,
                                             const char *dev_name,
                                             uint64_t ino,
                                             const char *name_hint,
                                             bool *exact_name_matched)
{
    if (exact_name_matched) *exact_name_matched = false;
    if (!dev_name || !dev_name[0] || ino == 0ULL || st->inode_cnt == 0) return "";
    const char *part = dev_name;
    for (size_t i = 0; i < st->dm_cnt; ++i) {
        if (strcmp(st->dm_maps[i].dm_dev, dev_name) == 0) {
            part = st->dm_maps[i].part;
            break;
        }
    }
    const char *res = auditd_lookup_inode_part(st, part, ino, name_hint, exact_name_matched);
    if (res[0]) return res;

    /* Stage-1 dijun_init names super dm-linear targets "hmos_<part>" (e.g. hmos_system_b,
     * hmos_vendor_b), whereas super_inode_map.tsv stores bare logical partition names. */
    const char *stripped = (strncmp(part, "hmos_", 5) == 0 && part[5] != '\0') ? (part + 5) : part;
    if (stripped != part) {
        res = auditd_lookup_inode_part(st, stripped, ino, name_hint, exact_name_matched);
        if (res[0]) return res;
    }

    size_t slen = strlen(stripped);
    static const char k_verity[] = "-verity";
    if (slen > sizeof(k_verity) - 1U &&
        strcmp(stripped + slen - (sizeof(k_verity) - 1U), k_verity) == 0) {
        char alt[64];
        size_t alen = slen - (sizeof(k_verity) - 1U);
        if (alen > 0 && alen < sizeof(alt)) {
            memcpy(alt, stripped, alen);
            alt[alen] = '\0';
            res = auditd_lookup_inode_part(st, alt, ino, name_hint, exact_name_matched);
            if (res[0]) return res;
        }
    }
    return "";
}

#ifdef DIJUN_SELINUX_AUDITD_UNIT_TEST
static const char *auditd_resolve_inode(const struct auditd_state *st, const char *dev_name, uint64_t ino)
{
    return auditd_resolve_inode_hint(st, dev_name, ino, NULL, NULL);
}
#endif

static void auditd_snapshot_slot_meta(const struct audit_serial_ctx *slot,
                                      struct audit_flush_batch *batch)
{
    memset(batch, 0, sizeof(*batch));
    batch->syscall_nr = slot->syscall_nr;
    snprintf(batch->serial, sizeof(batch->serial), "%s", slot->serial);
    snprintf(batch->path, sizeof(batch->path), "%s", slot->path);
    batch->path_ino = slot->path_ino;
    batch->path_has_ino = slot->path_has_ino;
    snprintf(batch->comm, sizeof(batch->comm), "%s", slot->comm);
    batch->path_cnt = slot->path_cnt;
    if (batch->path_cnt > AUDITD_MAX_PATHS_PER_SERIAL) {
        batch->path_cnt = AUDITD_MAX_PATHS_PER_SERIAL;
    }
    if (batch->path_cnt > 0) {
        memcpy(batch->paths, slot->paths, batch->path_cnt * sizeof(batch->paths[0]));
    }
}

static void auditd_detach_slot_locked(struct auditd_state *st,
                                      struct audit_serial_ctx *slot,
                                      struct audit_flush_batch *batch)
{
    auditd_snapshot_slot_meta(slot, batch);
    batch->avc_head = slot->avc_head;
    if (st->total_pending_avcs >= slot->avc_cnt) {
        st->total_pending_avcs -= slot->avc_cnt;
    } else {
        st->total_pending_avcs = 0U;
    }
    memset(slot, 0, sizeof(*slot));
    slot->syscall_nr = -1;
}

static bool auditd_ensure_serials_locked(struct auditd_state *st)
{
    if (st->serials) return true;
    st->serials = (struct audit_serial_ctx *)calloc(AUDITD_SERIAL_SLOTS, sizeof(*st->serials));
    if (!st->serials) return false;
    for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
        st->serials[i].syscall_nr = -1;
    }
    return true;
}

static struct audit_serial_ctx *auditd_get_serial_slot_locked(struct auditd_state *st,
                                                              const char *serial,
                                                              uint64_t now_ms,
                                                              bool create_if_absent,
                                                              struct audit_flush_batch *evicted,
                                                              bool *did_evict)
{
    if (did_evict) *did_evict = false;
    if (!serial || !serial[0]) return NULL;
    if (!auditd_ensure_serials_locked(st)) return NULL;

    ssize_t free_idx = -1;
    ssize_t oldest_empty_idx = -1;
    uint64_t oldest_empty_age = UINT64_MAX;
    size_t oldest_any_idx = 0;
    uint64_t oldest_any_age = UINT64_MAX;

    for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
        struct audit_serial_ctx *s = &st->serials[i];
        if (!s->in_use) {
            if (free_idx < 0) free_idx = (ssize_t)i;
            continue;
        }
        if (strcmp(s->serial, serial) == 0) {
            s->seq_age = ++st->serial_clock;
            if (now_ms >= s->last_update_ms) s->last_update_ms = now_ms;
            return s;
        }
        if (s->avc_head == NULL && s->seq_age < oldest_empty_age) {
            oldest_empty_age = s->seq_age;
            oldest_empty_idx = (ssize_t)i;
        }
        if (s->seq_age < oldest_any_age) {
            oldest_any_age = s->seq_age;
            oldest_any_idx = i;
        }
    }
    if (!create_if_absent) return NULL;

    size_t pick;
    if (free_idx >= 0) {
        pick = (size_t)free_idx;
    } else if (oldest_empty_idx >= 0) {
        pick = (size_t)oldest_empty_idx;
        memset(&st->serials[pick], 0, sizeof(st->serials[pick]));
    } else {
        pick = oldest_any_idx;
        if (evicted && did_evict) {
            auditd_detach_slot_locked(st, &st->serials[pick], evicted);
            *did_evict = (evicted->avc_head != NULL);
        } else {
            struct audit_pending_avc *cur = st->serials[pick].avc_head;
            while (cur) {
                struct audit_pending_avc *nx = cur->next;
                free(cur);
                cur = nx;
            }
            if (st->total_pending_avcs >= st->serials[pick].avc_cnt) {
                st->total_pending_avcs -= st->serials[pick].avc_cnt;
            } else {
                st->total_pending_avcs = 0U;
            }
            memset(&st->serials[pick], 0, sizeof(st->serials[pick]));
        }
        st->serial_evictions++;
    }

    struct audit_serial_ctx *slot = &st->serials[pick];
    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    slot->syscall_nr = -1;
    snprintf(slot->serial, sizeof(slot->serial), "%s", serial);
    slot->seq_age = ++st->serial_clock;
    slot->first_seen_ms = now_ms;
    slot->last_update_ms = now_ms;
    return slot;
}

static size_t utf8_seq_len(const unsigned char *s)
{
    unsigned char c0 = s[0];
    if (c0 == 0) return 0;
    if (c0 < 0x80) return 1;
    if (c0 >= 0xC2 && c0 <= 0xDF) {
        unsigned char c1 = s[1];
        return (c1 >= 0x80 && c1 <= 0xBF) ? 2 : 0;
    }
    if (c0 == 0xE0) {
        unsigned char c1 = s[1], c2 = c1 ? s[2] : 0;
        return (c1 >= 0xA0 && c1 <= 0xBF && c2 >= 0x80 && c2 <= 0xBF) ? 3 : 0;
    }
    if ((c0 >= 0xE1 && c0 <= 0xEC) || (c0 >= 0xEE && c0 <= 0xEF)) {
        unsigned char c1 = s[1], c2 = c1 ? s[2] : 0;
        return (c1 >= 0x80 && c1 <= 0xBF && c2 >= 0x80 && c2 <= 0xBF) ? 3 : 0;
    }
    if (c0 == 0xED) {
        unsigned char c1 = s[1], c2 = c1 ? s[2] : 0;
        return (c1 >= 0x80 && c1 <= 0x9F && c2 >= 0x80 && c2 <= 0xBF) ? 3 : 0;
    }
    if (c0 == 0xF0) {
        unsigned char c1 = s[1], c2 = c1 ? s[2] : 0, c3 = c2 ? s[3] : 0;
        return (c1 >= 0x90 && c1 <= 0xBF && c2 >= 0x80 && c2 <= 0xBF && c3 >= 0x80 && c3 <= 0xBF) ? 4 : 0;
    }
    if (c0 >= 0xF1 && c0 <= 0xF3) {
        unsigned char c1 = s[1], c2 = c1 ? s[2] : 0, c3 = c2 ? s[3] : 0;
        return (c1 >= 0x80 && c1 <= 0xBF && c2 >= 0x80 && c2 <= 0xBF && c3 >= 0x80 && c3 <= 0xBF) ? 4 : 0;
    }
    if (c0 == 0xF4) {
        unsigned char c1 = s[1], c2 = c1 ? s[2] : 0, c3 = c2 ? s[3] : 0;
        return (c1 >= 0x80 && c1 <= 0x8F && c2 >= 0x80 && c2 <= 0xBF && c3 >= 0x80 && c3 <= 0xBF) ? 4 : 0;
    }
    return 0;
}

static bool is_valid_utf8_bytes(const unsigned char *buf, size_t len)
{
    size_t i = 0;
    while (i < len) {
        if (buf[i] == 0) return false;
        size_t sl = utf8_seq_len(buf + i);
        if (sl == 0 || i + sl > len) return false;
        i += sl;
    }
    return true;
}

static int hex_nibble_upper(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool extract_kv_token_ex(const char *line, const char *key, char *out, size_t cap, bool *was_quoted)
{
    if (was_quoted) *was_quoted = false;
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!line || !key || !key[0]) return false;
    size_t klen = strlen(key);
    const char *p = line;
    while ((p = strstr(p, key)) != NULL) {
        if (p == line || isspace((unsigned char)p[-1]) || p[-1] == ';' || p[-1] == ':' || p[-1] == ',') {
            break;
        }
        p += 1;
    }
    if (!p) return false;
    p += klen;
    if (*p == '"') {
        if (was_quoted) *was_quoted = true;
        p++;
        size_t i = 0;
        while (p[i] && p[i] != '"' && i + 1 < cap) {
            out[i] = p[i];
            i++;
        }
        out[i] = '\0';
    } else {
        size_t i = 0;
        while (p[i] && !isspace((unsigned char)p[i]) && i + 1 < cap) {
            out[i] = p[i];
            i++;
        }
        out[i] = '\0';
    }
    return true;
}

static void extract_kv_token(const char *line, const char *key, char *out, size_t cap)
{
    (void)extract_kv_token_ex(line, key, out, cap, NULL);
}

/* Decode Linux audit_log_n_untrustedstring() unquoted uppercase hex tokens (emitted when
 * comm/name/path contains space, quote, control byte, or non-ASCII UTF-8). Falls back to
 * the raw string if decoded bytes contain NUL or invalid UTF-8. */
static void extract_audit_untrusted_str(const char *line, const char *key, char *out, size_t cap, bool *was_quoted)
{
    bool quoted = false;
    if (was_quoted) *was_quoted = false;
    if (!out || cap == 0) return;
    out[0] = '\0';

    char raw[512];
    if (!extract_kv_token_ex(line, key, raw, sizeof(raw), &quoted)) return;
    if (was_quoted) *was_quoted = quoted;

    size_t rlen = strlen(raw);
    if (!quoted && rlen >= 2U && (rlen % 2U) == 0U && (rlen / 2U) < cap) {
        unsigned char dec[256];
        size_t dlen = rlen / 2U;
        if (dlen < sizeof(dec)) {
            bool all_hex = true;
            for (size_t i = 0; i < dlen; ++i) {
                int hi = hex_nibble_upper(raw[i * 2U]);
                int lo = hex_nibble_upper(raw[i * 2U + 1U]);
                if (hi < 0 || lo < 0) {
                    all_hex = false;
                    break;
                }
                dec[i] = (unsigned char)((hi << 4) | lo);
            }
            if (all_hex) {
                dec[dlen] = '\0';
                if (is_valid_utf8_bytes(dec, dlen)) {
                    memcpy(out, dec, dlen + 1U);
                    return;
                }
            }
        }
    }
    snprintf(out, cap, "%s", raw);
}

static void path_basename_slice(const char *p, const char **out_start, size_t *out_len)
{
    if (!p || !p[0]) {
        *out_start = "";
        *out_len = 0;
        return;
    }
    size_t end = strlen(p);
    while (end > 1U && p[end - 1U] == '/') end--;
    if (end == 1U && p[0] == '/') {
        *out_start = p;
        *out_len = 1U;
        return;
    }
    size_t start = end;
    while (start > 0U && p[start - 1U] != '/') start--;
    *out_start = p + start;
    *out_len = end - start;
}

static bool path_basename_matches(const char *cand, const char *hint)
{
    const char *cs = NULL, *hs = NULL;
    size_t cl = 0, hl = 0;
    path_basename_slice(cand, &cs, &cl);
    path_basename_slice(hint, &hs, &hl);
    if (cl == 0 || hl == 0 || cl != hl) return false;
    return memcmp(cs, hs, cl) == 0;
}

static int extract_audit_record_type(const char *line)
{
    if (!line) return -1;
    const char *p = line;
    while ((p = strstr(p, "type=")) != NULL) {
        if (p == line || isspace((unsigned char)p[-1]) || p[-1] == ';' || p[-1] == ':') {
            const char *v = p + 5;
            if (isdigit((unsigned char)*v)) {
                char *end = NULL;
                errno = 0;
                long t = strtol(v, &end, 10);
                if (errno == 0 && end > v && (*end == '\0' || isspace((unsigned char)*end)) &&
                    t >= 0 && t <= INT_MAX) {
                    return (int)t;
                }
            }
        }
        p += 5;
    }
    return -1;
}

static bool parse_nonneg_int(const char *s, int *out)
{
    if (!s || !isdigit((unsigned char)s[0]) || !out) return false;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 0 || v > INT_MAX) return false;
    *out = (int)v;
    return true;
}

static bool parse_u64_dec(const char *s, uint64_t *out)
{
    if (!s || !isdigit((unsigned char)s[0]) || !out) return false;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static void extract_audit_serial(const char *line, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!line) return;
    const char *p = strstr(line, "audit(");
    if (!p) return;
    p += 6;
    const char *e = strchr(p, ')');
    if (!e || e <= p) return;
    size_t len = (size_t)(e - p);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (!isdigit(c) && c != '.' && c != ':') return;
    }
    if (len >= cap) len = cap - 1U;
    memcpy(out, p, len);
    out[len] = '\0';
}

static void json_write_escaped(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (s) {
        const unsigned char *u = (const unsigned char *)s;
        while (*u) {
            unsigned char c = *u;
            if (c == '"' || c == '\\') {
                fputc('\\', fp);
                fputc((int)c, fp);
                u++;
            } else if (c == '\n') {
                fputs("\\n", fp);
                u++;
            } else if (c == '\r') {
                fputs("\\r", fp);
                u++;
            } else if (c == '\t') {
                fputs("\\t", fp);
                u++;
            } else if (c < 0x20 || c == 0x7f) {
                fprintf(fp, "\\u%04x", (unsigned int)c);
                u++;
            } else if (c < 0x80) {
                fputc((int)c, fp);
                u++;
            } else {
                size_t sl = utf8_seq_len(u);
                if (sl > 0) {
                    fwrite(u, 1, sl, fp);
                    u += sl;
                } else {
                    fputs("\\ufffd", fp);
                    u++;
                }
            }
        }
    }
    fputc('"', fp);
}

static bool auditd_is_selinux_context(const char *ctx);

/* On tclass=filesystem (e.g. early-boot tmpfs filesystem { associate } for OHOS
 * /dev/__parameters__/u:object_r:*_param:s0 files whose dentry basename equals the
 * SELinux context string), do not emit a bare relative SELinux context string as
 * resolved_path when no full absolute path is available. Genuine absolute paths
 * ("/", "/dev/__parameters__/u:object_r:...", inode-map hits) and ordinary
 * non-context relative filenames are preserved. */
static bool auditd_is_bare_ctx_for_filesystem(const char *tcls, const char *cand)
{
    if (!tcls || !cand || !cand[0]) return false;
    if (cand[0] == '/') return false;
    if (strcmp(tcls, "filesystem") != 0) return false;
    return auditd_is_selinux_context(cand);
}

static const char *auditd_select_final_path(const struct auditd_state *st,
                                            const struct audit_pending_avc *avc,
                                            const struct audit_flush_batch *meta)
{
    bool mapped_exact = false;
    const char *mapped_p = auditd_resolve_inode_hint(
        st, avc->dev_s, avc->ino_val, avc->path_s[0] ? avc->path_s : NULL, &mapped_exact);

    if (avc->has_explicit_path && avc->path_s[0] == '/') {
        if (mapped_p && mapped_p[0] && (mapped_exact || strncmp(avc->path_s, "/mnt/", 5) == 0)) {
            return mapped_p;
        }
        return avc->path_s;
    }

    if (mapped_p && mapped_p[0]) {
        /* Reject stale super_inode_map.tsv directory collisions (directories cannot hardlink). */
        bool stale_dir = (avc->path_s[0] != '\0' && strcmp(avc->path_s, "/") != 0 &&
                          strcmp(avc->tcls, "dir") == 0 && !mapped_exact);
        if (!stale_dir && !auditd_is_bare_ctx_for_filesystem(avc->tcls, mapped_p)) return mapped_p;
    }

    const char *suppressed_ino_ctx = NULL;
    if (meta && avc->ino_val != 0ULL) {
        const char *ino_rel = NULL;
        for (size_t i = 0; i < meta->path_cnt; ++i) {
            if (meta->paths[i].has_ino && meta->paths[i].ino == avc->ino_val && meta->paths[i].path[0]) {
                /* Guard against cross-filesystem inode collisions (e.g. tmpfs ino=2 vs dm-0 ino=2). */
                if (avc->path_s[0] != '\0' && !path_basename_matches(meta->paths[i].path, avc->path_s)) {
                    continue;
                }
                if (meta->paths[i].path[0] == '/') return meta->paths[i].path;
                if (auditd_is_bare_ctx_for_filesystem(avc->tcls, meta->paths[i].path)) {
                    if (!suppressed_ino_ctx) suppressed_ino_ctx = meta->paths[i].path;
                } else if (!ino_rel) {
                    ino_rel = meta->paths[i].path;
                }
            }
        }
        if (ino_rel) return ino_rel;
    }

    const char *base_hint = (avc->path_s[0] != '\0' && avc->path_s[0] != '/')
        ? avc->path_s : suppressed_ino_ctx;
    if (meta && base_hint != NULL) {
        for (size_t i = 0; i < meta->path_cnt; ++i) {
            const char *cand = meta->paths[i].path;
            if (cand[0] != '/') continue;
            if (avc->ino_val != 0ULL && meta->paths[i].has_ino &&
                meta->paths[i].ino != avc->ino_val) {
                continue;
            }
            if (path_basename_matches(cand, base_hint)) {
                return cand;
            }
        }
    }

    if (avc->path_s[0] != '\0') {
        if (auditd_is_bare_ctx_for_filesystem(avc->tcls, avc->path_s)) {
            if (meta && meta->path[0] == '/' &&
                !(avc->ino_val != 0ULL && meta->path_has_ino && meta->path_ino != avc->ino_val) &&
                path_basename_matches(meta->path, avc->path_s)) {
                return meta->path;
            }
            return "";
        }
        return avc->path_s;
    }
    if (suppressed_ino_ctx != NULL) {
        if (meta && meta->path[0] == '/' &&
            !(avc->ino_val != 0ULL && meta->path_has_ino && meta->path_ino != avc->ino_val) &&
            path_basename_matches(meta->path, suppressed_ino_ctx)) {
            return meta->path;
        }
        return "";
    }
    if (meta && meta->path[0] != '\0') {
        if (auditd_is_bare_ctx_for_filesystem(avc->tcls, meta->path)) {
            return "";
        }
        if (strcmp(avc->tcls, "filesystem") == 0 && avc->ino_val != 0ULL &&
            meta->path_has_ino && meta->path_ino != avc->ino_val) {
            return "";
        }
        return meta->path;
    }
    return "";
}

static void auditd_emit_single_avc(struct auditd_state *st,
                                   const char *serial,
                                   const struct audit_pending_avc *avc,
                                   const struct audit_flush_batch *meta,
                                   FILE *ledger_fp)
{
    int syscall_nr = meta ? meta->syscall_nr : -1;
    const char *comm = avc->comm[0] ? avc->comm : ((meta && meta->comm[0]) ? meta->comm : "");
    const char *final_path = auditd_select_final_path(st, avc, meta);

    /* Include syscall_nr so an early evicted syscall=-1 flush never suppresses a later
     * enriched syscall!=-1 occurrence of the same AVC tuple; 1280B avoids truncation with
     * long MCS contexts (e.g. o:r:normal_hap:s0:x61,...). */
    char dkey[1280];
    snprintf(dkey, sizeof(dkey), "K|%s|%s|%s|%s|%s|%s|%" PRIu64 "|%s|%d",
             avc->scon, avc->tcon, avc->tcls, avc->perms, avc->dev_s, final_path,
             avc->ino_val, avc->ioctl_s, syscall_nr);
    if (dedup_seen_or_insert(&st->dedup, dkey)) return;

    auditd_lock_ledger(st);
    if (ledger_fp) {
        fputs("{\"src\":\"kernel_avc\",\"serial\":", ledger_fp);
        json_write_escaped(ledger_fp, serial ? serial : "");
        fputs(",\"scontext\":", ledger_fp);
        json_write_escaped(ledger_fp, avc->scon);
        fputs(",\"tcontext\":", ledger_fp);
        json_write_escaped(ledger_fp, avc->tcon);
        fputs(",\"tclass\":", ledger_fp);
        json_write_escaped(ledger_fp, avc->tcls);
        fputs(",\"perms\":", ledger_fp);
        json_write_escaped(ledger_fp, avc->perms);
        fputs(",\"comm\":", ledger_fp);
        json_write_escaped(ledger_fp, comm);
        fputs(",\"dev\":", ledger_fp);
        json_write_escaped(ledger_fp, avc->dev_s);
        fprintf(ledger_fp, ",\"ino\":%" PRIu64 ",\"syscall\":%d,\"ioctlcmd\":", avc->ino_val, syscall_nr);
        json_write_escaped(ledger_fp, avc->ioctl_s);
        fputs(",\"resolved_path\":", ledger_fp);
        json_write_escaped(ledger_fp, final_path);
        fputs("}\n", ledger_fp);
        fflush(ledger_fp);
    }
    st->kernel_avc_written++;
    auditd_unlock_ledger(st);
}

static void auditd_emit_batch(struct auditd_state *st, struct audit_flush_batch *batch, FILE *ledger_fp)
{
    struct audit_pending_avc *cur = batch->avc_head;
    batch->avc_head = NULL;
    while (cur) {
        struct audit_pending_avc *nx = cur->next;
        auditd_emit_single_avc(st, batch->serial, cur, batch, ledger_fp);
        free(cur);
        cur = nx;
    }
}

static void auditd_flush_expired_serials(struct auditd_state *st, uint64_t now_ms, FILE *ledger_fp)
{
    uint64_t ttl = st->serial_ttl_ms ? st->serial_ttl_ms : AUDITD_SERIAL_TTL_MS;
    uint64_t max_age = st->serial_max_age_ms ? st->serial_max_age_ms : AUDITD_SERIAL_MAX_AGE_MS;
    if (max_age < ttl) max_age = ttl;

    for (size_t iter = 0; iter < AUDITD_SERIAL_SLOTS; ++iter) {
        struct audit_flush_batch batch;
        bool found = false;
        auditd_lock_serial(st);
        if (st->serials) {
            for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
                struct audit_serial_ctx *s = &st->serials[i];
                if (!s->in_use) continue;
                bool idle_exp = (now_ms >= s->last_update_ms) && ((now_ms - s->last_update_ms) >= ttl);
                bool age_exp = (now_ms >= s->first_seen_ms) && ((now_ms - s->first_seen_ms) >= max_age);
                if (idle_exp || age_exp) {
                    auditd_detach_slot_locked(st, s, &batch);
                    if (batch.avc_head) st->serial_ttl_flushes++;
                    found = true;
                    break;
                }
            }
        }
        auditd_unlock_serial(st);
        if (!found) break;
        if (batch.avc_head) auditd_emit_batch(st, &batch, ledger_fp);
    }
}

static void auditd_flush_all_serials(struct auditd_state *st, FILE *ledger_fp)
{
    for (size_t iter = 0; iter < AUDITD_SERIAL_SLOTS; ++iter) {
        struct audit_flush_batch batch;
        bool found = false;
        auditd_lock_serial(st);
        if (st->serials) {
            for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
                if (st->serials[i].in_use) {
                    auditd_detach_slot_locked(st, &st->serials[i], &batch);
                    found = true;
                    break;
                }
            }
        }
        auditd_unlock_serial(st);
        if (!found) break;
        if (batch.avc_head) auditd_emit_batch(st, &batch, ledger_fp);
    }
}

static bool auditd_min_pending_serial_rem_ms(struct auditd_state *st,
                                             uint64_t now_ms,
                                             uint64_t *out_rem)
{
    uint64_t ttl = st->serial_ttl_ms ? st->serial_ttl_ms : AUDITD_SERIAL_TTL_MS;
    uint64_t max_age = st->serial_max_age_ms ? st->serial_max_age_ms : AUDITD_SERIAL_MAX_AGE_MS;
    if (max_age < ttl) max_age = ttl;
    bool found = false;
    uint64_t best = UINT64_MAX;

    auditd_lock_serial(st);
    if (st->serials) {
        for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
            const struct audit_serial_ctx *s = &st->serials[i];
            if (!s->in_use || !s->avc_head) continue;
            uint64_t idle_rem = (now_ms >= s->last_update_ms)
                ? (((now_ms - s->last_update_ms) >= ttl) ? 0ULL : (ttl - (now_ms - s->last_update_ms)))
                : ttl;
            uint64_t age_rem = (now_ms >= s->first_seen_ms)
                ? (((now_ms - s->first_seen_ms) >= max_age) ? 0ULL : (max_age - (now_ms - s->first_seen_ms)))
                : max_age;
            uint64_t rem = (idle_rem < age_rem) ? idle_rem : age_rem;
            if (!found || rem < best) {
                best = rem;
                found = true;
            }
        }
    }
    auditd_unlock_serial(st);
    if (found && out_rem) *out_rem = best;
    return found;
}

#ifdef DIJUN_SELINUX_AUDITD_UNIT_TEST
static int auditd_next_poll_timeout_ms(struct auditd_state *st, uint64_t now_ms)
{
    uint64_t best = (uint64_t)AUDITD_POLL_IDLE_MS;
    uint64_t srem = 0ULL;
    if (auditd_min_pending_serial_rem_ms(st, now_ms, &srem) && srem < best) {
        best = srem;
    }
    if (best == 0ULL) return 10;
    if (best > (uint64_t)AUDITD_POLL_IDLE_MS) return AUDITD_POLL_IDLE_MS;
    return (int)best;
}
#endif

static int auditd_next_poll_timeout_ms_ex(struct auditd_state *st,
                                          const struct audit_hilog_stream *hs,
                                          const struct audit_hilog_backoff *bo,
                                          bool has_hilog_file,
                                          bool has_hilog_stream,
                                          bool can_poll_kfd,
                                          uint64_t now_ms)
{
    bool have_bound = false;
    uint64_t best = UINT64_MAX;
    uint64_t srem = 0ULL;
    if (auditd_min_pending_serial_rem_ms(st, now_ms, &srem)) {
        best = srem;
        have_bound = true;
    }

    if (has_hilog_stream && hs && hs->fd < 0 && bo) {
        uint64_t rem = hilog_backoff_remaining_ms(bo, now_ms);
        if (!have_bound || rem < best) {
            best = rem;
            have_bound = true;
        }
    }

    if (has_hilog_file) {
        uint64_t iv = (uint64_t)AUDITD_POLL_IDLE_MS;
        if (!have_bound || iv < best) {
            best = iv;
            have_bound = true;
        }
    }

    if (!have_bound) {
        if (!can_poll_kfd && !(hs && hs->fd >= 0)) {
            return AUDITD_POLL_IDLE_MS;
        }
        return -1; /* Pure event-driven ppoll(): zero idle wakeups */
    }
    if (best == 0ULL) return 1;
    if (best > (uint64_t)INT_MAX) return INT_MAX;
    return (int)best;
}

static void auditd_free_all_serials(struct auditd_state *st)
{
    auditd_lock_serial(st);
    if (st->serials) {
        for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
            struct audit_pending_avc *cur = st->serials[i].avc_head;
            while (cur) {
                struct audit_pending_avc *nx = cur->next;
                free(cur);
                cur = nx;
            }
            st->serials[i].avc_head = NULL;
            st->serials[i].avc_tail = NULL;
            st->serials[i].avc_cnt = 0;
            st->serials[i].in_use = false;
        }
    }
    st->total_pending_avcs = 0U;
    auditd_unlock_serial(st);
}

static void auditd_state_destroy(struct auditd_state *st)
{
    if (!st) return;
    auditd_free_all_serials(st);
    free(st->serials);
    st->serials = NULL;
    free(st->inodes);
    st->inodes = NULL;
    st->inode_cnt = 0;
    st->inode_cap = 0;
    if (st->serial_mu_inited) {
        pthread_mutex_destroy(&st->serial_mu);
        st->serial_mu_inited = false;
    }
    if (st->ledger_mu_inited) {
        pthread_mutex_destroy(&st->ledger_mu);
        st->ledger_mu_inited = false;
    }
    pthread_mutex_destroy(&st->dedup.mu);
}

static void extract_braced_perms(const char *scan, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!scan) return;
    const char *lb = strchr(scan, '{');
    const char *for_pos = strstr(scan, " for ");
    if (!lb || (for_pos && lb > for_pos)) return;
    const char *rb = strchr(lb, '}');
    if (!rb || rb <= lb + 1 || (for_pos && rb > for_pos)) return;
    const char *s = lb + 1;
    size_t plen = (size_t)(rb - s);
    while (plen > 0 && isspace((unsigned char)*s)) {
        s++;
        plen--;
    }
    while (plen > 0 && isspace((unsigned char)s[plen - 1U])) {
        plen--;
    }
    if (plen >= cap) plen = cap - 1U;
    if (plen > 0) memcpy(out, s, plen);
    out[plen] = '\0';
}

static bool is_selinux_id_char(unsigned char c)
{
    return isalnum(c) || c == '_' || c == '-' || c == '.';
}

static bool is_selinux_mls_sep(unsigned char c)
{
    return c == ':' || c == ',' || c == '-' || c == '.';
}

/* Accept any valid user:role:type[:mls] SELinux context regardless of user/role prefix
 * (e.g. u:r:ui_service:s0, o:r:normal_hap:s0:x61,x334,x512,x868,x1024, u:object_r:...). */
static bool auditd_extract_selinux_domain(const char *ctx, char *out, size_t cap)
{
    if (out && cap > 0) out[0] = '\0';
    if (!ctx || !ctx[0]) return false;

    const char *c1 = strchr(ctx, ':');
    if (!c1 || c1 == ctx) return false;
    bool has_alpha = false;
    for (const char *p = ctx; p < c1; ++p) {
        unsigned char uc = (unsigned char)*p;
        if (!is_selinux_id_char(uc)) return false;
        if (isalpha(uc)) has_alpha = true;
    }
    if (!has_alpha) return false;

    const char *role_s = c1 + 1;
    const char *c2 = strchr(role_s, ':');
    if (!c2 || c2 == role_s) return false;
    has_alpha = false;
    for (const char *p = role_s; p < c2; ++p) {
        unsigned char uc = (unsigned char)*p;
        if (!is_selinux_id_char(uc)) return false;
        if (isalpha(uc)) has_alpha = true;
    }
    if (!has_alpha) return false;

    const char *type_s = c2 + 1;
    const char *c3 = strchr(type_s, ':');
    const char *type_e = c3 ? c3 : (type_s + strlen(type_s));
    if (type_e == type_s) return false;
    has_alpha = false;
    for (const char *p = type_s; p < type_e; ++p) {
        unsigned char uc = (unsigned char)*p;
        if (!is_selinux_id_char(uc)) return false;
        if (isalpha(uc)) has_alpha = true;
    }
    if (!has_alpha) return false;

    if (c3) {
        const char *mls = c3 + 1;
        if (!mls[0] || !isalnum((unsigned char)mls[0])) return false;
        bool prev_sep = false;
        bool seen_colon = false;
        bool seen_dash = false;
        unsigned char last_uc = 0;
        for (const char *p = mls; *p; ++p) {
            unsigned char uc = (unsigned char)*p;
            bool sep = is_selinux_mls_sep(uc);
            if (!isalnum(uc) && uc != '_' && !sep) return false;
            if (sep && prev_sep) return false;
            if (uc == ':') {
                if (seen_colon) return false;
                seen_colon = true;
            } else if (uc == ',' || uc == '.') {
                if (!seen_colon) return false;
            } else if (uc == '-') {
                if (seen_dash) return false;
                seen_dash = true;
                seen_colon = false;
            }
            prev_sep = sep;
            last_uc = uc;
        }
        if (!isalnum(last_uc)) return false;
    }

    if (out && cap > 0) {
        size_t tlen = (size_t)(type_e - type_s);
        if (tlen >= cap) tlen = cap - 1U;
        memcpy(out, type_s, tlen);
        out[tlen] = '\0';
    }
    return true;
}

static bool auditd_is_selinux_context(const char *ctx)
{
    return auditd_extract_selinux_domain(ctx, NULL, 0);
}

static void trim_trailing_token_punct(char *s)
{
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1U] == ';' || s[n - 1U] == ',' ||
                     s[n - 1U] == ']' || s[n - 1U] == ')')) {
        s[--n] = '\0';
    }
}

static void auditd_parse_avc_fields(const char *raw_line, const char *avc_pos, struct audit_pending_avc *avc)
{
    memset(avc, 0, sizeof(*avc));
    const char *scan = avc_pos ? avc_pos : raw_line;
    char ino_s[32];
    extract_kv_token(scan, "scontext=", avc->scon, sizeof(avc->scon));
    extract_kv_token(scan, "tcontext=", avc->tcon, sizeof(avc->tcon));
    extract_kv_token(scan, "tclass=", avc->tcls, sizeof(avc->tcls));
    extract_audit_untrusted_str(scan, "comm=", avc->comm, sizeof(avc->comm), NULL);
    extract_kv_token(scan, "dev=", avc->dev_s, sizeof(avc->dev_s));
    extract_kv_token(scan, "ino=", ino_s, sizeof(ino_s));
    extract_audit_untrusted_str(scan, "path=", avc->path_s, sizeof(avc->path_s), NULL);
    if (avc->path_s[0] != '\0') {
        avc->has_explicit_path = true;
    } else {
        extract_audit_untrusted_str(scan, "name=", avc->path_s, sizeof(avc->path_s), NULL);
    }
    extract_kv_token(scan, "ioctlcmd=", avc->ioctl_s, sizeof(avc->ioctl_s));
    extract_braced_perms(scan, avc->perms, sizeof(avc->perms));

    uint64_t parsed_ino = 0ULL;
    if (parse_u64_dec(ino_s, &parsed_ino)) {
        avc->ino_val = parsed_ino;
    }
}

static void auditd_process_kmsg_line_at(struct auditd_state *st,
                                        const char *raw_line,
                                        FILE *ledger_fp,
                                        uint64_t now_ms)
{
    if (!st || !raw_line || !strstr(raw_line, "audit(")) return;
    char serial[48];
    extract_audit_serial(raw_line, serial, sizeof(serial));
    int rec_type = extract_audit_record_type(raw_line);

    if (rec_type == 1300) {
        if (!serial[0]) return;
        char sys_s[32], comm_s[64], items_s[32];
        int sys_nr = -1;
        int items_nr = 0;
        bool got_sys = false;
        bool got_items = false;
        extract_kv_token(raw_line, "syscall=", sys_s, sizeof(sys_s));
        if (parse_nonneg_int(sys_s, &sys_nr)) got_sys = true;
        extract_kv_token(raw_line, "items=", items_s, sizeof(items_s));
        if (parse_nonneg_int(items_s, &items_nr)) got_items = true;
        extract_audit_untrusted_str(raw_line, "comm=", comm_s, sizeof(comm_s), NULL);

        struct audit_flush_batch evicted;
        bool did_evict = false;
        auditd_lock_serial(st);
        struct audit_serial_ctx *sc = auditd_get_serial_slot_locked(
            st, serial, now_ms, true, &evicted, &did_evict);
        if (sc) {
            if (got_sys) {
                sc->syscall_nr = sys_nr;
                sc->has_syscall = true;
            }
            if (got_items) {
                sc->expected_items = (unsigned int)items_nr;
            }
            if (comm_s[0]) snprintf(sc->comm, sizeof(sc->comm), "%s", comm_s);
        }
        auditd_unlock_serial(st);
        if (did_evict) auditd_emit_batch(st, &evicted, ledger_fp);
        return;
    }

    if (rec_type == 1302) {
        if (!serial[0]) return;
        char name_s[256], ino_s[32];
        bool name_quoted = false;
        extract_audit_untrusted_str(raw_line, "name=", name_s, sizeof(name_s), &name_quoted);
        extract_kv_token(raw_line, "inode=", ino_s, sizeof(ino_s));
        uint64_t p_ino = 0ULL;
        bool has_p_ino = parse_u64_dec(ino_s, &p_ino);
        bool valid_name = (name_s[0] != '\0') && (name_quoted || strcmp(name_s, "(null)") != 0);

        struct audit_flush_batch evicted;
        bool did_evict = false;
        auditd_lock_serial(st);
        struct audit_serial_ctx *sc = auditd_get_serial_slot_locked(
            st, serial, now_ms, true, &evicted, &did_evict);
        if (sc) {
            /* Always count 1302 items (including name=(null) or >8 items) so type=1327
             * can flush promptly once all expected_items have arrived. */
            if (sc->seen_items < UINT_MAX) sc->seen_items++;
            if (valid_name) {
                snprintf(sc->path, sizeof(sc->path), "%s", name_s);
                sc->path_ino = p_ino;
                sc->path_has_ino = has_p_ino;
                if (sc->path_cnt < AUDITD_MAX_PATHS_PER_SERIAL) {
                    struct audit_path_item *pi = &sc->paths[sc->path_cnt++];
                    pi->ino = p_ino;
                    pi->has_ino = has_p_ino;
                    snprintf(pi->path, sizeof(pi->path), "%s", name_s);
                }
            }
        }
        auditd_unlock_serial(st);
        if (did_evict) auditd_emit_batch(st, &evicted, ledger_fp);
        return;
    }

    if (rec_type == 1320) {
        if (!serial[0]) return;
        struct audit_flush_batch batch;
        bool found = false;
        auditd_lock_serial(st);
        struct audit_serial_ctx *sc = auditd_get_serial_slot_locked(
            st, serial, now_ms, false, NULL, NULL);
        if (sc) {
            auditd_detach_slot_locked(st, sc, &batch);
            if (batch.avc_head) st->serial_eoe_flushes++;
            found = true;
        }
        auditd_unlock_serial(st);
        if (found && batch.avc_head) auditd_emit_batch(st, &batch, ledger_fp);
        return;
    }

    if (rec_type == 1327) {
        /* Linux kauditd_printk_skb omits type=1320 EOE and ends syscall events with PROCTITLE (1327).
         * Flush (and reclaim completed no-AVC noise slots) once type=1300 and all expected
         * type=1302 items are present so out-of-order streams still wait for 1300/1302/1320 or TTL. */
        if (!serial[0]) return;
        struct audit_flush_batch batch;
        bool do_flush = false;
        auditd_lock_serial(st);
        struct audit_serial_ctx *sc = auditd_get_serial_slot_locked(
            st, serial, now_ms, false, NULL, NULL);
        if (sc && sc->has_syscall && sc->seen_items >= sc->expected_items) {
            auditd_detach_slot_locked(st, sc, &batch);
            if (batch.avc_head) {
                st->serial_eoe_flushes++;
                do_flush = true;
            }
        }
        auditd_unlock_serial(st);
        if (do_flush && batch.avc_head) auditd_emit_batch(st, &batch, ledger_fp);
        return;
    }

    if (rec_type != -1 && rec_type != 1400 && rec_type != 1107) return;

    const char *avc_pos = strstr(raw_line, "avc:  denied");
    if (!avc_pos) avc_pos = strstr(raw_line, "avc: denied");
    if (!avc_pos) return;

    struct audit_pending_avc parsed;
    auditd_parse_avc_fields(raw_line, avc_pos, &parsed);

    if (!serial[0]) {
        auditd_emit_single_avc(st, "", &parsed, NULL, ledger_fp);
        return;
    }

    struct audit_pending_avc *node = (struct audit_pending_avc *)malloc(sizeof(*node));
    if (!node) {
        /* Fail-safe under OOM: never drop the AVC record. */
        auditd_emit_single_avc(st, serial, &parsed, NULL, ledger_fp);
        return;
    }
    *node = parsed;
    node->next = NULL;

    struct audit_flush_batch evict_slot_batch;
    bool has_evict_slot = false;
    struct audit_flush_batch evict_cap_batch;
    bool has_evict_cap = false;
    bool queued = false;

    auditd_lock_serial(st);
    struct audit_serial_ctx *sc = auditd_get_serial_slot_locked(
        st, serial, now_ms, true, &evict_slot_batch, &has_evict_slot);
    if (sc) {
        if (sc->avc_cnt >= AUDITD_MAX_AVCS_PER_SERIAL && sc->avc_head) {
            struct audit_pending_avc *old = sc->avc_head;
            sc->avc_head = old->next;
            if (!sc->avc_head) sc->avc_tail = NULL;
            old->next = NULL;
            sc->avc_cnt--;
            if (st->total_pending_avcs > 0U) st->total_pending_avcs--;
            auditd_snapshot_slot_meta(sc, &evict_cap_batch);
            evict_cap_batch.avc_head = old;
            has_evict_cap = true;
            st->serial_evictions++;
        } else if (st->total_pending_avcs >= AUDITD_MAX_PENDING_AVCS) {
            ssize_t victim = -1;
            uint64_t v_age = UINT64_MAX;
            for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
                struct audit_serial_ctx *cand = &st->serials[i];
                if (!cand->in_use || !cand->avc_head || cand == sc) continue;
                if (cand->seq_age < v_age) {
                    v_age = cand->seq_age;
                    victim = (ssize_t)i;
                }
            }
            if (victim >= 0) {
                auditd_detach_slot_locked(st, &st->serials[victim], &evict_cap_batch);
                has_evict_cap = (evict_cap_batch.avc_head != NULL);
                st->serial_evictions++;
            } else if (sc->avc_head) {
                struct audit_pending_avc *old = sc->avc_head;
                sc->avc_head = old->next;
                if (!sc->avc_head) sc->avc_tail = NULL;
                old->next = NULL;
                sc->avc_cnt--;
                if (st->total_pending_avcs > 0U) st->total_pending_avcs--;
                auditd_snapshot_slot_meta(sc, &evict_cap_batch);
                evict_cap_batch.avc_head = old;
                has_evict_cap = true;
                st->serial_evictions++;
            }
        }

        if (sc->avc_tail) {
            sc->avc_tail->next = node;
            sc->avc_tail = node;
        } else {
            sc->avc_head = node;
            sc->avc_tail = node;
        }
        sc->avc_cnt++;
        st->total_pending_avcs++;
        queued = true;
    }
    auditd_unlock_serial(st);

    if (has_evict_slot) auditd_emit_batch(st, &evict_slot_batch, ledger_fp);
    if (has_evict_cap) auditd_emit_batch(st, &evict_cap_batch, ledger_fp);
    if (!queued) {
        auditd_emit_single_avc(st, serial, node, NULL, ledger_fp);
        free(node);
    }
}

static bool has_hilog_timestamp_prefix(const char *s, size_t *after_hms)
{
    if (!s) return false;
    size_t len = strlen(s);
    /* MM-DD HH:MM:SS */
    if (len >= 14U &&
        isdigit((unsigned char)s[0]) && isdigit((unsigned char)s[1]) && s[2] == '-' &&
        isdigit((unsigned char)s[3]) && isdigit((unsigned char)s[4]) && s[5] == ' ' &&
        isdigit((unsigned char)s[6]) && isdigit((unsigned char)s[7]) && s[8] == ':' &&
        isdigit((unsigned char)s[9]) && isdigit((unsigned char)s[10]) && s[11] == ':' &&
        isdigit((unsigned char)s[12]) && isdigit((unsigned char)s[13])) {
        if (after_hms) *after_hms = 14U;
        return true;
    }
    /* YYYY-MM-DD HH:MM:SS */
    if (len >= 19U &&
        isdigit((unsigned char)s[0]) && isdigit((unsigned char)s[1]) &&
        isdigit((unsigned char)s[2]) && isdigit((unsigned char)s[3]) && s[4] == '-' &&
        isdigit((unsigned char)s[5]) && isdigit((unsigned char)s[6]) && s[7] == '-' &&
        isdigit((unsigned char)s[8]) && isdigit((unsigned char)s[9]) && s[10] == ' ' &&
        isdigit((unsigned char)s[11]) && isdigit((unsigned char)s[12]) && s[13] == ':' &&
        isdigit((unsigned char)s[14]) && isdigit((unsigned char)s[15]) && s[16] == ':' &&
        isdigit((unsigned char)s[17]) && isdigit((unsigned char)s[18])) {
        if (after_hms) *after_hms = 19U;
        return true;
    }
    return false;
}

static const char *strip_hilog_header(const char *raw_line)
{
    if (!raw_line) return "";
    const char *s = raw_line;
    while (*s == ' ' || *s == '\t') s++;
    size_t off = 0;
    if (!has_hilog_timestamp_prefix(s, &off)) {
        return s;
    }
    const char *cur = s + off;
    if (*cur == '.') {
        cur++;
        while (isdigit((unsigned char)*cur)) cur++;
    }
    while (*cur == ' ' || *cur == '\t') cur++;
    /* Skip optional timezone offset (+08:00, -05:00, +0800, Z) so ':' inside offset is never split. */
    if ((*cur == '+' || *cur == '-') &&
        isdigit((unsigned char)cur[1]) && isdigit((unsigned char)cur[2])) {
        if (cur[3] == ':' && isdigit((unsigned char)cur[4]) && isdigit((unsigned char)cur[5]) &&
            (cur[6] == '\0' || isspace((unsigned char)cur[6]))) {
            cur += 6;
        } else if (isdigit((unsigned char)cur[3]) && isdigit((unsigned char)cur[4]) &&
                   (cur[5] == '\0' || isspace((unsigned char)cur[5]))) {
            cur += 5;
        }
        while (*cur == ' ' || *cur == '\t') cur++;
    } else if (*cur == 'Z' && (cur[1] == '\0' || isspace((unsigned char)cur[1]))) {
        cur++;
        while (*cur == ' ' || *cur == '\t') cur++;
    }

    /* Prefer ": " / ":\t" delimiter so OHOS tags containing ':' (e.g. FusionSearch:search/Selinux:)
     * stay intact, while guarding against bare "avc:" or tight "TAG:avc:". */
    const char *p = strstr(cur, ": ");
    if (!p) p = strstr(cur, ":\t");
    if (!p) p = strchr(cur, ':');
    if (!p) return s;
    if ((size_t)(p - cur) >= 3U &&
        (memcmp(p - 3, "avc", 3) == 0 || memcmp(p - 3, "AVC", 3) == 0) &&
        ((size_t)(p - cur) == 3U || isspace((unsigned char)p[-4]) || p[-4] == ':')) {
        return p - 3;
    }

    /* Handle tight "PID TID LVL DOMAIN/TAG:body" when no space immediately follows TAG:. */
    const char *h = cur;
    if (isdigit((unsigned char)*h)) {
        while (isdigit((unsigned char)*h)) h++;
        if (*h == ' ' || *h == '\t') {
            while (*h == ' ' || *h == '\t') h++;
            if (isdigit((unsigned char)*h)) {
                while (isdigit((unsigned char)*h)) h++;
                if (*h == ' ' || *h == '\t') {
                    while (*h == ' ' || *h == '\t') h++;
                    if ((*h == 'D' || *h == 'I' || *h == 'W' || *h == 'E' || *h == 'F' || *h == 'V') &&
                        (h[1] == ' ' || h[1] == '\t')) {
                        h++;
                        while (*h == ' ' || *h == '\t') h++;
                        const char *tok_end = h;
                        while (*tok_end && !isspace((unsigned char)*tok_end)) tok_end++;
                        const char *last_slash = NULL;
                        for (const char *q = h; q < tok_end; ++q) {
                            if (*q == '/') last_slash = q;
                        }
                        if (p >= tok_end || (last_slash && p < last_slash)) {
                            const char *sf = last_slash ? (last_slash + 1) : h;
                            for (const char *q = sf; q < tok_end; ++q) {
                                if (*q == ':') {
                                    const char *b = q + 1;
                                    while (*b == ' ' || *b == '\t') b++;
                                    return b;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    const char *body = p + 1;
    while (*body == ' ' || *body == '\t') body++;
    return body;
}

static bool extract_samgr_call_sid(const char *line, char *out, size_t cap)
{
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!line) return false;
    static const char *const k_keys[] = { "callSid:", "CallSid:", "callingSid:" };
    for (size_t k = 0; k < sizeof(k_keys) / sizeof(k_keys[0]); ++k) {
        const char *key = k_keys[k];
        size_t klen = strlen(key);
        const char *p = line;
        while ((p = strstr(p, key)) != NULL) {
            if (p == line || isspace((unsigned char)p[-1]) || p[-1] == ',' ||
                p[-1] == ';' || p[-1] == '!' || p[-1] == '(' || p[-1] == '[') {
                p += klen;
                size_t i = 0;
                while (p[i] && !isspace((unsigned char)p[i]) &&
                       p[i] != ';' && p[i] != ']' && p[i] != ')' && i + 1U < cap) {
                    if (p[i] == ',') {
                        /* Stop before ",key=" or ",key:" (e.g. ",SA:", ",ret:", ",spend:") while
                         * keeping MCS commas (x61,x334,...) and MLS ranges (c0,c5-s0:c0.c1023). */
                        const char *nx = p + i + 1U;
                        const char *q = nx;
                        while (isalnum((unsigned char)*q) || *q == '_') q++;
                        if (q > nx && (*q == '=' || *q == ':')) break;
                    }
                    out[i] = p[i];
                    i++;
                }
                out[i] = '\0';
                trim_trailing_token_punct(out);
                if (out[0]) return true;
                break;
            }
            p += 1;
        }
    }
    return false;
}

static bool extract_samgr_sa_id(const char *line, char *out, size_t cap)
{
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!line) return false;
    const char *p = line;
    while ((p = strstr(p, "SA:")) != NULL) {
        if (p == line || isspace((unsigned char)p[-1]) || p[-1] == '!' ||
            p[-1] == ',' || p[-1] == ';' || p[-1] == '(' || p[-1] == '[') {
            const char *v = p + 3;
            if (isdigit((unsigned char)*v)) {
                size_t i = 0;
                while (isdigit((unsigned char)v[i]) && i + 1U < cap) {
                    out[i] = v[i];
                    i++;
                }
                if (v[i] == '\0' || isspace((unsigned char)v[i]) ||
                    v[i] == ',' || v[i] == ';' || v[i] == ']' || v[i] == ')') {
                    out[i] = '\0';
                    return true;
                }
                out[0] = '\0';
            }
        }
        p += 3;
    }
    return false;
}

static const char *auditd_find_avc_tag_mem(const char *s, size_t len)
{
    if (!s || len < 4U) return NULL;
    static const char *const k_tags[2] = { "avc:", "AVC:" };
    const char *best = NULL;
    for (size_t k = 0U; k < 2U; ++k) {
        const char *cur = s;
        const char *end = s + len;
        while ((size_t)(end - cur) >= 4U) {
            const char *hit = (const char *)memmem(cur, (size_t)(end - cur), k_tags[k], 4U);
            if (!hit) break;
            if (hit == s || isspace((unsigned char)hit[-1]) || hit[-1] == ':') {
                if (!best || hit < best) best = hit;
                break;
            }
            cur = hit + 1U;
        }
    }
    return best;
}

static void auditd_parse_userspace_hilog_fields(const char *body, struct audit_userspace_fields *uf)
{
    memset(uf, 0, sizeof(*uf));
    if (!body || !body[0]) return;

    const char *avc_pos = auditd_find_avc_tag_mem(body, strlen(body));
    const char *scan = avc_pos ? avc_pos : body;

    char scon_cand[256], sid_cand[256];
    extract_kv_token(scan, "scontext=", scon_cand, sizeof(scon_cand));
    if (!scon_cand[0] && scan != body) {
        extract_kv_token(body, "scontext=", scon_cand, sizeof(scon_cand));
    }
    extract_kv_token(scan, "sid=", sid_cand, sizeof(sid_cand));
    if (!sid_cand[0] && scan != body) {
        extract_kv_token(body, "sid=", sid_cand, sizeof(sid_cand));
    }
    trim_trailing_token_punct(scon_cand);
    trim_trailing_token_punct(sid_cand);

    /* Prefer full valid user:role:type[:mls] context (accepting u:r:, o:r:, etc.);
     * fall back cleanly to sid= or OHOS samgr callSid:/CallSid: when scontext= is absent/unknown. */
    if (auditd_is_selinux_context(scon_cand)) {
        snprintf(uf->scon, sizeof(uf->scon), "%s", scon_cand);
    } else if (auditd_is_selinux_context(sid_cand)) {
        snprintf(uf->scon, sizeof(uf->scon), "%s", sid_cand);
    } else {
        char csid[256];
        if (extract_samgr_call_sid(body, csid, sizeof(csid)) && auditd_is_selinux_context(csid)) {
            snprintf(uf->scon, sizeof(uf->scon), "%s", csid);
        } else if (scon_cand[0] && strcmp(scon_cand, "unknown") != 0) {
            snprintf(uf->scon, sizeof(uf->scon), "%s", scon_cand);
        } else if (sid_cand[0] && strcmp(sid_cand, "unknown") != 0) {
            snprintf(uf->scon, sizeof(uf->scon), "%s", sid_cand);
        }
    }

    extract_kv_token(scan, "tcontext=", uf->tcon, sizeof(uf->tcon));
    if (!uf->tcon[0] && scan != body) {
        extract_kv_token(body, "tcontext=", uf->tcon, sizeof(uf->tcon));
    }
    trim_trailing_token_punct(uf->tcon);
    if (strcmp(uf->tcon, "unknown") == 0) uf->tcon[0] = '\0';

    extract_kv_token(scan, "tclass=", uf->tcls, sizeof(uf->tcls));
    if (!uf->tcls[0] && scan != body) {
        extract_kv_token(body, "tclass=", uf->tcls, sizeof(uf->tcls));
    }
    trim_trailing_token_punct(uf->tcls);
    if (strcmp(uf->tcls, "unknown") == 0) uf->tcls[0] = '\0';

    if (avc_pos != NULL) {
        extract_braced_perms(avc_pos, uf->perms, sizeof(uf->perms));
    }

    extract_kv_token(scan, "service=", uf->service, sizeof(uf->service));
    if (!uf->service[0] && scan != body) {
        extract_kv_token(body, "service=", uf->service, sizeof(uf->service));
    }
    if (!uf->service[0]) {
        extract_kv_token(scan, "parameter=", uf->service, sizeof(uf->service));
        if (!uf->service[0] && scan != body) {
            extract_kv_token(body, "parameter=", uf->service, sizeof(uf->service));
        }
    }
    if (!uf->service[0]) {
        extract_kv_token(scan, "param=", uf->service, sizeof(uf->service));
        if (!uf->service[0] && scan != body) {
            extract_kv_token(body, "param=", uf->service, sizeof(uf->service));
        }
    }
    if (!uf->service[0]) {
        (void)extract_samgr_sa_id(body, uf->service, sizeof(uf->service));
    }
    trim_trailing_token_punct(uf->service);
}

static const char *classify_userspace_point(const char *line, const struct audit_userspace_fields *uf)
{
    if (uf && uf->tcls[0]) {
        if (strcmp(uf->tcls, "samgr_class") == 0) return "samgr_service_check";
        if (strcmp(uf->tcls, "parameter_service") == 0) return "param_service";
        if (strcmp(uf->tcls, "hdf_devmgr_class") == 0) return "hdf_devmgr";
    }
    if (strstr(line, "service_check") != NULL || strstr(line, "samgr_class") != NULL ||
        strstr(line, "SAMGR") != NULL || strstr(line, "SA_SELINUX") != NULL ||
        strstr(line, "callSid:") != NULL || strstr(line, "CallSid:") != NULL ||
        strstr(line, "callingSid:") != NULL) {
        return "samgr_service_check";
    }
    if (strstr(line, "parameter_service") != NULL || strstr(line, "param_watcher") != NULL ||
        strstr(line, "SelinuxCheckParam") != NULL) {
        return "param_service";
    }
    if (strstr(line, "hdf_devmgr") != NULL || strstr(line, "HdfDevMgr") != NULL ||
        strstr(line, "devsvc_manager_stub") != NULL) {
        return "hdf_devmgr";
    }
    if (strstr(line, "security_component") != NULL || strstr(line, "SecComp") != NULL) {
        return "security_component";
    }
    if (auditd_find_avc_tag_mem(line, strlen(line)) != NULL ||
        strstr(line, "SELinux") != NULL || strstr(line, "Selinux") != NULL ||
        strstr(line, "selinux") != NULL || strstr(line, "SELINUX") != NULL) {
        return "userspace_selinux";
    }
    return NULL;
}

static bool is_perm_word_char(unsigned char c)
{
    return isalnum(c) || c == '_' || c == '.';
}

static bool auditd_mem_has_ci_head(const char *s, size_t len,
                                   char lo, char hi,
                                   const char *tail, size_t tlen,
                                   bool word_bound)
{
    if (len < tlen + 1U) return false;
    const char *cur = s + 1U;
    const char *end = s + len;
    while ((size_t)(end - cur) >= tlen) {
        const char *hit = (const char *)memmem(cur, (size_t)(end - cur), tail, tlen);
        if (!hit) return false;
        char h = hit[-1];
        if (h == lo || h == hi) {
            if (!word_bound) return true;
            const char *wstart = hit - 1U;
            const char *wend = hit + tlen;
            bool left_ok = (wstart == s) || !is_perm_word_char((unsigned char)wstart[-1]);
            bool right_ok = (wend == end) || !is_perm_word_char((unsigned char)wend[0]);
            if (left_ok && right_ok) return true;
        }
        cur = hit + 1U;
    }
    return false;
}

static bool auditd_mem_has_word(const char *s, size_t len, const char *tok, size_t tlen)
{
    if (len < tlen) return false;
    const char *cur = s;
    const char *end = s + len;
    while ((size_t)(end - cur) >= tlen) {
        const char *hit = (const char *)memmem(cur, (size_t)(end - cur), tok, tlen);
        if (!hit) return false;
        const char *wend = hit + tlen;
        bool left_ok = (hit == s) || !is_perm_word_char((unsigned char)hit[-1]);
        bool right_ok = (wend == end) || !is_perm_word_char((unsigned char)wend[0]);
        if (left_ok && right_ok) return true;
        cur = hit + 1U;
    }
    return false;
}

static bool auditd_mem_has_alpha_left(const char *s, size_t len,
                                      char lo, char hi,
                                      const char *tail, size_t tlen)
{
    if (len < tlen + 1U) return false;
    const char *cur = s + 1U;
    const char *end = s + len;
    while ((size_t)(end - cur) >= tlen) {
        const char *hit = (const char *)memmem(cur, (size_t)(end - cur), tail, tlen);
        if (!hit) return false;
        char h = hit[-1];
        if (h == lo || h == hi) {
            const char *wstart = hit - 1U;
            if (wstart == s || !isalpha((unsigned char)wstart[-1])) return true;
        }
        cur = hit + 1U;
    }
    return false;
}

static bool auditd_hilog_has_fail_token(const char *s, size_t len)
{
    return auditd_mem_has_ci_head(s, len, 'f', 'F', "ail", 3U, false) ||
           memmem(s, len, "FAIL", 4U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'r', 'R', "eject", 5U, false) ||
           memmem(s, len, "REJECT", 6U) != NULL;
}

static bool auditd_hilog_has_perm_neg_token(const char *s, size_t len)
{
    return auditd_hilog_has_fail_token(s, len) ||
           auditd_mem_has_ci_head(s, len, 'r', 'R', "efus", 4U, false) ||
           memmem(s, len, "REFUS", 5U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'h', 'H', "aven't", 6U, false) ||
           auditd_mem_has_ci_head(s, len, 'm', 'M', "issing", 6U, false) ||
           memmem(s, len, "MISSING", 7U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'i', 'I', "nvalid", 6U, false) ||
           memmem(s, len, "INVALID", 7U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'f', 'F', "orbid", 5U, false) ||
           memmem(s, len, "FORBID", 6U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'u', 'U', "nauth", 5U, false) ||
           memmem(s, len, "UNAUTH", 6U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'w', 'W', "ithout", 6U, false) ||
           memmem(s, len, "WITHOUT", 7U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'c', 'C', "annot", 5U, false) ||
           memmem(s, len, "CANNOT", 6U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'e', 'E', "rror", 4U, false) ||
           memmem(s, len, "ERROR", 5U) != NULL ||
           auditd_mem_has_alpha_left(s, len, 'b', 'B', "lock", 4U) ||
           memmem(s, len, "BLOCK", 5U) != NULL ||
           auditd_mem_has_alpha_left(s, len, 'l', 'L', "ack", 3U) ||
           memmem(s, len, "LACK", 4U) != NULL ||
           auditd_mem_has_ci_head(s, len, 'n', 'N', "o", 1U, true) ||
           auditd_mem_has_word(s, len, "NO", 2U) ||
           auditd_mem_has_ci_head(s, len, 'n', 'N', "ot", 2U, true) ||
           auditd_mem_has_word(s, len, "NOT", 3U);
}

static bool auditd_hilog_has_avc_ctx_non_granted(const char *s, size_t len)
{
    bool has_ctx = memmem(s, len, "scontext=", 9U) != NULL ||
                   memmem(s, len, "tcontext=", 9U) != NULL ||
                   memmem(s, len, "tclass=", 7U) != NULL ||
                   memmem(s, len, "sid=", 4U) != NULL;
    if (!has_ctx) return false;
    return memmem(s, len, "granted", 7U) == NULL &&
           memmem(s, len, "GRANTED", 7U) == NULL;
}

static bool auditd_hilog_has_ep_token(const char *s, size_t len)
{
    return memmem(s, len, "Selinux", 7U) != NULL ||
           memmem(s, len, "selinux", 7U) != NULL ||
           memmem(s, len, "SELinux", 7U) != NULL ||
           memmem(s, len, "SELINUX", 7U) != NULL ||
           memmem(s, len, "samgr_class", 11U) != NULL ||
           memmem(s, len, "service_check", 13U) != NULL ||
           memmem(s, len, "SAMGR", 5U) != NULL ||
           memmem(s, len, "callSid:", 8U) != NULL ||
           memmem(s, len, "CallSid:", 8U) != NULL ||
           memmem(s, len, "callingSid:", 11U) != NULL ||
           memmem(s, len, "parameter_service", 17U) != NULL ||
           memmem(s, len, "param_watcher", 13U) != NULL ||
           memmem(s, len, "hdf_devmgr", 10U) != NULL ||
           memmem(s, len, "HdfDevMgr", 9U) != NULL ||
           memmem(s, len, "security_component", 18U) != NULL ||
           memmem(s, len, "SecComp", 7U) != NULL;
}

enum {
    AUDITD_SIG_AVC      = 1U << 0,
    AUDITD_SIG_DENIED   = 1U << 1,
    AUDITD_SIG_PERM     = 1U << 2,
    AUDITD_SIG_CHECK    = 1U << 3,
    AUDITD_SIG_LC_CHECK = 1U << 4,
};

static inline uint8_t auditd_hilog_check_anchor(const char *s, size_t len, size_t i, uint8_t t)
{
    switch (t) {
    case 1U: /* ':' -> avc: / AVC: with strict start/space/':' left boundary */
        if (i >= 3U &&
            ((s[i - 1U] == 'c' && s[i - 2U] == 'v' && s[i - 3U] == 'a') ||
             (s[i - 1U] == 'C' && s[i - 2U] == 'V' && s[i - 3U] == 'A')) &&
            (i == 3U || isspace((unsigned char)s[i - 4U]) || s[i - 4U] == ':')) {
            return AUDITD_SIG_AVC;
        }
        return 0U;
    case 2U: /* 'n' -> denied / Denied */
        if (i >= 2U && i + 3U < len &&
            s[i + 1U] == 'i' && s[i + 2U] == 'e' && s[i + 3U] == 'd' &&
            s[i - 1U] == 'e' && (s[i - 2U] == 'd' || s[i - 2U] == 'D')) {
            return AUDITD_SIG_DENIED;
        }
        return 0U;
    case 4U: /* 'N' -> DENIED */
        if (i >= 2U && i + 3U < len &&
            s[i + 1U] == 'I' && s[i + 2U] == 'E' && s[i + 3U] == 'D' &&
            s[i - 1U] == 'E' && s[i - 2U] == 'D') {
            return AUDITD_SIG_DENIED;
        }
        return 0U;
    case 8U: /* 'm' -> standalone word permission(s) / Permission(s) */
        if (i >= 3U && i + 6U < len &&
            s[i + 1U] == 'i' && s[i + 2U] == 's' && s[i + 3U] == 's' &&
            s[i + 4U] == 'i' && s[i + 5U] == 'o' && s[i + 6U] == 'n' &&
            s[i - 1U] == 'r' && s[i - 2U] == 'e' &&
            (s[i - 3U] == 'p' || s[i - 3U] == 'P')) {
            bool left_ok = (i == 3U) || !is_perm_word_char((unsigned char)s[i - 4U]);
            size_t wend = i + 7U;
            if (wend < len && s[wend] == 's') wend++;
            bool right_ok = (wend == len) || !is_perm_word_char((unsigned char)s[wend]);
            if (left_ok && right_ok) return AUDITD_SIG_PERM;
        }
        return 0U;
    case 16U: /* 'M' -> standalone word PERMISSION(S) */
        if (i >= 3U && i + 6U < len &&
            s[i + 1U] == 'I' && s[i + 2U] == 'S' && s[i + 3U] == 'S' &&
            s[i + 4U] == 'I' && s[i + 5U] == 'O' && s[i + 6U] == 'N' &&
            s[i - 1U] == 'R' && s[i - 2U] == 'E' && s[i - 3U] == 'P') {
            bool left_ok = (i == 3U) || !is_perm_word_char((unsigned char)s[i - 4U]);
            size_t wend = i + 7U;
            if (wend < len && s[wend] == 'S') wend++;
            bool right_ok = (wend == len) || !is_perm_word_char((unsigned char)s[wend]);
            if (left_ok && right_ok) return AUDITD_SIG_PERM;
        }
        return 0U;
    case 32U: /* 'k' -> Check / check */
        if (i >= 4U && s[i - 1U] == 'c' && s[i - 2U] == 'e' && s[i - 3U] == 'h') {
            if (s[i - 4U] == 'C') return AUDITD_SIG_CHECK;
            if (s[i - 4U] == 'c') return AUDITD_SIG_LC_CHECK;
        }
        return 0U;
    case 64U: /* 'K' -> CHECK */
        if (i >= 4U && s[i - 1U] == 'C' && s[i - 2U] == 'E' &&
            s[i - 3U] == 'H' && s[i - 4U] == 'C') {
            return AUDITD_SIG_CHECK;
        }
        return 0U;
    default:
        return 0U;
    }
}

/* Single-pass O(n) zero-allocation prefilter for bare unfiltered hilog streams.
 * Touches each byte once via a 256-byte rare-anchor table (zero Bionic twoway_memmem()
 * calls on >99% of routine lines) while suppressing high-volume non-denial noise:
 *   - C01800/samgr/SAMGR: CheckCondition:... / CheckSaIsImmediatelyRecycle / CheckEventUsedLocked
 *   - C05A05/.../SecCompEnhanceClient: [RegisterCheckCallback]Register secComp:...
 *   - C05A05/security_component_service/SecCompService: Grant/revoke save/paste permission
 *   - C01800/samgr/SAMGR: proc:dlp_permission_service (identifier, not standalone word)
 *   - C02C03/PARAM_WATCHER: key:accesstoken.permission.sec.comp.status (dotted key)
 *   - C01800/samgr/SA_SELINUX: GetServiceCheck ... ret:suc (no fail/reject token)
 *   - C02B2B/av_codec_service: video/avc:, codec/avc:, omx.h264-avc:, avc: fps=60 */
static bool auditd_hilog_line_may_match(const char *s, size_t len)
{
    if (!s || len < 4U) return false;
    static const uint8_t k_trig[256] = {
        [':'] = 1U,
        ['n'] = 2U,
        ['N'] = 4U,
        ['m'] = 8U,
        ['M'] = 16U,
        ['k'] = 32U,
        ['K'] = 64U,
    };
    uint8_t flags = 0U;
    size_t i = 0U;
    while (i + 4U <= len) {
        uint8_t m = k_trig[(unsigned char)s[i]] |
                    k_trig[(unsigned char)s[i + 1U]] |
                    k_trig[(unsigned char)s[i + 2U]] |
                    k_trig[(unsigned char)s[i + 3U]];
        if (__builtin_expect(m != 0U, 0)) {
            for (size_t j = i; j < i + 4U; ++j) {
                uint8_t t = k_trig[(unsigned char)s[j]];
                if (t != 0U) flags |= auditd_hilog_check_anchor(s, len, j, t);
            }
        }
        i += 4U;
    }
    for (; i < len; ++i) {
        uint8_t t = k_trig[(unsigned char)s[i]];
        if (t != 0U) flags |= auditd_hilog_check_anchor(s, len, i, t);
    }
    if (flags == 0U) return false;

    if (flags & AUDITD_SIG_AVC) {
        if ((flags & AUDITD_SIG_DENIED) || auditd_hilog_has_avc_ctx_non_granted(s, len)) {
            return true;
        }
    }
    int ep_cached = -1;
    if (flags & AUDITD_SIG_DENIED) {
        ep_cached = auditd_hilog_has_ep_token(s, len) ? 1 : 0;
        if (ep_cached) return true;
    }
    if (flags & AUDITD_SIG_PERM) {
        if (ep_cached < 0) ep_cached = auditd_hilog_has_ep_token(s, len) ? 1 : 0;
        if (ep_cached && auditd_hilog_has_perm_neg_token(s, len)) return true;
    }
    if (flags & AUDITD_SIG_CHECK) {
        if (auditd_hilog_has_fail_token(s, len)) {
            if (ep_cached < 0) ep_cached = auditd_hilog_has_ep_token(s, len) ? 1 : 0;
            if (ep_cached) return true;
        }
    }
    if (flags & AUDITD_SIG_LC_CHECK) {
        if (auditd_hilog_has_fail_token(s, len) &&
            (memmem(s, len, "SecComp", 7U) != NULL ||
             memmem(s, len, "security_component", 18U) != NULL)) {
            return true;
        }
    }
    return false;
}

static void auditd_process_hilog_line_matched(struct auditd_state *st, const char *raw_line, FILE *ledger_fp)
{
    const char *body = strip_hilog_header(raw_line);
    struct audit_userspace_fields uf;
    auditd_parse_userspace_hilog_fields(body, &uf);

    const char *ep = classify_userspace_point(raw_line, &uf);
    if (!ep) return;

    char clean[768];
    snprintf(clean, sizeof(clean), "%s", body);
    size_t clen = strlen(clean);
    while (clen > 0 && (clean[clen - 1U] == '\n' || clean[clen - 1U] == '\r')) clean[--clen] = '\0';

    char dkey[1792];
    snprintf(dkey, sizeof(dkey), "U|%s|%s|%s|%s|%s|%s|%s",
             ep, uf.scon, uf.tcon, uf.tcls, uf.perms, uf.service, clean);
    if (dedup_seen_or_insert(&st->dedup, dkey)) return;

    auditd_lock_ledger(st);
    if (ledger_fp) {
        fputs("{\"src\":\"userspace_hilog\",\"enforcement_point\":", ledger_fp);
        json_write_escaped(ledger_fp, ep);
        fputs(",\"scontext\":", ledger_fp);
        json_write_escaped(ledger_fp, uf.scon);
        fputs(",\"tcontext\":", ledger_fp);
        json_write_escaped(ledger_fp, uf.tcon);
        fputs(",\"tclass\":", ledger_fp);
        json_write_escaped(ledger_fp, uf.tcls);
        fputs(",\"perms\":", ledger_fp);
        json_write_escaped(ledger_fp, uf.perms);
        fputs(",\"service\":", ledger_fp);
        json_write_escaped(ledger_fp, uf.service);
        fputs(",\"msg\":", ledger_fp);
        json_write_escaped(ledger_fp, clean);
        fputs("}\n", ledger_fp);
        fflush(ledger_fp);
    }
    st->userspace_avc_written++;
    auditd_unlock_ledger(st);
}

static void auditd_process_hilog_line_len(struct auditd_state *st,
                                          const char *raw_line,
                                          size_t len,
                                          FILE *ledger_fp)
{
    if (!st || !raw_line || len == 0U) return;
    if (!auditd_hilog_line_may_match(raw_line, len)) return;
    auditd_process_hilog_line_matched(st, raw_line, ledger_fp);
}

#ifdef DIJUN_SELINUX_AUDITD_UNIT_TEST
static void auditd_process_hilog_line(struct auditd_state *st, const char *raw_line, FILE *ledger_fp)
{
    if (!st || !raw_line || !raw_line[0]) return;
    auditd_process_hilog_line_len(st, raw_line, strlen(raw_line), ledger_fp);
}
#endif

static void auditd_hilog_stream_set_filter_state(struct audit_hilog_stream *hs, uint8_t state)
{
    if (!hs) return;
    hs->filter_state = state;
    hs->use_bare_fallback = (state == AUDITD_HILOG_BARE_PROBING ||
                             state == AUDITD_HILOG_BARE_CONFIRMED);
}

static void auditd_hilog_stream_init(struct audit_hilog_stream *hs)
{
    memset(hs, 0, sizeof(*hs));
    hs->pid = -1;
    hs->fd = -1;
    hs->stable_reset_ms = AUDITD_HILOG_STABLE_RESET_MS;
    hs->reap_grace_ms = AUDITD_HILOG_REAP_GRACE_MS;
    hs->filter_fallback_streak = AUDITD_HILOG_FILTER_FALLBACK_STREAK;
    auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_FILTER_ACTIVE);
}

/* Safe 4-state degradation & recovery state machine for server-filtered hilog CLI flags:
 *   FILTER_ACTIVE -> BARE_PROBING -> FILTER_RECHECK -> {FILTER_ACTIVE | BARE_CONFIRMED}
 * - Rapid normal exits (WIFEXITED, excluding exec failures 126/127) with zero stdout bytes
 *   in FILTER_ACTIVE increment filtered_fail_streak; once it reaches filter_fallback_streak
 *   (default 5, ~7.5s..15.5s with exponential backoff), enter BARE_PROBING so an unsupported
 *   CLI flag on a future OS update never causes zero userspace AVC capture.
 * - If filtered mode streamed any stdout bytes (session_bytes > 0), required SIGKILL, died
 *   by an external signal (e.g. LMKD/OOM SIGKILL -> !normal_exit), or failed exec (126/127),
 *   CLI flags were not rejected, so never drop server-side filtering.
 * - In BARE_PROBING:
 *   1) If bare exits normally with 0 bytes, hilogd itself is still unavailable -> re-arm
 *      FILTER_ACTIVE while keeping hilog_bo exponential backoff intact.
 *   2) If bare streams bytes (session_bytes > 0), hilogd is NOW confirmed alive -> perform a
 *      single bounded FILTER_RECHECK so a slow hilogd startup (7.5s..15.5s window) returns to
 *      low-CPU server-filtered mode instead of staying stuck in bare mode for the entire boot.
 * - In FILTER_RECHECK:
 *   1) Streaming bytes or stable uptime promotes back to FILTER_ACTIVE.
 *   2) A normal 0-byte exit while hilogd is alive proves CLI flags are rejected -> latches
 *      BARE_CONFIRMED permanently for this boot (zero flapping, 100% lossless). */
static void auditd_hilog_stream_record_exit(struct audit_hilog_stream *hs,
                                            bool was_stable,
                                            bool normal_exit)
{
    if (!hs) return;
    if (was_stable) {
        hs->filtered_fail_streak = 0U;
        if (hs->filter_state == AUDITD_HILOG_FILTER_RECHECK) {
            auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_FILTER_ACTIVE);
        }
        return;
    }
    if (hs->last_forced_kill || !normal_exit) {
        return;
    }
    if (hs->last_spawn_used_filter) {
        if (hs->session_bytes > 0ULL) {
            hs->filtered_fail_streak = 0U;
            if (hs->filter_state == AUDITD_HILOG_FILTER_RECHECK) {
                auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_FILTER_ACTIVE);
            }
            return;
        }
        if (hs->filter_state == AUDITD_HILOG_FILTER_RECHECK) {
            auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_BARE_CONFIRMED);
            return;
        }
        uint32_t thresh = hs->filter_fallback_streak
                              ? hs->filter_fallback_streak
                              : AUDITD_HILOG_FILTER_FALLBACK_STREAK;
        if (hs->filtered_fail_streak < UINT32_MAX) {
            hs->filtered_fail_streak++;
        }
        if (hs->filtered_fail_streak >= thresh) {
            auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_BARE_PROBING);
        }
    } else {
        if (hs->filter_state == AUDITD_HILOG_BARE_CONFIRMED) {
            return;
        }
        if (hs->session_bytes == 0ULL) {
            auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_FILTER_ACTIVE);
            hs->filtered_fail_streak = 0U;
        } else if (hs->filter_state == AUDITD_HILOG_BARE_PROBING) {
            auditd_hilog_stream_set_filter_state(hs, AUDITD_HILOG_FILTER_RECHECK);
            hs->filtered_fail_streak = 0U;
        }
    }
}

static void auditd_hilog_stream_emit_buf(struct audit_hilog_stream *hs,
                                         struct auditd_state *st,
                                         FILE *ledger_fp)
{
    while (hs->line_len > 0U && hs->line_buf[hs->line_len - 1U] == '\r') {
        hs->line_len--;
    }
    hs->line_buf[hs->line_len] = '\0';
    if (hs->line_len > 0U) {
        auditd_process_hilog_line_len(st, hs->line_buf, hs->line_len, ledger_fp);
    }
    hs->line_len = 0U;
}

static void auditd_hilog_stream_feed_bytes(struct audit_hilog_stream *hs,
                                           struct auditd_state *st,
                                           const char *buf,
                                           size_t len,
                                           FILE *ledger_fp)
{
    if (!hs || !st || !buf || len == 0U) return;
    size_t i = 0U;
    size_t slow_until = 0U;
    bool no_nl_left = false;
    while (i < len) {
        if (hs->skip_long_line) {
            if (no_nl_left) return;
            const char *nl = (const char *)memchr(buf + i, '\n', len - i);
            if (!nl) return;
            i = (size_t)(nl - buf) + 1U;
            hs->skip_long_line = false;
            continue;
        }
        /* Strictly O(n) zero-copy SIMD fast path for complete NUL-free lines within line_buf.
         * Skip leading NULs and track slow_until / no_nl_left so adversarial NUL floods or
         * newline-free chunks can never trigger quadratic memchr() rescans. */
        if (hs->line_len == 0U && !no_nl_left && i >= slow_until) {
            while (i < len && buf[i] == '\0') i++;
            if (i >= len) break;
            const char *p = buf + i;
            const char *nl = (const char *)memchr(p, '\n', len - i);
            if (nl != NULL) {
                size_t nl_pos = (size_t)(nl - buf);
                size_t seg_len = nl_pos - i;
                if (seg_len < sizeof(hs->line_buf) && memchr(p, '\0', seg_len) == NULL) {
                    size_t l = seg_len;
                    while (l > 0U && p[l - 1U] == '\r') l--;
                    if (l > 0U && auditd_hilog_line_may_match(p, l)) {
                        memcpy(hs->line_buf, p, l);
                        hs->line_buf[l] = '\0';
                        auditd_process_hilog_line_matched(st, hs->line_buf, ledger_fp);
                    }
                    i = nl_pos + 1U;
                    continue;
                }
                slow_until = nl_pos + 1U;
            } else {
                no_nl_left = true;
            }
        }
        char ch = buf[i++];
        if (ch == '\0') {
            continue; /* ignore stray NUL bytes so memmem/strstr/strlen never truncate prematurely */
        }
        if (ch == '\n') {
            auditd_hilog_stream_emit_buf(hs, st, ledger_fp);
        } else if (hs->line_len + 1U < sizeof(hs->line_buf)) {
            hs->line_buf[hs->line_len++] = ch;
        } else {
            /* Safe truncation: emit filled prefix once and discard remainder until '\n'. */
            auditd_hilog_stream_emit_buf(hs, st, ledger_fp);
            hs->skip_long_line = true;
        }
    }
}

static void auditd_hilog_stream_flush_eof(struct audit_hilog_stream *hs,
                                          struct auditd_state *st,
                                          FILE *ledger_fp)
{
    if (!hs || !st) return;
    if (!hs->skip_long_line && hs->line_len > 0U) {
        auditd_hilog_stream_emit_buf(hs, st, ledger_fp);
    }
    hs->line_len = 0U;
    hs->skip_long_line = false;
}

static size_t auditd_hilog_stream_read_bounded(struct audit_hilog_stream *hs,
                                               struct auditd_state *st,
                                               FILE *ledger_fp,
                                               unsigned int max_reads,
                                               size_t max_bytes,
                                               bool *out_eof)
{
    if (out_eof) *out_eof = false;
    if (!hs || hs->fd < 0) {
        if (out_eof) *out_eof = true;
        return 0U;
    }
    char rbuf[AUDITD_HILOG_READ_BUF_SIZE];
    size_t total_bytes = 0U;
    for (unsigned int reads = 0U; reads < max_reads && total_bytes < max_bytes; ++reads) {
        size_t want = sizeof(rbuf);
        size_t rem = max_bytes - total_bytes;
        if (rem < want) want = rem;
        ssize_t n = read(hs->fd, rbuf, want);
        if (n > 0) {
            total_bytes += (size_t)n;
            if (UINT64_MAX - hs->session_bytes >= (uint64_t)n) {
                hs->session_bytes += (uint64_t)n;
            } else {
                hs->session_bytes = UINT64_MAX;
            }
            auditd_hilog_stream_feed_bytes(hs, st, rbuf, (size_t)n, ledger_fp);
            continue;
        }
        if (n == 0) {
            if (out_eof) *out_eof = true;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (out_eof) *out_eof = true;
        break;
    }
    return total_bytes;
}

#ifdef DIJUN_SELINUX_AUDITD_UNIT_TEST
__attribute__((unused)) static size_t auditd_hilog_stream_read_max(struct audit_hilog_stream *hs,
                                           struct auditd_state *st,
                                           FILE *ledger_fp,
                                           unsigned int max_reads,
                                           bool *out_eof)
{
    return auditd_hilog_stream_read_bounded(hs, st, ledger_fp, max_reads, SIZE_MAX, out_eof);
}
#endif

static size_t auditd_hilog_stream_read(struct audit_hilog_stream *hs,
                                       struct auditd_state *st,
                                       FILE *ledger_fp,
                                       bool *out_eof)
{
    return auditd_hilog_stream_read_bounded(hs, st, ledger_fp,
                                            AUDITD_HILOG_MAX_READS_PER_TICK, SIZE_MAX, out_eof);
}

static int auditd_retry_dup2(int oldfd, int newfd)
{
    int rc;
    do {
        rc = dup2(oldfd, newfd);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static bool auditd_reap_pid_now(pid_t pid, int *out_status)
{
    for (;;) {
        int wst = 0;
        pid_t wr = waitpid(pid, &wst, WNOHANG);
        if (wr == pid) {
            if (out_status) *out_status = wst;
            return true;
        }
        if (wr == 0) return false;
        if (errno == EINTR) continue;
        return true; /* ECHILD */
    }
}

static void auditd_reap_pid_blocking(pid_t pid, int *out_status)
{
    for (;;) {
        int wst = 0;
        pid_t wr = waitpid(pid, &wst, 0);
        if (wr == pid) {
            if (out_status) *out_status = wst;
            return;
        }
        if (wr < 0 && errno == EINTR) continue;
        return;
    }
}

static bool auditd_sleep_ms_once(uint64_t ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000ULL);
    req.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    return (nanosleep(&req, NULL) != 0 && errno == EINTR);
}

#ifdef DIJUN_SELINUX_AUDITD_UNIT_TEST
static void auditd_sleep_ms(uint64_t ms)
{
    (void)auditd_sleep_ms_once(ms);
}
#endif

static void auditd_mark_extra_fds_cloexec(void)
{
#ifdef __NR_close_range
    /* Mark all fds >= 3 FD_CLOEXEC atomically (Linux 5.11+, safe under ASan/TSan before exec). */
    if (syscall(__NR_close_range, 3U, ~0U, 4U /* CLOSE_RANGE_CLOEXEC */) == 0) {
        return;
    }
#endif
    for (int fd = 3; fd < 1024; ++fd) {
        int fl = fcntl(fd, F_GETFD, 0);
        if (fl >= 0 && (fl & FD_CLOEXEC) == 0) {
            (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        }
    }
}

static void auditd_hilog_stream_stop(struct audit_hilog_stream *hs,
                                     bool force_terminate,
                                     int *out_status)
{
    if (!hs) return;
    hs->last_forced_kill = false;
    if (hs->fd >= 0) {
        close(hs->fd);
        hs->fd = -1;
    }
    hs->line_len = 0U;
    hs->skip_long_line = false;
    if (hs->pid <= 0) {
        hs->pid = -1;
        return;
    }
    pid_t pid = hs->pid;
    hs->pid = -1;

    if (auditd_reap_pid_now(pid, out_status)) return;

    if (!force_terminate) {
        /* When EOF arrives as child exits, close(stdout) can precede exit_notify() slightly.
         * Poll up to 50ms in 5ms steps (exits immediately on first reap in the normal case). */
        for (int i = 0; i < 10; ++i) {
            (void)auditd_sleep_ms_once(5ULL);
            if (auditd_reap_pid_now(pid, out_status)) return;
        }
    }

    if (kill(pid, SIGTERM) != 0 && errno == ESRCH) {
        (void)auditd_reap_pid_now(pid, out_status);
        return;
    }

    uint64_t grace = hs->reap_grace_ms ? hs->reap_grace_ms : AUDITD_HILOG_REAP_GRACE_MS;
    uint64_t start_ms = auditd_monotonic_ms();
    uint64_t deadline = (UINT64_MAX - start_ms < grace) ? UINT64_MAX : (start_ms + grace);
    uint64_t max_sleeps = (grace / 5ULL) + 2ULL;
    uint64_t sleeps = 0ULL;
    unsigned int eintr_cnt = 0U;
    while (sleeps < max_sleeps) {
        if (auditd_reap_pid_now(pid, out_status)) return;
        if (auditd_monotonic_ms() >= deadline) break;
        if (auditd_sleep_ms_once(5ULL)) {
            if (++eintr_cnt >= 64U) break;
            continue; /* re-check waitpid immediately without burning full sleep budget */
        }
        sleeps++;
    }

    if (auditd_reap_pid_now(pid, out_status)) return;
    hs->last_forced_kill = true;
    (void)kill(pid, SIGKILL);
    auditd_reap_pid_blocking(pid, out_status);
}

/* Spawn persistent server-filtered /system/bin/hilog (NO -x, NO -e, NO -L, NO -T):
 *   hilog -t core,init -D 0xD005A03,0xD001800,0xD002510,0xD002CFF,0xD005A05
 * (or bare /system/bin/hilog if hs->use_bare_fallback was engaged after repeated zero-output
 * rapid exits). Verified against on-slot system_b_mod02_fit.img hilog/libhilog_inner.so/hilogd:
 *   - OutputRqst.noBlock (+0x177) is 0: hilogd dumps matching ring-buffer entries from head and
 *     blocks on condition_variable::wait (0x2ad10), discarding >96.8% non-matching logs in
 *     hilogd::ConditionMatch (0x3452c) BEFORE memcpy_s/Socket::WriteV (zero pipe wakeups).
 *   - Without -e, LogContent.regex (+0x30) is empty: libhilog_inner.so::GetFormattedLog()
 *     (0x2eb5c..0x2eb70) skips 0x2ed90 regcomp / 0x2edac regexec / 0x2edb8 regfree completely.
 *   - In-process 256B rare-anchor prefilter remains enabled as zero-allocation second-line defense.
 *   - Child clears O_NONBLOCK on STDOUT_FILENO so hilog's raw write(1, ...) applies backpressure
 *     instead of dropping lines on EAGAIN during early-boot log bursts. */
static bool auditd_hilog_stream_start(struct audit_hilog_stream *hs,
                                      const char *cmd_path,
                                      uint64_t now_ms,
                                      const sigset_t *child_sigmask)
{
    if (!hs || !cmd_path || !cmd_path[0]) return false;
    if (hs->fd >= 0 || hs->pid > 0) {
        auditd_hilog_stream_stop(hs, true, NULL);
    }
    if (access(cmd_path, X_OK) != 0) return false;

    bool use_filter = !hs->use_bare_fallback;
    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_NONBLOCK | O_CLOEXEC) != 0) return false;

    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        /* Async-signal-safe child setup only. Reset signal dispositions and unblock
         * BEFORE arming PR_SET_PDEATHSIG so an inherited auditd_sig_handler can never
         * swallow the parent-death SIGTERM if SIGTERM was unblocked across fork(). */
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        (void)sigaction(SIGTERM, &dfl, NULL);
        (void)sigaction(SIGINT, &dfl, NULL);
        (void)sigaction(SIGPIPE, &dfl, NULL);
        if (child_sigmask) {
            sigset_t cm = *child_sigmask;
            sigdelset(&cm, SIGTERM);
            sigdelset(&cm, SIGINT);
            sigdelset(&cm, SIGPIPE);
            (void)sigprocmask(SIG_SETMASK, &cm, NULL);
        } else {
            sigset_t unblk;
            sigemptyset(&unblk);
            sigaddset(&unblk, SIGTERM);
            sigaddset(&unblk, SIGINT);
            sigaddset(&unblk, SIGPIPE);
            (void)sigprocmask(SIG_UNBLOCK, &unblk, NULL);
        }

        (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() != parent_pid) {
            _exit(127);
        }

        int rfd = pfd[0];
        int wfd = pfd[1];
        if (rfd != STDOUT_FILENO) {
            close(rfd);
        }
        if (wfd == STDOUT_FILENO) {
            (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        } else {
            if (auditd_retry_dup2(wfd, STDOUT_FILENO) < 0) _exit(127);
            close(wfd);
        }

        /* Restore blocking mode on child write end only (parent pfd[0] stays O_NONBLOCK). */
        int wfl = fcntl(STDOUT_FILENO, F_GETFL, 0);
        if (wfl >= 0 && (wfl & O_NONBLOCK)) {
            (void)fcntl(STDOUT_FILENO, F_SETFL, wfl & ~O_NONBLOCK);
        }

        bool nul_rdwr = true;
        int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nul < 0) {
            nul_rdwr = false;
            nul = open("/dev/null", O_WRONLY | O_CLOEXEC);
        }
        if (nul >= 0) {
            if (nul == STDERR_FILENO) {
                (void)fcntl(STDERR_FILENO, F_SETFD, 0);
            } else {
                (void)auditd_retry_dup2(nul, STDERR_FILENO);
            }
            if (nul_rdwr) {
                if (nul == STDIN_FILENO) {
                    (void)fcntl(STDIN_FILENO, F_SETFD, 0);
                } else {
                    (void)auditd_retry_dup2(nul, STDIN_FILENO);
                }
            }
            if (nul != STDERR_FILENO && nul != STDOUT_FILENO &&
                (!nul_rdwr || nul != STDIN_FILENO)) {
                close(nul);
            }
        }

        auditd_mark_extra_fds_cloexec();
        if (use_filter) {
            execl(cmd_path, "hilog",
                  "-t", AUDITD_HILOG_SERVER_TYPES,
                  "-D", AUDITD_HILOG_SERVER_DOMAINS,
                  (char *)NULL);
        } else {
            execl(cmd_path, "hilog", (char *)NULL);
        }
        _exit(127);
    }

    close(pfd[1]);
    hs->pid = pid;
    hs->fd = pfd[0];
    hs->started_ms = now_ms;
    hs->session_bytes = 0ULL;
    hs->line_len = 0U;
    hs->skip_long_line = false;
    hs->last_spawn_used_filter = use_filter;
    hs->spawn_count++;
    return true;
}

static void auditd_read_hilog_file(struct auditd_state *st,
                                   const char *path,
                                   FILE *ledger_fp)
{
    int hfd = open(path, O_RDONLY | O_CLOEXEC);
    if (hfd < 0) return;
    struct audit_hilog_stream tmp;
    auditd_hilog_stream_init(&tmp);
    char rbuf[AUDITD_HILOG_READ_BUF_SIZE];
    for (;;) {
        ssize_t n = read(hfd, rbuf, sizeof(rbuf));
        if (n > 0) {
            auditd_hilog_stream_feed_bytes(&tmp, st, rbuf, (size_t)n, ledger_fp);
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    auditd_hilog_stream_flush_eof(&tmp, st, ledger_fp);
    close(hfd);
}

static bool auditd_stop_pending(bool masked_stop)
{
    if (g_auditd_stop) return true;
    if (!masked_stop) return false;
    sigset_t pend;
    if (sigpending(&pend) != 0) return false;
    return (sigismember(&pend, SIGTERM) == 1 || sigismember(&pend, SIGINT) == 1);
}

static int auditd_run_ex(const char *sysroot,
                         const char *inode_map_override,
                         const char *out_dir_override,
                         const char *kmsg_override,
                         const char *hilog_file_override,
                         bool once_mode,
                         const struct auditd_run_opts *opts)
{
    char conf_p[512], map_p[512], out_dir[512], kmsg_p[512];
    join_audit_path(conf_p, sizeof(conf_p), sysroot, "/data/vendor/dijun/selinux_phase.conf");
    if (auditd_parse_selinux_phase(conf_p) == 2) {
        return 0; /* Phase 2 Enforcing=1: strictly exit 0 immediately */
    }

    if (inode_map_override && inode_map_override[0]) {
        snprintf(map_p, sizeof(map_p), "%s", inode_map_override);
    } else {
        join_audit_path(map_p, sizeof(map_p), sysroot, "/vendor/etc/dijun/super_inode_map.tsv");
    }
    if (out_dir_override && out_dir_override[0]) {
        snprintf(out_dir, sizeof(out_dir), "%s", out_dir_override);
    } else {
        join_audit_path(out_dir, sizeof(out_dir), sysroot, "/data/vendor/dijun/selinux_audit");
    }
    if (kmsg_override && kmsg_override[0]) {
        snprintf(kmsg_p, sizeof(kmsg_p), "%s", kmsg_override);
    } else {
        join_audit_path(kmsg_p, sizeof(kmsg_p), sysroot, "/dev/kmsg");
    }

    if (mkdir_p_mode(out_dir, 0755) != 0) return 2;
    /* Ensure audit ledger directory itself is readable/traversable by uid=2000 shell
     * regardless of process umask or preexisting 0750 directory, without touching parents. */
    (void)chmod(out_dir, 0755);

    char seq_p[640], ledger_p[640], latest_p[640], ledger_base[64];
    if (snprintf(seq_p, sizeof(seq_p), "%s/boot_seq", out_dir) >= (int)sizeof(seq_p)) return 2;
    unsigned long boot_seq = 1UL;
    {
        FILE *sf = fopen(seq_p, "re");
        if (sf) {
            char sb[32];
            if (fgets(sb, sizeof(sb), sf) != NULL) {
                const char *sp = sb;
                while (*sp == ' ' || *sp == '\t') sp++;
                if (isdigit((unsigned char)*sp)) {
                    errno = 0;
                    char *end = NULL;
                    unsigned long prev = strtoul(sp, &end, 10);
                    if (errno == 0 && end > sp && prev < ULONG_MAX) {
                        boot_seq = prev + 1UL;
                    }
                }
            }
            fclose(sf);
        }
        sf = fopen(seq_p, "we");
        if (sf) {
            fprintf(sf, "%lu\n", boot_seq);
            fclose(sf);
            (void)chmod(seq_p, 0644);
        }
    }
    snprintf(ledger_base, sizeof(ledger_base), "avc_ledger_boot_%lu.jsonl", boot_seq);
    if (snprintf(ledger_p, sizeof(ledger_p), "%s/%s", out_dir, ledger_base) >= (int)sizeof(ledger_p) ||
        snprintf(latest_p, sizeof(latest_p), "%s/latest.jsonl", out_dir) >= (int)sizeof(latest_p)) {
        return 2;
    }
    int lfd = open(ledger_p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (lfd < 0) return 3;
    (void)chmod(ledger_p, 0644);
    FILE *ledger_fp = fdopen(lfd, "a");
    if (!ledger_fp) {
        close(lfd);
        return 3;
    }
    (void)unlink(latest_p);
    (void)symlink(ledger_base, latest_p);

    /* Open and pre-snapshot /dev/kmsg BEFORE parsing super_inode_map.tsv / /sys/block
     * so ultra-early kernel audit serials are captured before the 128 KiB kmsg ring wraps. */
    int kfd = open(kmsg_p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (kfd >= 0) {
        (void)lseek(kfd, 0, SEEK_SET);
    }
    struct stat kst;
    bool have_kst = (kfd >= 0 && fstat(kfd, &kst) == 0);
    bool kmsg_is_chr = (have_kst && S_ISCHR(kst.st_mode));
    bool kmsg_is_reg = (have_kst && S_ISREG(kst.st_mode));
    struct auditd_early_kmsg_snap early_snap;
    memset(&early_snap, 0, sizeof(early_snap));
    auditd_snapshot_early_kmsg_fd(kfd, kmsg_is_chr,
                                  (opts != NULL && opts->force_early_kmsg_snapshot && kmsg_is_reg),
                                  &early_snap);

    struct auditd_state st;
    auditd_state_init(&st);
    (void)auditd_load_inode_map(&st, map_p);
    auditd_scan_dm_names(&st, sysroot);

    if (early_snap.count > 0U) {
        uint64_t snap_ms = auditd_monotonic_ms();
        for (size_t i = 0; i < early_snap.count; ++i) {
            auditd_process_kmsg_line_at(&st, early_snap.lines[i], ledger_fp, snap_ms);
        }
        if (opts && opts->out_early_snap_lines) {
            *opts->out_early_snap_lines = (uint64_t)early_snap.count;
        }
        auditd_early_snap_free(&early_snap);
    } else if (opts && opts->out_early_snap_lines) {
        *opts->out_early_snap_lines = 0ULL;
    }

    struct audit_hilog_backoff hilog_bo;
    hilog_backoff_init(&hilog_bo);
    struct audit_hilog_stream hilog_st;
    auditd_hilog_stream_init(&hilog_st);
    const char *hilog_cmd = "/system/bin/hilog";
    if (opts) {
        if (opts->hilog_cmd_override && opts->hilog_cmd_override[0]) {
            hilog_cmd = opts->hilog_cmd_override;
        }
        if (opts->hilog_fail_base_ms > 0ULL) {
            hilog_bo.min_interval_ms = opts->hilog_fail_base_ms;
            hilog_bo.fail_base_ms = opts->hilog_fail_base_ms;
        }
        if (opts->hilog_fail_max_ms > 0ULL) {
            hilog_bo.fail_max_ms = opts->hilog_fail_max_ms;
        }
        if (opts->hilog_stable_reset_ms > 0ULL) {
            hilog_st.stable_reset_ms = opts->hilog_stable_reset_ms;
        }
        if (opts->hilog_reap_grace_ms > 0ULL) {
            hilog_st.reap_grace_ms = opts->hilog_reap_grace_ms;
        }
        if (opts->hilog_filter_fallback_streak > 0U) {
            hilog_st.filter_fallback_streak = opts->hilog_filter_fallback_streak;
        }
    }
    bool has_hilog_file = (hilog_file_override != NULL && hilog_file_override[0] != '\0');
    bool has_hilog_stream = (!once_mode && !has_hilog_file && hilog_cmd[0] != '\0');

    struct sigaction old_pipe_sa, ign_sa;
    memset(&ign_sa, 0, sizeof(ign_sa));
    ign_sa.sa_handler = SIG_IGN;
    sigemptyset(&ign_sa.sa_mask);
    bool saved_pipe = (!once_mode && sigaction(SIGPIPE, &ign_sa, &old_pipe_sa) == 0);

    sigset_t stop_mask, orig_mask;
    sigemptyset(&stop_mask);
    sigaddset(&stop_mask, SIGTERM);
    sigaddset(&stop_mask, SIGINT);
    bool masked_stop = (!once_mode && sigprocmask(SIG_BLOCK, &stop_mask, &orig_mask) == 0);

    char line_acc[AUDITD_KMSG_BUF_SIZE];
    char rbuf[AUDITD_KMSG_BUF_SIZE];
    size_t acc_len = 0;
    bool skip_long_line = false;
    bool kmsg_at_eof = false;
    bool poll_kfd_ready = true;
    bool poll_hfd_ready = false;
    bool poll_hfd_err = false;
    bool poll_hfd_nval = false;

    while (!auditd_stop_pending(masked_stop)) {
        uint64_t now_ms = auditd_monotonic_ms();
        if (kfd >= 0 && poll_kfd_ready) {
            unsigned int reads_this_tick = 0U;
            unsigned int epipe_this_tick = 0U;
            bool got_eof = false;
            while (!auditd_stop_pending(masked_stop) && (once_mode || reads_this_tick < AUDITD_MAX_READS_PER_TICK)) {
                ssize_t n = read(kfd, rbuf, sizeof(rbuf) - 1U);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EPIPE) {
                        (void)lseek(kfd, 0, SEEK_SET);
                        if (++epipe_this_tick >= AUDITD_MAX_EPIPE_PER_TICK) break;
                        continue;
                    }
                    if (errno == EINVAL && kmsg_is_chr) {
                        /* Skip oversized /dev/kmsg record that exceeds CONSOLE_EXT_LOG_MAX so
                         * poll() never permanently spins on an unreadable sequence cursor. */
                        (void)lseek(kfd, 0, SEEK_END);
                    }
                    break;
                }
                if (n == 0) {
                    got_eof = true;
                    break;
                }
                reads_this_tick++;
                now_ms = auditd_monotonic_ms();
                if (kmsg_is_chr) {
                    rbuf[n] = '\0';
                    char *nl = strchr(rbuf, '\n');
                    if (nl) *nl = '\0';
                    auditd_process_kmsg_line_at(&st, rbuf, ledger_fp, now_ms);
                } else {
                    for (ssize_t i = 0; i < n; ++i) {
                        char ch = rbuf[i];
                        if (skip_long_line) {
                            if (ch == '\n') skip_long_line = false;
                            continue;
                        }
                        if (ch == '\n') {
                            line_acc[acc_len] = '\0';
                            auditd_process_kmsg_line_at(&st, line_acc, ledger_fp, now_ms);
                            acc_len = 0;
                        } else if (acc_len + 1U < sizeof(line_acc)) {
                            line_acc[acc_len++] = ch;
                        } else {
                            line_acc[acc_len] = '\0';
                            auditd_process_kmsg_line_at(&st, line_acc, ledger_fp, now_ms);
                            acc_len = 0;
                            skip_long_line = true;
                        }
                    }
                }
            }
            if (!kmsg_is_chr && got_eof) {
                kmsg_at_eof = true;
                if (acc_len > 0 && (kmsg_is_reg || once_mode)) {
                    line_acc[acc_len] = '\0';
                    auditd_process_kmsg_line_at(&st, line_acc, ledger_fp, now_ms);
                    acc_len = 0;
                    skip_long_line = false;
                }
            }
        }

        now_ms = auditd_monotonic_ms();
        auditd_flush_expired_serials(&st, now_ms, ledger_fp);

        if (has_hilog_file) {
            auditd_read_hilog_file(&st, hilog_file_override, ledger_fp);
        } else if (has_hilog_stream) {
            if (hilog_st.fd >= 0 && (poll_hfd_ready || poll_hfd_err || poll_hfd_nval)) {
                bool heof = false;
                size_t got = 0U;
                if (!poll_hfd_nval) {
                    got = auditd_hilog_stream_read(&hilog_st, &st, ledger_fp, &heof);
                }
                if (poll_hfd_nval || heof || (poll_hfd_err && got == 0U)) {
                    uint64_t eof_ms = auditd_monotonic_ms();
                    auditd_hilog_stream_flush_eof(&hilog_st, &st, ledger_fp);
                    uint64_t started = hilog_st.started_ms;
                    bool stopping = auditd_stop_pending(masked_stop);
                    int child_wst = -1;
                    auditd_hilog_stream_stop(&hilog_st, stopping, &child_wst);
                    uint64_t end_ms = auditd_monotonic_ms();
                    bool was_stable = !hilog_st.last_forced_kill &&
                                      (eof_ms >= started) &&
                                      ((eof_ms - started) >= hilog_st.stable_reset_ms);
                    hilog_backoff_record(&hilog_bo, end_ms, was_stable);
                    if (!stopping && !auditd_stop_pending(masked_stop)) {
                        int exit_code = (child_wst >= 0 && WIFEXITED(child_wst))
                                            ? WEXITSTATUS(child_wst)
                                            : -1;
                        /* Exclude exec/setup failures (126/127) so transient exec errors never
                         * misclassify as hilog CLI flag rejection. */
                        bool normal_exit = (exit_code >= 0 && exit_code != 126 && exit_code != 127);
                        auditd_hilog_stream_record_exit(&hilog_st, was_stable, normal_exit);
                    }
                } else if (got > 0U && !auditd_stop_pending(masked_stop)) {
                    if (hilog_st.last_spawn_used_filter) {
                        if (hilog_st.filter_state == AUDITD_HILOG_FILTER_RECHECK) {
                            auditd_hilog_stream_set_filter_state(&hilog_st,
                                                                 AUDITD_HILOG_FILTER_ACTIVE);
                            hilog_st.filtered_fail_streak = 0U;
                        }
                    } else if (hilog_st.filter_state == AUDITD_HILOG_BARE_PROBING &&
                               hilog_st.line_len == 0U) {
                        /* Bare probe streamed complete line(s): hilogd is confirmed alive.
                         * Switch immediately to a single bounded FILTER_RECHECK so a slow
                         * hilogd startup never stays trapped in high-CPU bare mode. */
                        auditd_hilog_stream_stop(&hilog_st, true, NULL);
                        auditd_hilog_stream_set_filter_state(&hilog_st,
                                                             AUDITD_HILOG_FILTER_RECHECK);
                        hilog_st.filtered_fail_streak = 0U;
                        hilog_bo.fail_streak = 0U;
                        hilog_bo.has_attempted = false;
                    }
                }
            }
            if (hilog_st.fd < 0 && !auditd_stop_pending(masked_stop)) {
                uint64_t check_ms = auditd_monotonic_ms();
                if (hilog_backoff_should_run(&hilog_bo, check_ms)) {
                    if (!auditd_hilog_stream_start(&hilog_st, hilog_cmd, check_ms,
                                                   masked_stop ? &orig_mask : NULL)) {
                        hilog_backoff_record(&hilog_bo, auditd_monotonic_ms(), false);
                    }
                }
            }
        }

        if (once_mode || auditd_stop_pending(masked_stop)) break;

        bool can_poll_kfd = (kfd >= 0 && !kmsg_is_reg && !kmsg_at_eof);
        int wait_ms = auditd_next_poll_timeout_ms_ex(
            &st, &hilog_st, &hilog_bo, has_hilog_file, has_hilog_stream,
            can_poll_kfd, auditd_monotonic_ms());

        struct pollfd pfds[2];
        nfds_t nfds = 0;
        int kfd_idx = -1;
        int hfd_idx = -1;
        if (can_poll_kfd) {
            kfd_idx = (int)nfds;
            pfds[nfds].fd = kfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (hilog_st.fd >= 0) {
            hfd_idx = (int)nfds;
            pfds[nfds].fd = hilog_st.fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        struct timespec ts;
        const struct timespec *ts_ptr = NULL;
        if (wait_ms >= 0) {
            ts.tv_sec = (time_t)(wait_ms / 1000);
            ts.tv_nsec = (long)(wait_ms % 1000) * 1000000L;
            ts_ptr = &ts;
        }
        int pr = ppoll(nfds > 0 ? pfds : NULL, nfds, ts_ptr, masked_stop ? &orig_mask : NULL);
        if (pr > 0) {
            poll_kfd_ready = (kfd_idx >= 0 && pfds[kfd_idx].revents != 0);
            poll_hfd_ready = (hfd_idx >= 0 && (pfds[hfd_idx].revents & POLLIN) != 0);
            poll_hfd_err = (hfd_idx >= 0 && (pfds[hfd_idx].revents & (POLLHUP | POLLERR)) != 0);
            poll_hfd_nval = (hfd_idx >= 0 && (pfds[hfd_idx].revents & POLLNVAL) != 0);
        } else {
            poll_kfd_ready = false;
            poll_hfd_ready = false;
            poll_hfd_err = false;
            poll_hfd_nval = false;
        }
    }

    if (hilog_st.fd >= 0) {
        /* Bounded shutdown drain (<= 64 reads and <= 256 KiB) flushes already-buffered pipe
         * data without letting a flooding child stall SIGTERM termination. */
        bool dummy_eof = false;
        (void)auditd_hilog_stream_read_bounded(&hilog_st, &st, ledger_fp,
                                               AUDITD_HILOG_SHUTDOWN_MAX_READS,
                                               AUDITD_HILOG_SHUTDOWN_MAX_BYTES,
                                               &dummy_eof);
        auditd_hilog_stream_flush_eof(&hilog_st, &st, ledger_fp);
    }
    auditd_hilog_stream_stop(&hilog_st, true, NULL);
    if (opts && opts->out_spawn_count) {
        *opts->out_spawn_count = hilog_st.spawn_count;
    }
    if (opts && opts->out_final_fail_streak) {
        *opts->out_final_fail_streak = hilog_bo.fail_streak;
    }
    if (opts && opts->out_used_bare_fallback) {
        *opts->out_used_bare_fallback = hilog_st.use_bare_fallback;
    }
    if (opts && opts->out_last_spawn_used_filter) {
        *opts->out_last_spawn_used_filter = hilog_st.last_spawn_used_filter;
    }

    auditd_flush_all_serials(&st, ledger_fp);
    if (kfd >= 0) close(kfd);
    fclose(ledger_fp);
    auditd_state_destroy(&st);
    if (masked_stop) {
        (void)sigprocmask(SIG_SETMASK, &orig_mask, NULL);
    }
    if (saved_pipe) {
        (void)sigaction(SIGPIPE, &old_pipe_sa, NULL);
    }
    return 0;
}

static int auditd_run(const char *sysroot,
                      const char *inode_map_override,
                      const char *out_dir_override,
                      const char *kmsg_override,
                      const char *hilog_file_override,
                      bool once_mode)
{
    return auditd_run_ex(sysroot, inode_map_override, out_dir_override,
                         kmsg_override, hilog_file_override, once_mode, NULL);
}

static void auditd_cleanup_selftest_dir(const char *wd)
{
    if (!wd || !wd[0]) return;
    char p[640];
    static const char *const k_files[] = {
        "/sys/block/dm-1/dm/name",
        "/vendor/etc/dijun/super_inode_map.tsv",
        "/fake_kmsg",
        "/fake_hilog",
        "/data/vendor/dijun/selinux_audit/boot_seq",
        "/data/vendor/dijun/selinux_audit/latest.jsonl",
        "/data/vendor/dijun/selinux_audit/avc_ledger_boot_1.jsonl",
        "/data/vendor/dijun/selinux_audit/avc_ledger_boot_2.jsonl",
        "/data/vendor/dijun/selinux_phase.conf",
    };
    static const char *const k_dirs[] = {
        "/sys/block/dm-1/dm",
        "/sys/block/dm-1",
        "/sys/block",
        "/sys",
        "/vendor/etc/dijun",
        "/vendor/etc",
        "/vendor",
        "/data/vendor/dijun/selinux_audit",
        "/data/vendor/dijun",
        "/data/vendor",
        "/data",
    };
    for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", wd, k_files[i]);
        (void)unlink(p);
    }
    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", wd, k_dirs[i]);
        (void)rmdir(p);
    }
    (void)rmdir(wd);
}

static int auditd_selftest_sandbox(void)
{
    const char *tbase = getenv("TMPDIR");
    if (!tbase || !tbase[0]) {
        tbase = (access("/tmp", W_OK | X_OK) == 0) ? "/tmp" : "/data/local/tmp";
    }
    char tmpl[512];
    size_t tblen = strlen(tbase);
    while (tblen > 1 && tbase[tblen - 1] == '/') tblen--;
    if (snprintf(tmpl, sizeof(tmpl), "%.*s/auditd_st_XXXXXX", (int)tblen, tbase) >= (int)sizeof(tmpl)) {
        return 10;
    }
    char *wd = mkdtemp(tmpl);
    if (!wd) return 10;

    int rc = 0;
    char p[640];
    snprintf(p, sizeof(p), "%s/sys/block/dm-1/dm", wd);
    (void)mkdir_p_mode(p, 0755);
    snprintf(p, sizeof(p), "%s/sys/block/dm-1/dm/name", wd);
    FILE *fp = fopen(p, "we");
    if (!fp) { rc = 11; goto out; }
    fputs("hmos_vendor_b\n", fp);
    fclose(fp);

    snprintf(p, sizeof(p), "%s/vendor/etc/dijun", wd);
    (void)mkdir_p_mode(p, 0755);
    snprintf(p, sizeof(p), "%s/vendor/etc/dijun/super_inode_map.tsv", wd);
    fp = fopen(p, "we");
    if (!fp) { rc = 12; goto out; }
    fputs("# part\tmnt_prefix\tnid\ttype\tscon\tfull_path\n"
          "vendor_b\t/vendor\t446\treg\tu:object_r:dijun_oled_guard_exec:s0\t/vendor/bin/dijun_fod_touch_bridge\n", fp);
    fclose(fp);

    char kmsg_f[640], hilog_f[640], out_d[640];
    snprintf(kmsg_f, sizeof(kmsg_f), "%s/fake_kmsg", wd);
    fp = fopen(kmsg_f, "we");
    if (!fp) { rc = 13; goto out; }
    fputs("5,101,1200000,-;audit: type=1400 audit(1700000000.100:42): avc:  denied  { entrypoint } for  pid=512 comm=\"init\" dev=\"dm-1\" ino=446 ioctlcmd=0x0 scontext=u:r:dijun_oled_guard:s0 tcontext=u:object_r:dijun_selinux_probe_exec:s0 tclass=file permissive=1\n"
          "5,102,1200010,-;audit: type=1300 audit(1700000000.100:42): arch=c00000b7 syscall=221 items=1 comm=\"init\"\n"
          "5,103,1200015,-;audit: type=1302 audit(1700000000.100:42): item=0 name=\"/vendor/bin/dijun_fod_touch_bridge\" inode=446 dev=fe:01\n"
          "5,104,1200020,-;audit: type=1320 audit(1700000000.100:42):\n"
          "5,105,1200030,-;audit: type=1400 audit(1700000000.101:43): avc:  denied  { read } for  pid=513 comm=\"probe\" name=\"enabled\" dev=\"sysfs\" ino=35051 scontext=u:r:dijun_gnss_bridge:s0 tcontext=u:object_r:sys_file:s0 tclass=file permissive=1\n"
          "5,106,1200035,-;audit: type=1300 audit(1700000000.101:43): arch=c00000b7 syscall=56 items=1 comm=\"probe\"\n"
          "5,107,1200040,-;audit: type=1302 audit(1700000000.101:43): item=0 name=\"/sys/kernel/mm/transparent_hugepage/enabled\" inode=35051 dev=00:13\n"
          "5,108,1200045,-;audit: type=1327 audit(1700000000.101:43): proctitle=70726F6265\n"
          "5,109,1200050,-;audit: type=1300 audit(1700000000.102:44): arch=c00000b7 syscall=79 items=0 comm=\"rev\"\n"
          "5,110,1200055,-;audit: type=1400 audit(1700000000.102:44): avc:  denied  { getattr } for  pid=514 comm=\"rev\" path=\"/vendor/etc/test\" dev=\"tmpfs\" ino=77 scontext=u:r:init:s0 tcontext=u:object_r:vendor_etc_file:s0 tclass=file permissive=1\n",
          fp);
    fclose(fp);

    snprintf(hilog_f, sizeof(hilog_f), "%s/fake_hilog", wd);
    fp = fopen(hilog_f, "we");
    if (!fp) { rc = 14; goto out; }
    fputs("12-04 07:50:00.595   490  1003 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1\n"
          "12-04 07:50:01.467   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=nnrt_device_service sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 scontext=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclass=hdf_devmgr_class permissive=1\n"
          "01-01 00:00:02.150     1     1 E I02C01/Init: [init_cmds.c:410]SelinuxCheckParam failed for parameter_service\n"
          "01-01 00:00:02.200     1     1 E C02C02/init/PARAM: parameter_service permission denied param=vendor.dijun.test\n"
          "01-01 00:00:02.300   380   380 E C02510/devsvc_manager_stub: [selinux] composer_client 380 haven't \"get service\" permission to composer_service\n"
          "01-01 00:00:02.400   600   600 E C05A05/security_component_service/SecCompPermManager: security_component check permission denied\n",
          fp);
    fclose(fp);

    snprintf(out_d, sizeof(out_d), "%s/data/vendor/dijun/selinux_audit", wd);
    if (auditd_run(wd, NULL, out_d, kmsg_f, hilog_f, true) != 0) { rc = 38; goto out; }
    snprintf(p, sizeof(p), "%s/avc_ledger_boot_1.jsonl", out_d);
    if (access(p, F_OK) == 0) { rc = 39; goto out; }
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", wd);
    (void)mkdir_p_mode(p, 0755);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/selinux_phase.conf", wd);
    fp = fopen(p, "we");
    if (!fp) { rc = 40; goto out; }
    fputs("selinux_phase=1\n", fp);
    fclose(fp);
    if (auditd_run(wd, NULL, out_d, kmsg_f, hilog_f, true) != 0) { rc = 15; goto out; }

    struct stat dst;
    if (stat(out_d, &dst) != 0 || (dst.st_mode & 0777) != 0755) { rc = 26; goto out; }

    char led_p[640], lat_p[640], seq_f[640], rbuf[8192];
    snprintf(led_p, sizeof(led_p), "%s/avc_ledger_boot_1.jsonl", out_d);
    snprintf(lat_p, sizeof(lat_p), "%s/latest.jsonl", out_d);
    snprintf(seq_f, sizeof(seq_f), "%s/boot_seq", out_d);
    if (stat(led_p, &dst) != 0 || (dst.st_mode & 0777) != 0644) { rc = 27; goto out; }
    if (stat(seq_f, &dst) != 0 || (dst.st_mode & 0777) != 0644) { rc = 28; goto out; }
    fp = fopen(lat_p, "re");
    if (!fp) { rc = 16; goto out; }
    size_t nr = fread(rbuf, 1, sizeof(rbuf) - 1U, fp);
    fclose(fp);
    rbuf[nr] = '\0';
    if (strstr(rbuf, "\"resolved_path\":\"/vendor/bin/dijun_fod_touch_bridge\"") == NULL) { rc = 17; goto out; }
    if (strstr(rbuf, "\"syscall\":221") == NULL) { rc = 18; goto out; }
    if (strstr(rbuf, "\"syscall\":56") == NULL) { rc = 29; goto out; }
    if (strstr(rbuf, "\"resolved_path\":\"/sys/kernel/mm/transparent_hugepage/enabled\"") == NULL) { rc = 30; goto out; }
    if (strstr(rbuf, "\"syscall\":79") == NULL) { rc = 31; goto out; }
    if (strstr(rbuf, "\"syscall\":-1") != NULL) { rc = 32; goto out; }
    if (strstr(rbuf, "\"samgr_service_check\"") == NULL) { rc = 19; goto out; }
    if (strstr(rbuf, "\"param_service\"") == NULL) { rc = 20; goto out; }
    if (strstr(rbuf, "\"hdf_devmgr\"") == NULL) { rc = 21; goto out; }
    if (strstr(rbuf, "\"security_component\"") == NULL) { rc = 22; goto out; }
    if (strstr(rbuf, "\"scontext\":\"o:r:normal_hap:s0:x61,x334,x512,x868,x1024\"") == NULL) { rc = 33; goto out; }
    if (strstr(rbuf, "\"tcontext\":\"u:object_r:hdf_socslt_service:s0\"") == NULL) { rc = 34; goto out; }
    if (strstr(rbuf, "\"service\":\"nnrt_device_service\"") == NULL) { rc = 35; goto out; }
    if (strstr(rbuf, "\"scontext\":\"u:r:ui_service:s0\"") == NULL) { rc = 36; goto out; }

    /* Verify server-side hilogd filter contract (<= 5 domains, OS range [0x0D000000, 0x0D0FFFFF]) */
    {
        char dcopy[128];
        snprintf(dcopy, sizeof(dcopy), "%s", AUDITD_HILOG_SERVER_DOMAINS);
        unsigned int dcnt = 0U;
        char *dt = dcopy;
        while (dt && *dt) {
            char *cm = strchr(dt, ',');
            if (cm) *cm = '\0';
            char *ep = NULL;
            errno = 0;
            unsigned long dv = strtoul(dt, &ep, 16);
            if (errno != 0 || ep == dt || *ep != '\0' || dv > 0xFFFFFFFFUL ||
                (((uint32_t)dv & 0xFFF00000U) != 0x0D000000U)) {
                rc = 37;
                goto out;
            }
            dcnt++;
            dt = cm ? (cm + 1) : NULL;
        }
        if (dcnt == 0U || dcnt > 5U || strcmp(AUDITD_HILOG_SERVER_TYPES, "core,init") != 0) {
            rc = 37;
            goto out;
        }
    }

    /* Verify Phase 2 exits 0 immediately without writing boot_2 */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", wd);
    (void)mkdir_p_mode(p, 0755);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/selinux_phase.conf", wd);
    fp = fopen(p, "we");
    if (!fp) { rc = 23; goto out; }
    fputs("selinux_phase=2\ndeveloper_mode=1\n", fp);
    fclose(fp);
    if (auditd_run(wd, NULL, out_d, kmsg_f, hilog_f, true) != 0) { rc = 24; goto out; }
    snprintf(led_p, sizeof(led_p), "%s/avc_ledger_boot_2.jsonl", out_d);
    if (access(led_p, F_OK) == 0) { rc = 25; goto out; }

    printf("DIJUN_SELINUX_AUDITD_SELFTEST=PASS\n");
out:
    auditd_cleanup_selftest_dir(wd);
    return rc;
}

#ifndef DIJUN_SELINUX_AUDITD_UNIT_TEST
int main(int argc, char **argv)
{
    const char *sysroot = "/";
    const char *inode_map = NULL;
    const char *out_dir = NULL;
    const char *kmsg_path = NULL;
    const char *hilog_file = NULL;
    bool once_mode = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--selftest") == 0 || strcmp(argv[i], "--self-test") == 0) {
            return auditd_selftest_sandbox();
        } else if (strcmp(argv[i], "--once") == 0) {
            once_mode = true;
        } else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--inode-map") == 0 && i + 1 < argc) {
            inode_map = argv[++i];
        } else if (strcmp(argv[i], "--out-dir") == 0 && i + 1 < argc) {
            out_dir = argv[++i];
        } else if (strcmp(argv[i], "--kmsg") == 0 && i + 1 < argc) {
            kmsg_path = argv[++i];
        } else if (strcmp(argv[i], "--hilog-file") == 0 && i + 1 < argc) {
            hilog_file = argv[++i];
        } else {
            fprintf(stderr, "dijun_selinux_auditd: unknown arg %s\n", argv[i]);
            return 2;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = auditd_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    return auditd_run(sysroot, inode_map, out_dir, kmsg_path, hilog_file, once_mode);
}
#endif
