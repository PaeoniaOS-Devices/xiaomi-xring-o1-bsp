/* SPDX-License-Identifier: MIT
 * test_kb5_userdata_metadata_guards.c - Multi-mode (Normal / ASan+UBSan+LSan / TSan)
 * host unit tests for Codex P0-01 storage mount & encryption safety guards:
 *   1) /data F2FS Tier 0/1/2 MUST retain inlinecrypt; custom tiers missing inlinecrypt
 *      are rejected Fail-Closed with EINVAL before mount().
 *   2) Severe premount fsck.f2fs failures (exit >= 2, signal-killed, timeout-killed)
 *      and ANY deep_fsck_f2fs failure after EUCLEAN Fail-Closed with EUCLEAN and
 *      zero post-failure mount attempts.
 *   3) Physical /metadata mount/fsck/size/magic/statfs/mismatch failures Fail-Closed
 *      (-1, mounted_ok=0, used_tmpfs_fallback=0, zero tmpfs mount calls) with
 *      observable decision=fail-closed stage logs.
 *   4) Subprocess fsck exec checks (exit 0/1/4/127, SIGABRT, timeout) and 8-thread TSan.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <dirent.h>
#include <unistd.h>

#define DIJUN_LINE 480
#define DIJUN_NEWROOT "/mnt/newroot"
#define DIJUN_USERDATA_STANDALONE_TEST 1

static int g_offline = 0;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_stage_count = 0;
static unsigned g_fail_closed_logs = 0;
static unsigned g_missing_inlinecrypt_logs = 0;
static unsigned g_tmpfs_fallback_logs = 0;
static char g_last_stage[DIJUN_LINE];

static void stage(const char *name, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void stage(const char *name, const char *fmt, ...)
{
    char buf[DIJUN_LINE];
    int n = snprintf(buf, sizeof(buf), "stage %s ", name ? name : "-");
    if (n < 0) n = 0;
    if ((size_t)n < sizeof(buf) && fmt != NULL) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
        va_end(ap);
        if (m > 0) n += m;
    }
    if ((size_t)n >= sizeof(buf)) buf[sizeof(buf) - 1] = '\0';

    pthread_mutex_lock(&g_log_mu);
    g_stage_count++;
    snprintf(g_last_stage, sizeof(g_last_stage), "%s", buf);
    if (strstr(buf, "decision=fail-closed") != NULL) g_fail_closed_logs++;
    if (strstr(buf, "reason=missing-inlinecrypt") != NULL) g_missing_inlinecrypt_logs++;
    if (strstr(buf, "fallback=tmpfs") != NULL) g_tmpfs_fallback_logs++;
    pthread_mutex_unlock(&g_log_mu);
}

static int g_inject_waitpid_err = 0;

static pid_t test_waitpid_hook(pid_t pid, int *wstatus, int options)
{
    int inj = __atomic_load_n(&g_inject_waitpid_err, __ATOMIC_ACQUIRE);
    if (inj != 0) {
        int real_st = 0;
        /* Reap real child cleanly so test leaves zero zombies, but NEVER touch *wstatus! */
        while (waitpid(pid, &real_st, 0) < 0 && errno == EINTR) { }
        errno = inj;
        return -1;
    }
    return waitpid(pid, wstatus, options);
}

#define DIJUN_USERDATA_WAITPID(p, st, opt) test_waitpid_hook((p), (st), (opt))
#include "userdata.inc"

static int g_passed = 0;
static int g_failed = 0;

#define KCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failed++; \
        return; \
    } \
    g_passed++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

/* Thread-local mock state for both /data and /metadata tests + TSan safety */
typedef struct {
    int sb_kind;                  /* 0=unknown, 1=f2fs, 2=ext4, -1=EIO */
    int premount_rc;
    dijun_ud_fsck_report_t premount_rep;
    int deep_rc;
    dijun_ud_fsck_report_t deep_rep;
    int fail_f2fs_einval_cnt;
    int fail_f2fs_euclean_once;
    int fail_f2fs_eio;
    int fail_ext4_eio;
    int fail_statfs_eio;
    unsigned long override_ftype;
    int premount_calls;
    int deep_calls;
    int mount_calls;
    int f2fs_mount_calls;
    int tmpfs_mount_calls;
    int umount_calls;
    char last_opts[256];
} guard_mock_t;

static __thread guard_mock_t *tls_m = NULL;

static void mock_init(guard_mock_t *m, int sb_kind)
{
    memset(m, 0, sizeof(*m));
    m->sb_kind = sb_kind;
    m->premount_rep.invoked = 1;
    m->premount_rep.reaped_ok = 1;
    m->premount_rep.exit_code = 0;
    snprintf(m->premount_rep.status, sizeof(m->premount_rep.status), "ok-clean");
    m->deep_rep.invoked = 1;
    m->deep_rep.reaped_ok = 1;
    m->deep_rep.exit_code = 1;
    snprintf(m->deep_rep.status, sizeof(m->deep_rep.status), "ok-corrected");
    tls_m = m;
}

static int mock_pread_sb(const char *devpath, uint8_t *buf, size_t len)
{
    (void)devpath;
    guard_mock_t *m = tls_m;
    if (!m || m->sb_kind < 0) { errno = EIO; return -1; }
    memset(buf, 0, len);
    if (m->sb_kind == 1) {
        buf[0x400] = 0x10U; buf[0x401] = 0x20U; buf[0x402] = 0xF5U; buf[0x403] = 0xF2U;
    } else if (m->sb_kind == 2) {
        buf[0x438] = 0x53U; buf[0x439] = 0xEFU;
    }
    return 0;
}

static int mock_premount_fsck(const char *devpath, dijun_ud_fsck_report_t *out)
{
    (void)devpath;
    guard_mock_t *m = tls_m;
    m->premount_calls++;
    if (out) *out = m->premount_rep;
    return m->premount_rc;
}

static int mock_deep_fsck(const char *devpath, dijun_ud_fsck_report_t *out)
{
    (void)devpath;
    guard_mock_t *m = tls_m;
    m->deep_calls++;
    if (out) *out = m->deep_rep;
    return m->deep_rc;
}

static int mock_mount_fs(const char *src, const char *dst, const char *fstype,
                         unsigned long flags, const char *data)
{
    (void)src; (void)dst; (void)flags;
    guard_mock_t *m = tls_m;
    m->mount_calls++;
    if (strcmp(fstype, "tmpfs") == 0) {
        m->tmpfs_mount_calls++;
        return 0;
    }
    if (strcmp(fstype, "f2fs") == 0) {
        m->f2fs_mount_calls++;
        snprintf(m->last_opts, sizeof(m->last_opts), "%s", data ? data : "");
        if (m->fail_f2fs_eio) { errno = EIO; return -1; }
        if (m->fail_f2fs_euclean_once) {
            m->fail_f2fs_euclean_once = 0;
            errno = EUCLEAN;
            return -1;
        }
        if (m->fail_f2fs_einval_cnt > 0) {
            m->fail_f2fs_einval_cnt--;
            errno = EINVAL;
            return -1;
        }
        return 0;
    }
    if (strcmp(fstype, "ext4") == 0) {
        if (m->fail_ext4_eio) { errno = EIO; return -1; }
        return 0;
    }
    errno = ENODEV;
    return -1;
}

static int mock_umount_fs(const char *mnt, int flags)
{
    (void)mnt; (void)flags;
    tls_m->umount_calls++;
    return 0;
}

static int mock_statfs(const char *mnt, unsigned long *out_ftype,
                       unsigned long *out_blocks, unsigned long *out_bsize)
{
    (void)mnt;
    guard_mock_t *m = tls_m;
    if (m->fail_statfs_eio) { errno = EIO; return -1; }
    if (out_ftype) {
        *out_ftype = m->override_ftype ? m->override_ftype
                   : (m->sb_kind == 2 ? DIJUN_EXT4_SUPER_MAGIC : DIJUN_F2FS_SUPER_MAGIC);
    }
    if (out_blocks) *out_blocks = 16384UL;
    if (out_bsize) *out_bsize = 4096UL;
    return 0;
}

static const dijun_ud_ops_t k_ud_ops = {
    mock_pread_sb,
    mock_premount_fsck,
    mock_mount_fs,
    mock_statfs,
    mock_deep_fsck,
};

static const dijun_meta_ops_t k_meta_ops = {
    mock_pread_sb,
    mock_premount_fsck,
    mock_deep_fsck,
    mock_mount_fs,
    mock_umount_fs,
    mock_statfs,
};

/* Suite 1: inlinecrypt retention across all /data tiers + missing-inlinecrypt guard */
static void test_suite_inlinecrypt_guards(void)
{
    guard_mock_t m;
    dijun_ud_mount_result_t res;

    KCHECK(userdata_f2fs_opts_has_token(DIJUN_F2FS_OPTS_TIER0_POSIX, "inlinecrypt") == 1,
           "Tier0 POSIX contains inlinecrypt");
    KCHECK(userdata_f2fs_opts_has_token(DIJUN_F2FS_OPTS_TIER0_NOBARRIER, "inlinecrypt") == 1,
           "Tier0 NOBARRIER contains inlinecrypt");
    KCHECK(userdata_f2fs_opts_has_token(DIJUN_F2FS_OPTS_TIER1, "inlinecrypt") == 1,
           "Tier1 contains inlinecrypt");
    KCHECK(userdata_f2fs_opts_has_token(DIJUN_F2FS_OPTS_TIER2, "inlinecrypt") == 1,
           "Tier2 contains inlinecrypt");
    KCHECK(strcmp(DIJUN_F2FS_OPTS_TIER2, "discard,inlinecrypt") == 0,
           "Tier2 exact opts == discard,inlinecrypt");
    KCHECK(userdata_f2fs_opts_valid_618(DIJUN_F2FS_OPTS_TIER2) == 1,
           "Tier2 valid under Linux 6.18 flag separation");

    /* Token boundary edge cases */
    KCHECK(userdata_f2fs_opts_has_token("discard", "inlinecrypt") == 0, "discard lacks inlinecrypt");
    KCHECK(userdata_f2fs_opts_has_token("discard,inlinecrypt_x", "inlinecrypt") == 0, "suffix mismatch rejected");
    KCHECK(userdata_f2fs_opts_has_token("no_inlinecrypt,discard", "inlinecrypt") == 0, "prefix mismatch rejected");
    KCHECK(userdata_f2fs_opts_has_token("inlinecrypt", "inlinecrypt") == 1, "sole token matched");
    KCHECK(userdata_f2fs_opts_has_token(NULL, "inlinecrypt") == 0, "NULL opts rejected");
    KCHECK(userdata_f2fs_opts_has_token("discard,inlinecrypt", "") == 0, "empty token rejected");

    /* /data Tier 0 -> Tier 1 -> Tier 2 degradation keeps inlinecrypt at Tier 2 */
    mock_init(&m, 1);
    m.fail_f2fs_einval_cnt = 2;
    KCHECK(userdata_probe_and_mount_ops("/dev/block/by-name/userdata", "/data", &k_ud_ops, &res) == 0,
           "/data Tier2 degrade succeeds");
    KCHECK(res.f2fs_tier_used == 2 && strcmp(res.effective_opts, "discard,inlinecrypt") == 0,
           "/data Tier2 effective_opts retains inlinecrypt");
    KCHECK(strstr(m.last_opts, "inlinecrypt") != NULL, "mount_fs saw inlinecrypt on Tier2");

    /* Direct negative guard: custom tier list dropping inlinecrypt on Tier 2 MUST Fail-Closed */
    {
        static const char *const bad_tiers[3] = {
            "discard,inlinecrypt,atgc",
            "discard,inlinecrypt",
            "discard",
        };
        const char *used = NULL;
        int tier = -1;
        unsigned before_miss = g_missing_inlinecrypt_logs;
        mock_init(&m, 1);
        m.fail_f2fs_einval_cnt = 2;
        errno = 0;
        KCHECK(userdata_try_mount_f2fs_tiers_list("/dev/ud", "/data", bad_tiers, mock_mount_fs,
                                                  "userdata", 1, &used, &tier) == -1,
               "tier2 without inlinecrypt rejected Fail-Closed");
        KCHECK(errno == EINVAL, "missing inlinecrypt returns EINVAL");
        KCHECK(m.f2fs_mount_calls == 2, "mount_fs NEVER called for tier2 missing inlinecrypt");
        KCHECK(g_missing_inlinecrypt_logs > before_miss, "emitted reason=missing-inlinecrypt stage");
    }

    /* And when require_inlinecrypt == 0 (/metadata), discard without inlinecrypt IS allowed */
    {
        static const char *const meta_tiers[3] = {
            DIJUN_META_F2FS_OPTS_TIER0,
            DIJUN_META_F2FS_OPTS_TIER1,
            DIJUN_META_F2FS_OPTS_TIER2,
        };
        const char *used = NULL;
        int tier = -1;
        mock_init(&m, 1);
        m.fail_f2fs_einval_cnt = 2;
        KCHECK(userdata_try_mount_f2fs_tiers_list("/dev/meta", "/metadata", meta_tiers, mock_mount_fs,
                                                  "metadata", 0, &used, &tier) == 0,
               "/metadata tier2 without inlinecrypt allowed");
        KCHECK(tier == 2 && strcmp(used, "discard") == 0, "/metadata tier2 == discard");
    }
    /* Codex R2 P0-B: /data EXT4 MUST Fail-Closed (NO unencrypted NULL-opts mount, NO fsck) */
    {
        unsigned before_fc = g_fail_closed_logs;
        mock_init(&m, 2);
        errno = 0;
        KCHECK(userdata_probe_and_mount_ops("/dev/block/by-name/userdata", "/data", &k_ud_ops, &res) == -1,
               "/data EXT4 rejected Fail-Closed");
        KCHECK(errno == ENOTSUP && res.detected == DIJUN_UD_FS_EXT4,
               "/data EXT4 returns ENOTSUP with detected=EXT4");
        KCHECK(m.mount_calls == 0 && m.f2fs_mount_calls == 0 && m.premount_calls == 0 && m.deep_calls == 0,
               "/data EXT4 performs zero fsck and zero mount calls");
        KCHECK(strcmp(res.mounted_fstype, "-") == 0 && res.f2fs_tier_used == -1,
               "/data EXT4 leaves mounted_fstype=-");
        KCHECK(g_fail_closed_logs > before_fc, "/data EXT4 emitted decision=fail-closed");
    }

    /* Codex R2 P0-B: /data unknown/corrupt magic MUST Fail-Closed (NO blind mount, NO precheck skip) */
    {
        unsigned before_fc = g_fail_closed_logs;
        mock_init(&m, 0);
        errno = 0;
        KCHECK(userdata_probe_and_mount_ops("/dev/block/by-name/userdata", "/data", &k_ud_ops, &res) == -1,
               "/data unknown magic rejected Fail-Closed");
        KCHECK(errno == EINVAL && res.detected == DIJUN_UD_FS_UNKNOWN,
               "/data unknown magic returns EINVAL with detected=UNKNOWN");
        KCHECK(m.mount_calls == 0 && m.f2fs_mount_calls == 0 && m.premount_calls == 0 && m.deep_calls == 0,
               "/data unknown magic performs zero fsck and zero mount calls");
        KCHECK(strcmp(res.mounted_fstype, "-") == 0 && res.f2fs_tier_used == -1,
               "/data unknown magic leaves mounted_fstype=-");
        KCHECK(g_fail_closed_logs > before_fc, "/data unknown magic emitted decision=fail-closed");
    }
}

/* Suite 2: Severe fsck.f2fs Fail-Closed on /data */
static void test_suite_userdata_fsck_guards(void)
{
    guard_mock_t m;
    dijun_ud_mount_result_t res;

    /* Positive: exit 0 & exit 1 proceed to mount */
    mock_init(&m, 1);
    m.premount_rc = 0;
    m.premount_rep.exit_code = 1;
    snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "ok-corrected");
    KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == 0 && m.mount_calls == 1,
           "premount exit=1 allows mount");

    /* Verified pre-exec setup/execve failure (exec_setup_fail==1, reaped_ok==1) -> allows mount */
    const int benign_codes[] = { 120, 121, 122, 127 };
    for (size_t i = 0; i < sizeof(benign_codes) / sizeof(benign_codes[0]); ++i) {
        mock_init(&m, 1);
        m.premount_rc = -1;
        m.premount_rep.reaped_ok = 1;
        m.premount_rep.exec_setup_fail = 1;
        m.premount_rep.exit_code = benign_codes[i];
        snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "exec-or-setup-fail");
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == 0 && m.mount_calls == 1,
               "verified exec-or-setup-fail falls through to kernel mount");
    }

    /* Codex R2 P1: Real fsck exiting 120/121/122/127 (exec_setup_fail==0) MUST Fail-Closed! */
    for (size_t i = 0; i < sizeof(benign_codes) / sizeof(benign_codes[0]); ++i) {
        mock_init(&m, 1);
        m.premount_rc = -1;
        m.premount_rep.reaped_ok = 1;
        m.premount_rep.exec_setup_fail = 0;
        m.premount_rep.exit_code = benign_codes[i];
        snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "fatal-error");
        errno = 0;
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == -1 &&
               errno == EUCLEAN && m.mount_calls == 0,
               "real fsck exit 120/121/122/127 without exec_setup_fail fails closed");
    }

    /* Codex R2 P1: Unreaped waitpid failure (reaped_ok==0) MUST Fail-Closed even if exit_code==0! */
    {
        mock_init(&m, 1);
        m.premount_rc = -1;
        m.premount_rep.reaped_ok = 0;
        m.premount_rep.wait_errno = ECHILD;
        m.premount_rep.exit_code = -1;
        snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "waitpid-fail");
        errno = 0;
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == -1 &&
               errno == EUCLEAN && m.mount_calls == 0,
               "unreaped waitpid failure fails closed");
    }

    /* Negative: severe exit codes (2, 4, 8, 16, 255, -1) MUST Fail-Closed before mount */
    const int severe_codes[] = { 2, 4, 8, 16, 255, -1 };
    for (size_t i = 0; i < sizeof(severe_codes) / sizeof(severe_codes[0]); ++i) {
        unsigned before_fc = g_fail_closed_logs;
        mock_init(&m, 1);
        m.premount_rc = -1;
        m.premount_rep.exit_code = severe_codes[i];
        snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "fatal-error");
        errno = 0;
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == -1,
               "severe premount fsck exit fails closed");
        KCHECK(errno == EUCLEAN && m.mount_calls == 0 && m.deep_calls == 0,
               "severe premount fsck returns EUCLEAN with zero mount calls");
        KCHECK(g_fail_closed_logs > before_fc, "emitted decision=fail-closed stage");
    }

    /* Negative: timeout-killed MUST Fail-Closed */
    {
        mock_init(&m, 1);
        m.premount_rc = -1;
        m.premount_rep.exit_code = -1;
        m.premount_rep.timed_out = 1;
        snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "timeout-killed");
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == -1 &&
               errno == EUCLEAN && m.mount_calls == 0,
               "premount timeout-killed fails closed");
    }

    /* Negative: signal-killed (even if exit_code happens to be 127) MUST Fail-Closed */
    {
        mock_init(&m, 1);
        m.premount_rc = -1;
        m.premount_rep.exit_code = 127;
        m.premount_rep.term_sig = SIGSEGV;
        snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "signal-killed");
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == -1 &&
               errno == EUCLEAN && m.mount_calls == 0,
               "premount signal-killed fails closed");
    }

    /* EUCLEAN -> deep_fsck succeeds -> second mount succeeds */
    {
        mock_init(&m, 1);
        m.fail_f2fs_euclean_once = 1;
        m.deep_rc = 0;
        KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == 0,
               "EUCLEAN healed by deep_fsck mounts cleanly");
        KCHECK(m.deep_calls == 1 && m.mount_calls == 2, "deep_fsck ran once, mount ran twice");
    }

    /* EUCLEAN -> deep_fsck FAILS (exit 4, timeout, or even 127 exec-fail) -> Fail-Closed, NO second mount! */
    {
        const int deep_fail_codes[] = { 4, 8, 127 };
        for (size_t i = 0; i < sizeof(deep_fail_codes) / sizeof(deep_fail_codes[0]); ++i) {
            mock_init(&m, 1);
            m.fail_f2fs_euclean_once = 1;
            m.deep_rc = -1;
            m.deep_rep.exit_code = deep_fail_codes[i];
            snprintf(m.deep_rep.status, sizeof(m.deep_rep.status), "fatal-error");
            KCHECK(userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &res) == -1,
                   "failed deep_fsck after EUCLEAN fails closed");
            KCHECK(errno == EUCLEAN && m.deep_calls == 1 && m.mount_calls == 1,
                   "failed deep_fsck prevents second mount attempt");
        }
    }
}

/* Suite 3: Physical /metadata Fail-Closed (NO silent tmpfs masking) */
static void test_suite_metadata_fail_closed(void)
{
    const unsigned long long sz70m = 70ULL << 20;
    guard_mock_t m;
    dijun_meta_mount_result_t res;

    /* Positive: physical F2FS & EXT4 & EUCLEAN heal */
    mock_init(&m, 1);
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == 0 &&
           res.mounted_ok == 1 && res.used_tmpfs_fallback == 0 && m.tmpfs_mount_calls == 0,
           "/metadata physical F2FS ok");

    mock_init(&m, 1);
    m.fail_f2fs_euclean_once = 1;
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == 0 &&
           res.mounted_ok == 1 && m.deep_calls == 1 && m.tmpfs_mount_calls == 0,
           "/metadata EUCLEAN deep-fsck heal ok");

    mock_init(&m, 2);
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == 0 &&
           res.mounted_ok == 1 && strcmp(res.mounted_fstype, "ext4") == 0,
           "/metadata physical EXT4 ok");

    /* Negative 1: severe premount_fsck failure on /metadata -> Fail-Closed */
    mock_init(&m, 1);
    m.premount_rc = -1;
    m.premount_rep.exit_code = 4;
    snprintf(m.premount_rep.status, sizeof(m.premount_rep.status), "fatal-error");
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           errno == EUCLEAN && res.mounted_ok == 0 && res.used_tmpfs_fallback == 0 &&
           strcmp(res.fail_step, "premount-fsck") == 0 && m.mount_calls == 0 && m.tmpfs_mount_calls == 0,
           "/metadata severe premount_fsck fails closed");

    /* Negative 2: failed deep_fsck after EUCLEAN on /metadata -> Fail-Closed */
    mock_init(&m, 1);
    m.fail_f2fs_euclean_once = 1;
    m.deep_rc = -1;
    m.deep_rep.exit_code = 4;
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           errno == EUCLEAN && res.mounted_ok == 0 && res.used_tmpfs_fallback == 0 &&
           strcmp(res.fail_step, "deep-fsck") == 0 && m.mount_calls == 1 && m.tmpfs_mount_calls == 0,
           "/metadata failed deep_fsck fails closed");

    /* Negative 3: size-range, sb EIO, unknown-magic, mount EIO, statfs EIO, fstype-mismatch, bad-args */
    mock_init(&m, 1);
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", 1ULL << 20, &k_meta_ops, &res) == -1 &&
           errno == ERANGE && strcmp(res.fail_step, "size-range") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata undersized fails closed");

    mock_init(&m, -1);
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           errno == EIO && strcmp(res.fail_step, "superblock-read") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata sb EIO fails closed");

    mock_init(&m, 0);
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           errno == EINVAL && strcmp(res.fail_step, "unknown-magic") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata unknown magic fails closed");

    mock_init(&m, 1);
    m.fail_f2fs_eio = 1;
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           errno == EIO && strcmp(res.fail_step, "f2fs-mount") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata f2fs EIO fails closed");

    mock_init(&m, 1);
    m.fail_statfs_eio = 1;
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           m.umount_calls == 1 && strcmp(res.fail_step, "statfs") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata statfs EIO detaches and fails closed");

    mock_init(&m, 1);
    m.override_ftype = 0x01021994UL;
    KCHECK(metadata_probe_and_mount_ops("/dev/meta", "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           m.umount_calls == 1 && strcmp(res.fail_step, "fstype-mismatch") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata fstype spoof detaches and fails closed");

    mock_init(&m, 1);
    KCHECK(metadata_probe_and_mount_ops(NULL, "/metadata", sz70m, &k_meta_ops, &res) == -1 &&
           errno == EINVAL && strcmp(res.fail_step, "bad-args") == 0 && m.tmpfs_mount_calls == 0,
           "/metadata bad-args fails closed");

    KCHECK(g_tmpfs_fallback_logs == 0, "ZERO fallback=tmpfs logs across entire /metadata suite");
}

/* Suite 4: Real subprocess fsck.f2fs status classification (fatal-error, signal-killed, timeout-killed) */
static int write_exec_script(const char *path, const char *body)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd < 0) return -1;
    size_t len = strlen(body), off = 0;
    while (off < len) {
        ssize_t w = write(fd, body + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static void test_suite_real_fsck_subprocess(const char *wd)
{
    char sc_exit4[512], sc_sig[512], sc_hang[512], sc_ok1[512], sc_real127[512], sc_real120[512];
    dijun_ud_fsck_cfg_t cfg;
    dijun_ud_fsck_report_t rep;

    snprintf(sc_exit4, sizeof(sc_exit4), "%s/fsck_exit4.sh", wd);
    snprintf(sc_sig, sizeof(sc_sig), "%s/fsck_sig.sh", wd);
    snprintf(sc_hang, sizeof(sc_hang), "%s/fsck_hang.sh", wd);
    snprintf(sc_ok1, sizeof(sc_ok1), "%s/fsck_ok1.sh", wd);
    snprintf(sc_real127, sizeof(sc_real127), "%s/fsck_real127.sh", wd);
    snprintf(sc_real120, sizeof(sc_real120), "%s/fsck_real120.sh", wd);

    KCHECK(write_exec_script(sc_exit4, "#!/bin/sh\necho 'Error: corrupted NAT'\nexit 4\n") == 0, "write exit4");
    KCHECK(write_exec_script(sc_sig, "#!/bin/sh\nkill -KILL $$\n") == 0, "write sigkill");
    KCHECK(write_exec_script(sc_hang, "#!/bin/sh\nsleep 10\n") == 0, "write hang");
    KCHECK(write_exec_script(sc_ok1, "#!/bin/sh\necho '[FIX] repaired 1 inode'\nexit 1\n") == 0, "write ok1");
    KCHECK(write_exec_script(sc_real127, "#!/bin/sh\necho 'Error: real fsck fatal 127'\nexit 127\n") == 0, "write real127");
    KCHECK(write_exec_script(sc_real120, "#!/bin/sh\necho 'Error: real fsck fatal 120'\nexit 120\n") == 0, "write real120");

    memset(&cfg, 0, sizeof(cfg));
    cfg.inroot_devpath = "/dev/fake";
    cfg.primary_bin = sc_ok1;
    cfg.timeout_ms = 5000ULL;
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == 0, "exit 1 returns 0");
    KCHECK(rep.reaped_ok == 1 && rep.exec_setup_fail == 0 &&
           strcmp(rep.status, "ok-corrected") == 0 && !userdata_fsck_is_severe_failure(0, &rep),
           "exit 1 classified ok-corrected with reaped_ok=1");

    cfg.primary_bin = sc_exit4;
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == -1, "exit 4 returns -1");
    KCHECK(rep.reaped_ok == 1 && rep.exit_code == 4 && strcmp(rep.status, "fatal-error") == 0 &&
           userdata_fsck_is_severe_failure(-1, &rep) == 1,
           "exit 4 classified fatal-error and severe");

    cfg.primary_bin = sc_sig;
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == -1, "SIGKILL returns -1");
    KCHECK(rep.reaped_ok == 1 && rep.term_sig == SIGKILL && strcmp(rep.status, "signal-killed") == 0 &&
           userdata_fsck_is_severe_failure(-1, &rep) == 1,
           "SIGKILL classified signal-killed and severe");

    /* Codex R2 P1: Real executed binary returning 127 or 120 MUST be fatal-error (NOT exec-or-setup-fail)! */
    cfg.primary_bin = sc_real127;
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == -1, "real exit 127 returns -1");
    KCHECK(rep.reaped_ok == 1 && rep.exec_setup_fail == 0 && rep.exit_code == 127 &&
           strcmp(rep.status, "fatal-error") == 0 && userdata_fsck_is_severe_failure(-1, &rep) == 1,
           "real fsck exit 127 classified fatal-error and Fail-Closed");

    cfg.primary_bin = sc_real120;
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == -1, "real exit 120 returns -1");
    KCHECK(rep.reaped_ok == 1 && rep.exec_setup_fail == 0 && rep.exit_code == 120 &&
           strcmp(rep.status, "fatal-error") == 0 && userdata_fsck_is_severe_failure(-1, &rep) == 1,
           "real fsck exit 120 classified fatal-error and Fail-Closed");

    /* True pre-exec ENOENT -> exec_setup_fail==1 and benign exec-or-setup-fail */
    cfg.primary_bin = "/nonexistent_kb5_r2_fsck_bin";
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == -1, "missing bin returns -1");
    KCHECK(rep.reaped_ok == 1 && rep.exec_setup_fail == 1 && rep.exit_code == 127 &&
           strcmp(rep.status, "exec-or-setup-fail") == 0 && userdata_fsck_is_severe_failure(-1, &rep) == 0,
           "pre-exec ENOENT classified exec-or-setup-fail with exec_setup_fail=1");

    /* Codex R2 P1: waitpid non-EINTR failure (ECHILD) MUST NOT false-green on wstatus=0! */
    cfg.primary_bin = sc_ok1;
    __atomic_store_n(&g_inject_waitpid_err, ECHILD, __ATOMIC_RELEASE);
    errno = 0;
    int wrc = userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep);
    int werrno = errno;
    __atomic_store_n(&g_inject_waitpid_err, 0, __ATOMIC_RELEASE);
    KCHECK(wrc == -1 && werrno == ECHILD, "waitpid ECHILD returns -1 with ECHILD");
    KCHECK(rep.reaped_ok == 0 && rep.wait_errno == ECHILD && rep.exit_code == -1 &&
           strcmp(rep.status, "waitpid-fail") == 0 && userdata_fsck_is_severe_failure(wrc, &rep) == 1,
           "waitpid ECHILD sets reaped_ok=0, exit_code=-1, status=waitpid-fail and Fails-Closed");

    cfg.primary_bin = sc_hang;
    cfg.timeout_ms = 120ULL;
    KCHECK(userdata_f2fs_premount_fsck_run("/dev/fake", &cfg, &rep) == -1, "timeout returns -1");
    KCHECK(rep.timed_out == 1 && strcmp(rep.status, "timeout-killed") == 0 &&
           userdata_fsck_is_severe_failure(-1, &rep) == 1,
           "timeout classified timeout-killed and severe");
}

/* Suite 5: 8-thread TSan concurrency stress */
static void *tsan_guard_worker(void *arg)
{
    int tid = *(int *)arg;
    for (int i = 0; i < 64; ++i) {
        guard_mock_t m;
        dijun_ud_mount_result_t ures;
        dijun_meta_mount_result_t mres;

        mock_init(&m, 1);
        if ((i + tid) % 5 == 0) {
            m.premount_rc = -1;
            m.premount_rep.exit_code = 4;
            if (userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &ures) != -1) return (void *)1;
        } else if ((i + tid) % 5 == 1) {
            mock_init(&m, 2);
            if (userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &ures) != -1 || m.mount_calls != 0)
                return (void *)6;
        } else if ((i + tid) % 5 == 2) {
            mock_init(&m, 0);
            if (userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &ures) != -1 || m.mount_calls != 0)
                return (void *)7;
        } else {
            m.fail_f2fs_einval_cnt = (i + tid) % 3;
            if (userdata_probe_and_mount_ops("/dev/ud", "/data", &k_ud_ops, &ures) != 0) return (void *)2;
            if (!userdata_f2fs_opts_has_token(ures.effective_opts, "inlinecrypt")) return (void *)3;
        }

        mock_init(&m, ((i + tid) % 3));
        int rc = metadata_probe_and_mount_ops("/dev/meta", "/metadata", 70ULL << 20, &k_meta_ops, &mres);
        if (m.sb_kind == 0) {
            if (rc != -1 || mres.mounted_ok || mres.used_tmpfs_fallback || m.tmpfs_mount_calls != 0) return (void *)4;
        } else {
            if (rc != 0 || !mres.mounted_ok || mres.used_tmpfs_fallback) return (void *)5;
        }
    }
    return NULL;
}

static void test_suite_tsan(void)
{
    pthread_t th[8];
    int ids[8];
    for (int i = 0; i < 8; ++i) {
        ids[i] = i;
        KCHECK(pthread_create(&th[i], NULL, tsan_guard_worker, &ids[i]) == 0, "spawn TSan worker");
    }
    for (int i = 0; i < 8; ++i) {
        void *rv = NULL;
        KCHECK(pthread_join(th[i], &rv) == 0 && rv == NULL, "TSan worker clean");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <workdir>\n", argv[0]);
        return 2;
    }
    const char *wd = argv[1];
    (void)mkdir(wd, 0755);

    int fd_before = count_open_fds();
    test_suite_inlinecrypt_guards();
    test_suite_userdata_fsck_guards();
    test_suite_metadata_fail_closed();
    test_suite_real_fsck_subprocess(wd);
    test_suite_tsan();
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        g_failed++;
    }

    printf("TEST_KB5_USERDATA_METADATA_GUARDS: passed=%d failed=%d fd_delta=%d stages=%u fail_closed_logs=%u tmpfs_logs=%u\n",
           g_passed, g_failed, fd_delta, g_stage_count, g_fail_closed_logs, g_tmpfs_fallback_logs);
    return g_failed == 0 ? 0 : 1;
}
