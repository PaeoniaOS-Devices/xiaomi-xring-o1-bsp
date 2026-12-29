/* SPDX-License-Identifier: Apache-2.0
 * dijun_gnss_sidecar_runner.c - P1-2 Bionic PIE Sidecar GNSS Supervisor & MTK MNL Bridge
 *
 * Restores full gnss_daemon + agnss_proxy child supervision (which was dropped in the reference baseline,
 * leaving 0 gnss_daemon processes running on live boots) AND cleanly integrates AGPS
 * injection forwarding + unified dijun_gnss_proto.h wire frames:
 *   1. Supervises /vendor/bin/gnss_daemon (ANDROID_SOCKET_gnss_daemon) and optional
 *      /vendor/bin/agnss_proxy (ANDROID_SOCKET_agpsd2, agpsd3) with SIGTERM/SIGCHLD self-pipe,
 *      zombie-free waitpid reaping, exponential backoff, and automatic mpe.conf (mpe_enable=0) +
 *      MNL_Config.xml / mnl.prop seeding.
 *   2. Speaks exact OS4.0.5.0 MTK abstract UDP protocol (\0mtk_hal2mnl / \0mtk_mnl2hal, addrlen=110),
 *      including SET_POSITION_MODE (108: MS_BASED vs STANDALONE) prior to GPS_START (102),
 *      SET_GPS_MEASUREMENT (601), MNLD_REBOOT (1) state replay, REQUEST_UTC_TIME (301) -> INJECT_TIME
 *      (105, CLOCK_BOOTTIME), AGPS (105/106/107/301/302[5x32b]/303), and NET_STATE/AVAIL (501/502).
 *   3. Emits canonical dijun_gnss_proto.h frames (DijunGnssWireLocation, DijunGnssWireSvHdr+Items,
 *      DijunGnssWireNmeaHdr+bytes, DijunGnssWireStatus) to dijun_gnss_bridge.
 *   4. Writes bounded privacy-safe rotating logs (<= 64 KiB, zero raw coords/MACs) to
 *      <data_dir>/gnss_sidecar_runner.log.
 *   5. ZERO fchmod(), ZERO abort(), ZERO emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dijun_mtk_mnl_proto.h"

#define RUNNER_BUILD_ID             "b000042-p0-2-sidecar-20261224"
#define RUNNER_DEFAULT_SOCK         DIJUN_GNSS_DEFAULT_SIDECAR_SOCK
#define RUNNER_DEFAULT_GNSSD        "/vendor/bin/gnss_daemon"
#define RUNNER_DEFAULT_AGNSS        "/vendor/bin/agnss_proxy"
#define RUNNER_DEFAULT_DEV_DIR      "/dev"
#define RUNNER_DEFAULT_CFG_DIR      "/vendor/etc"
#define RUNNER_FALLBACK_CFG_DIR     "/vendor/firmware/gnss"
#define RUNNER_DEFAULT_DATA_DIR     "/data/vendor/gnss"
#define RUNNER_DEFAULT_AGPS_DIR     "/data/vendor/agps_supl"
#define RUNNER_DEFAULT_CTRL_DIR     "/dev/socket"
#define RUNNER_LOG_MAX_BYTES        65536U
#define RUNNER_MAX_RESTARTS_DEF     8
#define RUNNER_CFG_FILE_MODE        0664
#define RUNNER_SUBDIR_MODE          0770
#define RUNNER_MANAGED_DIR_MODE     02770
#define RUNNER_ZOMBIE_TIMEOUT_DEF   10000
#define RUNNER_ZOMBIE_COOLDOWN_DEF  30000
#define RUNNER_ZOMBIE_WINDOW_DEF    300000
#define RUNNER_ZOMBIE_MAX_WIN_DEF   3
#define RUNNER_ZOMBIE_WIN_CAP       16
#define RUNNER_SAP_POLL_INTERVAL_MS 200ULL
#define RUNNER_SAP_POLL_MAX_TRIES   150U

typedef struct {
    const char *sock_path;
    const char *gnssd_bin;
    const char *agnss_bin;
    const char *dev_dir;
    const char *cfg_dir;
    const char *data_dir;
    const char *ctrl_sock_dir;
    const char *hal2mnl_name;
    const char *mnl2hal_name;
    int         use_native_agnss;
    int         enable_agnss;
    int         no_spawn;
    int         ignore_dev_gate;
    int         allow_self_uid;
    int         max_restarts;
    int         base_backoff_ms;
    int         zombie_timeout_ms;
    int         zombie_cooldown_ms;
    int         zombie_window_ms;
    int         zombie_max_restarts;
    int         offline_privacy_mode;
    int         show_version;
} RunnerCfg;

typedef struct {
    const char *name;
    const char *bin_path;
    int         is_gnssd;
    const char *gate_dev_rel;
    pid_t       pid;
    int         restarts;
    int         max_restarts;
    uint64_t    last_start_ms;
    uint64_t    next_allowed_ms;
    int         last_exit_code;
    int         last_exit_sig;
    int         gave_up_logged;
    int         missing_logged;
} ManagedChild;

static volatile sig_atomic_t g_stop = 0;
static int    g_sig_pipe[2] = { -1, -1 };
static char   g_log_path[384] = "/data/vendor/gnss/gnss_sidecar_runner.log";
static size_t g_log_bytes = 0;
static int    g_log_inited = 0;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0LL;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int64_t realtime_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 1763942400000LL;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void sig_handler(int sig)
{
    if (sig == SIGTERM || sig == SIGINT) {
        g_stop = 1;
    }
    if (g_sig_pipe[1] >= 0) {
        char b = (sig == SIGCHLD) ? 'C' : 'T';
        ssize_t ignored = write(g_sig_pipe[1], &b, 1);
        (void)ignored;
    }
}

static uint32_t g_tmp_seq = 0U;

static int check_existing_dir_nofollow(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return -EPERM;
    }
    return 0;
}

/* Create directory hierarchy while rejecting symlinks or non-directory components (fail-closed -EPERM).
 * Does NOT alter permissions of pre-existing directories. */
static int mkdir_p(const char *path, mode_t mode)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0U || len >= sizeof(tmp)) {
        return -ENAMETOOLONG;
    }
    memcpy(tmp, path, len + 1U);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0) {
                if (errno != EEXIST) {
                    return -errno;
                }
                int chk = check_existing_dir_nofollow(tmp);
                if (chk != 0) {
                    return chk;
                }
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0) {
        if (errno != EEXIST) {
            return -errno;
        }
        return check_existing_dir_nofollow(tmp);
    }
    return 0;
}

/* Ensure a managed subdirectory exists as a real non-symlink directory with exact target_mode
 * (e.g. 02770 regardless of inherited umask(0022)). Never alters global umask() and never uses fchmod(). */
static int ensure_managed_subdir(const char *path, mode_t target_mode)
{
    int rc = mkdir_p(path, target_mode);
    if (rc != 0) {
        return rc;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return -EPERM;
    }
    if ((st.st_mode & 07777U) != (target_mode & 07777U)) {
        int dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) {
            return (errno == ELOOP || errno == ENOTDIR) ? -EPERM : -errno;
        }
        struct stat fst;
        if (fstat(dfd, &fst) != 0 || !S_ISDIR(fst.st_mode)) {
            int err = -EPERM;
            close(dfd);
            return err;
        }
        close(dfd);
        if (chmod(path, target_mode) != 0) {
            return -errno;
        }
    }
    return 0;
}

static int is_readable_regular_file_nofollow(const char *path)
{
    if (!path || !*path) return 0;
    struct stat lst;
    if (lstat(path, &lst) != 0 || !S_ISREG(lst.st_mode)) {
        return 0;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    struct stat fst;
    int ok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode)) ? 1 : 0;
    close(fd);
    return ok;
}

static void rlog(const char *fmt, ...)
{
    char buf[512];
    uint64_t ms = monotonic_ms();
    int pfx = snprintf(buf, sizeof(buf), "[%llu.%03llu] ",
                       (unsigned long long)(ms / 1000ULL),
                       (unsigned long long)(ms % 1000ULL));
    if (pfx < 0) pfx = 0;
    size_t pos = (size_t)pfx;
    if (pos >= sizeof(buf) - 2U) pos = sizeof(buf) - 2U;

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + pos, sizeof(buf) - pos - 2U, fmt, ap);
    va_end(ap);
    if (n < 0) return;

    size_t total = pos + (size_t)n;
    if (total > sizeof(buf) - 2U) total = sizeof(buf) - 2U;
    buf[total++] = '\n';
    buf[total] = '\0';

    if (g_log_bytes >= RUNNER_LOG_MAX_BYTES) {
        return;
    }
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (g_log_inited ? O_APPEND : O_TRUNC);
    int fd = open(g_log_path, flags, 0644);
    if (fd >= 0) {
        g_log_inited = 1;
        size_t rem = RUNNER_LOG_MAX_BYTES - g_log_bytes;
        size_t wlen = total < rem ? total : rem;
        ssize_t wn = write(fd, buf, wlen);
        if (wn > 0) g_log_bytes += (size_t)wn;
        close(fd);
    }
}

static int file_exists_at(const char *dir, const char *rel)
{
    char p[384];
    int n = snprintf(p, sizeof(p), "%s/%s", dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(p)) return 0;
    return access(p, F_OK) == 0 ? 1 : 0;
}

static void copy_file_if_missing(const char *src, const char *dst)
{
    struct stat lst;
    if (lstat(dst, &lst) == 0 || errno != ENOENT) {
        return;
    }
    if (!is_readable_regular_file_nofollow(src)) {
        return;
    }
    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        return;
    }
    int dfd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (dfd < 0) {
        close(sfd);
        return;
    }
    char buf[1024];
    ssize_t rn;
    while ((rn = read(sfd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < rn) {
            ssize_t wn = write(dfd, buf + off, (size_t)(rn - off));
            if (wn <= 0) break;
            off += wn;
        }
    }
    close(dfd);
    close(sfd);
}

static void seed_mpe_disable_if_missing(const char *data_dir)
{
    char p[384];
    int n = snprintf(p, sizeof(p), "%s/mpe.conf", data_dir);
    if (n <= 0 || (size_t)n >= sizeof(p)) return;
    if (access(p, F_OK) == 0) return;
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd >= 0) {
        static const char kMpeOff[] = "mpe_enable=0\n";
        ssize_t ignored = write(fd, kMpeOff, sizeof(kMpeOff) - 1U);
        (void)ignored;
        close(fd);
    }
}

static void copy_epo_if_valid_and_newer(const char *src, const char *dst)
{
    struct stat sst;
    if (lstat(src, &sst) != 0 || !S_ISREG(sst.st_mode) ||
        sst.st_size < 72 || (sst.st_size % 72) != 0) {
        return;
    }
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && S_ISREG(dst_st.st_mode) &&
        dst_st.st_size == sst.st_size && dst_st.st_mtime >= sst.st_mtime) {
        return;
    }
    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return;
    char tmp[420];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", dst, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        close(sfd);
        return;
    }
    int dfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) {
        close(sfd);
        return;
    }
    char buf[4096];
    int ok = 1;
    ssize_t rn;
    while ((rn = read(sfd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < rn) {
            ssize_t wn = write(dfd, buf + off, (size_t)(rn - off));
            if (wn <= 0) {
                ok = 0;
                break;
            }
            off += wn;
        }
        if (!ok) break;
    }
    if (rn < 0) ok = 0;
    close(sfd);
    if (close(dfd) != 0) ok = 0;
    if (!ok || rename(tmp, dst) != 0) {
        (void)unlink(tmp);
    }
}

/* ==================== Minimal Standalone SHA-256 (FIPS 180-4) ==================== */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} RunnerSha256Ctx;

static uint32_t sha256_rotr(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(RunnerSha256Ctx *ctx, const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t m[64];
    for (size_t i = 0; i < 16U; ++i) {
        size_t j = i * 4U;
        m[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               ((uint32_t)block[j + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = sha256_rotr(m[i - 15U], 7U) ^ sha256_rotr(m[i - 15U], 18U) ^ (m[i - 15U] >> 3U);
        uint32_t s1 = sha256_rotr(m[i - 2U], 17U) ^ sha256_rotr(m[i - 2U], 19U) ^ (m[i - 2U] >> 10U);
        m[i] = m[i - 16U] + s0 + m[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (size_t i = 0; i < 64U; ++i) {
        uint32_t s1 = sha256_rotr(e, 6U) ^ sha256_rotr(e, 11U) ^ sha256_rotr(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + k[i] + m[i];
        uint32_t s0 = sha256_rotr(a, 2U) ^ sha256_rotr(a, 13U) ^ sha256_rotr(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(RunnerSha256Ctx *ctx)
{
    ctx->datalen = 0U;
    ctx->bitlen = 0ULL;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

static void sha256_update(RunnerSha256Ctx *ctx, const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = buf[i];
        if (ctx->datalen == 64U) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0U;
        }
    }
}

static void sha256_final(RunnerSha256Ctx *ctx, uint8_t out[32])
{
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[i++] = 0x80U;
    if (i > 56U) {
        while (i < 64U) ctx->data[i++] = 0x00U;
        sha256_transform(ctx, ctx->data);
        i = 0U;
    }
    while (i < 56U) ctx->data[i++] = 0x00U;
    for (size_t b = 0; b < 8U; ++b) {
        ctx->data[63U - b] = (uint8_t)((ctx->bitlen >> (b * 8U)) & 0xffULL);
    }
    sha256_transform(ctx, ctx->data);
    for (size_t w = 0; w < 8U; ++w) {
        out[w * 4U + 0U] = (uint8_t)((ctx->state[w] >> 24) & 0xffU);
        out[w * 4U + 1U] = (uint8_t)((ctx->state[w] >> 16) & 0xffU);
        out[w * 4U + 2U] = (uint8_t)((ctx->state[w] >> 8) & 0xffU);
        out[w * 4U + 3U] = (uint8_t)(ctx->state[w] & 0xffU);
    }
}

static int sha256_fd(int fd, uint8_t digest[32])
{
    if (lseek(fd, 0, SEEK_SET) != 0) return -errno;
    RunnerSha256Ctx ctx;
    sha256_init(&ctx);
    uint8_t buf[4096];
    for (;;) {
        ssize_t rn = read(fd, buf, sizeof(buf));
        if (rn < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (rn == 0) break;
        sha256_update(&ctx, buf, (size_t)rn);
    }
    sha256_final(&ctx, digest);
    return 0;
}

static void fsync_parent_dir_best_effort(const char *path)
{
    char dir_buf[512];
    size_t len = strlen(path);
    if (len == 0U || len >= sizeof(dir_buf)) return;
    memcpy(dir_buf, path, len + 1U);
    char *slash = strrchr(dir_buf, '/');
    if (!slash) return;
    if (slash == dir_buf) {
        dir_buf[1] = '\0';
    } else {
        *slash = '\0';
    }
    int dfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

/* Atomically sync src -> dst by SHA-256 content hash using tmp + fsync + chmod + rename.
 * ZERO fchmod(), ZERO abort(), never follows source or destination symlinks, never touches parent dir mode.
 * Returns: 1 = updated (created/replaced), 0 = already identical (zero write), < 0 = -errno. */
static int copy_file_by_hash_atomic(const char *src, const char *dst, mode_t mode)
{
    if (!src || !*src || !dst || !*dst) return -EINVAL;

    struct stat src_lst;
    if (lstat(src, &src_lst) != 0) return -errno;
    if (!S_ISREG(src_lst.st_mode)) return -EPERM;

    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        return (errno == ELOOP) ? -EPERM : -errno;
    }
    struct stat sst;
    if (fstat(sfd, &sst) != 0) {
        int err = -errno;
        close(sfd);
        return err;
    }
    if (!S_ISREG(sst.st_mode)) {
        close(sfd);
        return -EPERM;
    }

    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0) {
        if (!S_ISREG(dst_st.st_mode)) {
            close(sfd);
            return -EPERM;
        }
        if (dst_st.st_size == sst.st_size) {
            int dfd_r = open(dst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd_r >= 0) {
                struct stat dst_fst;
                if (fstat(dfd_r, &dst_fst) == 0 && S_ISREG(dst_fst.st_mode) &&
                    dst_fst.st_size == sst.st_size) {
                    uint8_t sh[32], dh[32];
                    int rcs = sha256_fd(sfd, sh);
                    int rcd = (rcs == 0) ? sha256_fd(dfd_r, dh) : rcs;
                    if (rcs == 0 && rcd == 0 && memcmp(sh, dh, 32U) == 0) {
                        close(dfd_r);
                        close(sfd);
                        if ((dst_fst.st_mode & 07777U) != (mode & 07777U)) {
                            if (chmod(dst, mode) != 0) return -errno;
                        }
                        return 0;
                    }
                }
                close(dfd_r);
            } else if (errno == ELOOP) {
                close(sfd);
                return -EPERM;
            }
        }
    } else if (errno != ENOENT) {
        int err = -errno;
        close(sfd);
        return err;
    }

    if (lseek(sfd, 0, SEEK_SET) != 0) {
        int err = -errno;
        close(sfd);
        return err;
    }

    char tmp[576];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%u",
                      dst, (int)getpid(), (unsigned)(++g_tmp_seq));
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        close(sfd);
        return -ENAMETOOLONG;
    }

    int dfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
        int err = -errno;
        close(sfd);
        return err;
    }

    uint8_t buf[4096];
    int err = 0;
    for (;;) {
        ssize_t rn = read(sfd, buf, sizeof(buf));
        if (rn < 0) {
            if (errno == EINTR) continue;
            err = -errno;
            break;
        }
        if (rn == 0) break;
        ssize_t off = 0;
        while (off < rn) {
            ssize_t wn = write(dfd, buf + off, (size_t)(rn - off));
            if (wn < 0) {
                if (errno == EINTR) continue;
                err = -errno;
                break;
            }
            if (wn == 0) {
                err = -EIO;
                break;
            }
            off += wn;
        }
        if (err != 0) break;
    }
    close(sfd);

    if (err == 0 && fsync(dfd) != 0) {
        err = -errno;
    }
    if (close(dfd) != 0 && err == 0) {
        err = -errno;
    }
    if (err == 0 && chmod(tmp, mode) != 0) {
        err = -errno;
    }
    if (err == 0 && rename(tmp, dst) != 0) {
        err = -errno;
    }
    if (err != 0) {
        (void)unlink(tmp);
        return err;
    }
    fsync_parent_dir_best_effort(dst);
    return 1;
}

static int sync_dir_by_hash_recursive(const char *src_dir, const char *dst_dir,
                                      mode_t file_mode, int depth,
                                      const char *skip_if_in_overlay,
                                      int *out_updated, int *out_unchanged, int *out_errors)
{
    if (!src_dir || !dst_dir) return -EINVAL;
    if (depth > 4) {
        if (out_errors) (*out_errors)++;
        rlog("sync max depth exceeded src=%s depth=%d", src_dir, depth);
        return -ELOOP;
    }
    struct stat st;
    if (lstat(src_dir, &st) != 0) {
        if (errno == ENOENT) return 0;
        int err = -errno;
        if (out_errors) (*out_errors)++;
        rlog("sync lstat(%s) failed rc=%d", src_dir, err);
        return err;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (out_errors) (*out_errors)++;
        rlog("sync reject non-dir/symlink src=%s", src_dir);
        return -EPERM;
    }
    int mk_rc = ensure_managed_subdir(dst_dir, RUNNER_MANAGED_DIR_MODE);
    if (mk_rc != 0) {
        if (out_errors) (*out_errors)++;
        rlog("sync ensure_managed_subdir(%s) failed rc=%d", dst_dir, mk_rc);
        return mk_rc;
    }
    int src_dfd = open(src_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (src_dfd < 0) {
        int err = (errno == ELOOP || errno == ENOTDIR) ? -EPERM : -errno;
        if (out_errors) (*out_errors)++;
        rlog("sync open_dir_nofollow(%s) failed rc=%d", src_dir, err);
        return err;
    }
    DIR *dp = fdopendir(src_dfd);
    if (!dp) {
        int err = -errno;
        close(src_dfd);
        if (out_errors) (*out_errors)++;
        rlog("sync fdopendir(%s) failed rc=%d", src_dir, err);
        return err;
    }
    int first_err = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
            continue;
        }
        char sp[512], dp_path[512];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        int dn = snprintf(dp_path, sizeof(dp_path), "%s/%s", dst_dir, de->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(sp) || dn <= 0 || (size_t)dn >= sizeof(dp_path)) {
            if (out_errors) (*out_errors)++;
            if (first_err == 0) first_err = -ENAMETOOLONG;
            continue;
        }
        struct stat est;
        if (lstat(sp, &est) != 0) {
            int err = -errno;
            if (out_errors) (*out_errors)++;
            if (first_err == 0) first_err = err;
            continue;
        }
        if (S_ISLNK(est.st_mode)) {
            if (out_errors) (*out_errors)++;
            if (first_err == 0) first_err = -EPERM;
            rlog("sync reject symlink src=%s", sp);
            continue;
        }
        if (S_ISDIR(est.st_mode)) {
            char ov_sub[512];
            const char *next_ov = NULL;
            if (skip_if_in_overlay && *skip_if_in_overlay) {
                int on = snprintf(ov_sub, sizeof(ov_sub), "%s/%s", skip_if_in_overlay, de->d_name);
                if (on > 0 && (size_t)on < sizeof(ov_sub)) {
                    next_ov = ov_sub;
                }
            }
            int sub_rc = sync_dir_by_hash_recursive(sp, dp_path, file_mode, depth + 1,
                                                    next_ov, out_updated, out_unchanged, out_errors);
            if (sub_rc != 0 && first_err == 0) first_err = sub_rc;
        } else if (S_ISREG(est.st_mode)) {
            if (skip_if_in_overlay && *skip_if_in_overlay) {
                char ov_file[512];
                int on = snprintf(ov_file, sizeof(ov_file), "%s/%s", skip_if_in_overlay, de->d_name);
                if (on > 0 && (size_t)on < sizeof(ov_file) &&
                    is_readable_regular_file_nofollow(ov_file)) {
                    continue;
                }
            }
            int rc = copy_file_by_hash_atomic(sp, dp_path, file_mode);
            if (rc > 0) {
                if (out_updated) (*out_updated)++;
            } else if (rc == 0) {
                if (out_unchanged) (*out_unchanged)++;
            } else {
                if (out_errors) (*out_errors)++;
                if (first_err == 0) first_err = rc;
                rlog("sync file %s -> %s failed rc=%d", sp, dp_path, rc);
            }
        }
    }
    closedir(dp);
    return first_err;
}

static int resolve_cfg_file_path(const char *cfg_dir, const char *rel_primary,
                                 const char *rel_secondary, int allow_fw_fallback,
                                 char *out, size_t out_cap)
{
    const char *cands[3][2] = {
        { cfg_dir, rel_primary },
        { cfg_dir, rel_secondary },
        { allow_fw_fallback ? RUNNER_FALLBACK_CFG_DIR : NULL, rel_primary },
    };
    for (size_t i = 0; i < 3U; ++i) {
        if (!cands[i][0] || !cands[i][1]) continue;
        int n = snprintf(out, out_cap, "%s/%s", cands[i][0], cands[i][1]);
        if (n > 0 && (size_t)n < out_cap && is_readable_regular_file_nofollow(out)) {
            return 0;
        }
    }
    return -ENOENT;
}

/* F2: Atomically seed MNL_Config.xml to BOTH <data_dir>/MNL_Config.xml and
 * <data_dir>/default/MNL_Config.xml plus <data_dir>/mnl.prop by SHA-256 content hash.
 * Ensures managed subdir default/ is 02770 without altering existing data_dir permissions. */
static int sync_gnss_cfg_from_dir(const char *cfg_dir, const char *data_dir, int allow_fw_fallback)
{
    if (!cfg_dir || !data_dir) return -EINVAL;
    int mk_data = mkdir_p(data_dir, RUNNER_SUBDIR_MODE);
    if (mk_data != 0) {
        rlog("F2 mkdir(%s) failed rc=%d", data_dir, mk_data);
        return mk_data;
    }

    int updated = 0, unchanged = 0, errors = 0, first_err = 0;
    int default_ok = 0;
    char default_dir[512];
    int dn = snprintf(default_dir, sizeof(default_dir), "%s/default", data_dir);
    if (dn > 0 && (size_t)dn < sizeof(default_dir)) {
        int mk_def = ensure_managed_subdir(default_dir, RUNNER_MANAGED_DIR_MODE);
        if (mk_def == 0) {
            default_ok = 1;
        } else {
            errors++;
            first_err = mk_def;
            rlog("F2 ensure_managed_subdir(%s) failed rc=%d", default_dir, mk_def);
        }
    } else {
        errors++;
        first_err = -ENAMETOOLONG;
    }

    char src[512], dst[512], dst_def[512];

    if (resolve_cfg_file_path(cfg_dir, "MNL_Config.xml", NULL, allow_fw_fallback,
                              src, sizeof(src)) == 0) {
        int n1 = snprintf(dst, sizeof(dst), "%s/MNL_Config.xml", data_dir);
        if (n1 > 0 && (size_t)n1 < sizeof(dst)) {
            int rc = copy_file_by_hash_atomic(src, dst, RUNNER_CFG_FILE_MODE);
            if (rc > 0) updated++;
            else if (rc == 0) unchanged++;
            else {
                errors++;
                if (first_err == 0) first_err = rc;
                rlog("F2 sync MNL_Config.xml failed rc=%d", rc);
            }
        }
        int n2 = snprintf(dst_def, sizeof(dst_def), "%s/default/MNL_Config.xml", data_dir);
        if (default_ok && n2 > 0 && (size_t)n2 < sizeof(dst_def)) {
            int rc = copy_file_by_hash_atomic(src, dst_def, RUNNER_CFG_FILE_MODE);
            if (rc > 0) updated++;
            else if (rc == 0) unchanged++;
            else {
                errors++;
                if (first_err == 0) first_err = rc;
                rlog("F2 sync default/MNL_Config.xml failed rc=%d", rc);
            }
        }
    }

    if (resolve_cfg_file_path(cfg_dir, "mnl.prop", NULL, allow_fw_fallback,
                              src, sizeof(src)) == 0) {
        int n3 = snprintf(dst, sizeof(dst), "%s/mnl.prop", data_dir);
        if (n3 > 0 && (size_t)n3 < sizeof(dst)) {
            int rc = copy_file_by_hash_atomic(src, dst, RUNNER_CFG_FILE_MODE);
            if (rc > 0) updated++;
            else if (rc == 0) unchanged++;
            else {
                errors++;
                if (first_err == 0) first_err = rc;
                rlog("F2 sync mnl.prop failed rc=%d", rc);
            }
        }
    }

    /* Keep mpe.conf strictly mpe_enable=0 (never overwrite with enabled config). */
    char mpe_sp[512], mpe_sp2[512], mpe_dp[512];
    int nm = snprintf(mpe_dp, sizeof(mpe_dp), "%s/mpe.conf", data_dir);
    if (nm > 0 && (size_t)nm < sizeof(mpe_dp)) {
        int ns1 = snprintf(mpe_sp, sizeof(mpe_sp), "%s/mpe.conf", cfg_dir);
        if (ns1 > 0 && (size_t)ns1 < sizeof(mpe_sp)) {
            copy_file_if_missing(mpe_sp, mpe_dp);
        }
        if (allow_fw_fallback) {
            int ns2 = snprintf(mpe_sp2, sizeof(mpe_sp2), "%s/mpe.conf", RUNNER_FALLBACK_CFG_DIR);
            if (ns2 > 0 && (size_t)ns2 < sizeof(mpe_sp2)) {
                copy_file_if_missing(mpe_sp2, mpe_dp);
            }
        }
    }
    seed_mpe_disable_if_missing(data_dir);

    rlog("F2 cfg_sync updated=%d unchanged=%d errors=%d rc=%d", updated, unchanged, errors, first_err);
    return first_err;
}

/* F4: Atomically refresh /data/vendor/agps_supl/{original/agps_profiles_conf2.xml,carrier,cacerts_supl}
 * inside Sidecar; managed subdirs ensured 02770 without altering parent dir permissions. */
static int sync_agps_supl_from_cfg(const char *cfg_dir, const char *agps_supl_dir)
{
    if (!cfg_dir || !agps_supl_dir) return -EINVAL;
    int mk_parent = mkdir_p(agps_supl_dir, RUNNER_SUBDIR_MODE);
    if (mk_parent != 0) {
        rlog("F4 mkdir(%s) failed rc=%d", agps_supl_dir, mk_parent);
        return mk_parent;
    }

    int updated = 0, unchanged = 0, errors = 0, first_err = 0;
    char xml_src[512], orig_dir[512], xml_dst[512];

    /* Prefer <cfg_dir>/agps_profiles_conf2.xml (CN overlay), fallback <cfg_dir>/gnss/agps_profiles_conf2.xml */
    if (resolve_cfg_file_path(cfg_dir, "agps_profiles_conf2.xml", "gnss/agps_profiles_conf2.xml",
                              0, xml_src, sizeof(xml_src)) == 0) {
        int no = snprintf(orig_dir, sizeof(orig_dir), "%s/original", agps_supl_dir);
        int nx = snprintf(xml_dst, sizeof(xml_dst), "%s/original/agps_profiles_conf2.xml", agps_supl_dir);
        if (no > 0 && (size_t)no < sizeof(orig_dir) && nx > 0 && (size_t)nx < sizeof(xml_dst)) {
            int mk_rc = ensure_managed_subdir(orig_dir, RUNNER_MANAGED_DIR_MODE);
            if (mk_rc == 0) {
                int rc = copy_file_by_hash_atomic(xml_src, xml_dst, RUNNER_CFG_FILE_MODE);
                if (rc > 0) updated++;
                else if (rc == 0) unchanged++;
                else {
                    errors++;
                    if (first_err == 0) first_err = rc;
                    rlog("F4 sync agps_profiles_conf2.xml failed rc=%d", rc);
                }
            } else {
                errors++;
                if (first_err == 0) first_err = mk_rc;
                rlog("F4 ensure_managed_subdir(%s) failed rc=%d", orig_dir, mk_rc);
            }
        } else {
            errors++;
            if (first_err == 0) first_err = -ENAMETOOLONG;
        }
    }

    char base_dir[512], ov_dir[512], dst_sub[512];

    /* carrier/: base <cfg_dir>/gnss/carrier, overlay <cfg_dir>/carrier */
    if (snprintf(base_dir, sizeof(base_dir), "%s/gnss/carrier", cfg_dir) < (int)sizeof(base_dir) &&
        snprintf(ov_dir, sizeof(ov_dir), "%s/carrier", cfg_dir) < (int)sizeof(ov_dir) &&
        snprintf(dst_sub, sizeof(dst_sub), "%s/carrier", agps_supl_dir) < (int)sizeof(dst_sub)) {
        int rc1 = sync_dir_by_hash_recursive(base_dir, dst_sub, RUNNER_CFG_FILE_MODE, 0,
                                             ov_dir, &updated, &unchanged, &errors);
        if (rc1 != 0 && first_err == 0) first_err = rc1;
        int rc2 = sync_dir_by_hash_recursive(ov_dir, dst_sub, RUNNER_CFG_FILE_MODE, 0,
                                             NULL, &updated, &unchanged, &errors);
        if (rc2 != 0 && first_err == 0) first_err = rc2;
    }

    /* cacerts_supl/: base <cfg_dir>/security/cacerts_supl (incl. lab/), overlay <cfg_dir>/cacerts_supl */
    if (snprintf(base_dir, sizeof(base_dir), "%s/security/cacerts_supl", cfg_dir) < (int)sizeof(base_dir) &&
        snprintf(ov_dir, sizeof(ov_dir), "%s/cacerts_supl", cfg_dir) < (int)sizeof(ov_dir) &&
        snprintf(dst_sub, sizeof(dst_sub), "%s/cacerts_supl", agps_supl_dir) < (int)sizeof(dst_sub)) {
        int rc1 = sync_dir_by_hash_recursive(base_dir, dst_sub, RUNNER_CFG_FILE_MODE, 0,
                                             ov_dir, &updated, &unchanged, &errors);
        if (rc1 != 0 && first_err == 0) first_err = rc1;
        int rc2 = sync_dir_by_hash_recursive(ov_dir, dst_sub, RUNNER_CFG_FILE_MODE, 0,
                                             NULL, &updated, &unchanged, &errors);
        if (rc2 != 0 && first_err == 0) first_err = rc2;
    }

    rlog("F4 agps_supl_sync updated=%d unchanged=%d errors=%d rc=%d", updated, unchanged, errors, first_err);
    return first_err;
}

static int derive_sibling_agps_supl_dir(const char *data_dir, char *out, size_t out_cap)
{
    if (!data_dir || !*data_dir || !out || out_cap == 0U) return -1;
    if (strcmp(data_dir, RUNNER_DEFAULT_DATA_DIR) == 0) {
        int n = snprintf(out, out_cap, "%s", RUNNER_DEFAULT_AGPS_DIR);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    size_t len = strlen(data_dir);
    while (len > 1U && data_dir[len - 1U] == '/') len--;
    if (len >= 5U && memcmp(data_dir + len - 5U, "/gnss", 5U) == 0) {
        size_t pfx = len - 5U;
        if (pfx + sizeof("/agps_supl") > out_cap) return -1;
        memcpy(out, data_dir, pfx);
        memcpy(out + pfx, "/agps_supl", sizeof("/agps_supl"));
        return 0;
    }
    return -1;
}

static void prepare_runtime_dirs_and_audit(const RunnerCfg *cfg)
{
    int allow_fw_fallback = (strcmp(cfg->cfg_dir, RUNNER_DEFAULT_CFG_DIR) == 0) ? 1 : 0;
    int mk_data = mkdir_p(cfg->data_dir, RUNNER_SUBDIR_MODE);
    if (mk_data != 0) {
        rlog("FATAL preflight mkdir(%s) failed rc=%d", cfg->data_dir, mk_data);
    } else {
        if (strcmp(cfg->data_dir, RUNNER_DEFAULT_DATA_DIR) == 0) {
            int mk_gps = mkdir_p("/data/vendor/gps", RUNNER_SUBDIR_MODE);
            int mk_log = mkdir_p("/data/vendor/log/gps", RUNNER_SUBDIR_MODE);
            if (mk_gps != 0) rlog("preflight mkdir(/data/vendor/gps) failed rc=%d", mk_gps);
            if (mk_log != 0) rlog("preflight mkdir(/data/vendor/log/gps) failed rc=%d", mk_log);
            if (mk_gps == 0) {
                copy_epo_if_valid_and_newer("/data/vendor/gnss/EPO.DAT", "/data/vendor/gps/EPO.DAT");
                copy_epo_if_valid_and_newer("/data/vendor/gnss/EPOHAL.DAT", "/data/vendor/gps/EPOHAL.DAT");
            }
        }
        int f2_rc = sync_gnss_cfg_from_dir(cfg->cfg_dir, cfg->data_dir, allow_fw_fallback);
        if (f2_rc != 0) {
            rlog("preflight F2 sync failed rc=%d", f2_rc);
        }
    }

    char agps_supl_dir[512];
    if (derive_sibling_agps_supl_dir(cfg->data_dir, agps_supl_dir, sizeof(agps_supl_dir)) == 0) {
        int f4_rc = sync_agps_supl_from_cfg(cfg->cfg_dir, agps_supl_dir);
        if (f4_rc != 0) {
            rlog("preflight F4 sync failed rc=%d", f4_rc);
        }
    }

    int gcci0 = file_exists_at(cfg->dev_dir, "wwanD0GCCI0");
    int gcci1 = file_exists_at(cfg->dev_dir, "wwanD0GCCI1");
    int gcci2 = file_exists_at(cfg->dev_dir, "wwanD0GCCI2");
    int gnss  = file_exists_at(cfg->dev_dir, "wwanD0GNSS");
    int agnss = file_exists_at(cfg->dev_dir, "wwanD0AGNSS");
    int scp   = file_exists_at(cfg->dev_dir, "gps2scp");
    int stp   = file_exists_at(cfg->dev_dir, "stpgps");

    rlog("vdi-build=%s pid=%d uid=%u gid=%u sock=%s native_agnss=%d enable_agnss=%d",
         RUNNER_BUILD_ID, (int)getpid(), (unsigned)getuid(), (unsigned)getgid(),
         cfg->sock_path, cfg->use_native_agnss, cfg->enable_agnss);
    rlog("preflight devs(gcci0=%d gcci1=%d gcci2=%d gnss=%d agnss=%d gps2scp=%d stpgps=%d) bins(gnssd=%d agnss=%d)",
         gcci0, gcci1, gcci2, gnss, agnss, scp, stp,
         access(cfg->gnssd_bin, X_OK) == 0 ? 1 : 0,
         access(cfg->agnss_bin, X_OK) == 0 ? 1 : 0);
}

static int bind_abstract_dgram(const char *abs_name)
{
    struct sockaddr_un addr;
    size_t nlen = strlen(abs_name);
    if (nlen == 0U || nlen >= sizeof(addr.sun_path) - 2U) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int rcvbuf = 262144;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, (socklen_t)sizeof(rcvbuf));

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, abs_name, nlen);

    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

static int sendto_abstract_dgram(const char *abs_name, const uint8_t *buf, size_t len)
{
    struct sockaddr_un addr;
    size_t nlen = strlen(abs_name);
    if (nlen == 0U || nlen >= sizeof(addr.sun_path) - 2U) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, abs_name, nlen);

    int rc = 0;
    for (int tries = 0; tries < 5; ++tries) {
        ssize_t n = sendto(fd, buf, len, MSG_NOSIGNAL,
                           (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
        if (n == (ssize_t)len) {
            rc = 0;
            break;
        }
        int err = errno;
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            usleep(10000);
            rc = -err;
            continue;
        }
        rc = -err;
        break;
    }
    close(fd);
    return rc;
}

static int send_hal2mnl_simple(const char *hal2mnl_name, int32_t cmd_id)
{
    uint8_t pkt[32];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, cmd_id) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_gps_start(const char *hal2mnl_name)
{
    uint8_t pkt[32];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, MTK_HAL2MNL_GPS_START) != 0 ||
        mtk_put_float(pkt, sizeof(pkt), &off, MTK_MNL_GPS_START_VER_FLOAT) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_set_pos_mode(const char *hal2mnl_name, int32_t mode, int32_t min_interval_ms)
{
    uint8_t pkt[64];
    size_t off = 0;
    if (mtk_encode_set_pos_mode(pkt, sizeof(pkt), &off,
                                mode, 0, min_interval_ms, 0, 0, 0u) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int encode_hal2mnl_set_meas(uint8_t *pkt, size_t cap, size_t *out_len, int enable)
{
    size_t off = 0;
    int32_t en = enable ? 1 : 0;
    /* Spec 3.1: ver=1, cmd=601, enabled, full_tracking=1 (when enabled), corrvec_output=0 */
    int32_t full_tracking = en;
    int32_t corrvec_output = 0;
    if (!pkt || !out_len) return -EINVAL;
    if (mtk_put_int(pkt, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, cap, &off, MTK_HAL2MNL_SET_GPS_MEASUREMENT) != 0 ||
        mtk_put_int(pkt, cap, &off, en) != 0 ||
        mtk_put_int(pkt, cap, &off, full_tracking) != 0 ||
        mtk_put_int(pkt, cap, &off, corrvec_output) != 0) {
        return -EINVAL;
    }
    *out_len = off;
    return 0;
}

static int send_hal2mnl_set_meas(const char *hal2mnl_name, int enable)
{
    uint8_t pkt[32];
    size_t off = 0;
    if (encode_hal2mnl_set_meas(pkt, sizeof(pkt), &off, enable) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_inject_time(const char *hal2mnl_name, const DijunGnssWireAgpsTime *t)
{
    uint8_t pkt[48];
    size_t off = 0;
    if (mtk_encode_inject_time(pkt, sizeof(pkt), &off,
                               t->time_ms, t->time_ref_ms, t->uncertainty_ms) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_inject_location(const char *hal2mnl_name, const DijunGnssWireAgpsLoc *l)
{
    uint8_t pkt[48];
    size_t off = 0;
    if (mtk_encode_inject_location(pkt, sizeof(pkt), &off,
                                   l->latitude, l->longitude, l->accuracy_m) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_delete_aiding(const char *hal2mnl_name, uint16_t flags)
{
    uint8_t pkt[24];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, MTK_HAL2MNL_DELETE_AIDING) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, (int32_t)flags) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_agps_server(const char *hal2mnl_name, const DijunGnssWireAgnssServer *srv)
{
    uint8_t pkt[256];
    size_t off = 0;
    char host_safe[128];
    memcpy(host_safe, srv->host, sizeof(host_safe));
    host_safe[sizeof(host_safe) - 1U] = '\0';
    if (mtk_encode_set_server(pkt, sizeof(pkt), &off,
                              (int32_t)srv->agnss_type, host_safe, srv->port) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_ref_loc(const char *hal2mnl_name, const DijunGnssWireRefLoc *ref)
{
    uint8_t pkt[48];
    size_t off = 0;
    /* P0-C: OS4 gps.default.so @ 0xd358 strictly encodes 5 x 32-bit int (28 B total) */
    if (mtk_encode_set_ref_location(pkt, sizeof(pkt), &off,
                                    (int32_t)ref->cell_type,
                                    (int32_t)ref->mcc,
                                    (int32_t)ref->mnc,
                                    (int32_t)ref->lac,
                                    (int32_t)(ref->cid & 0xFFFFFFFFULL)) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_set_id(const char *hal2mnl_name, const DijunGnssWireSetId *sid)
{
    uint8_t pkt[160];
    size_t off = 0;
    char id_safe[64];
    memcpy(id_safe, sid->setid, sizeof(id_safe));
    id_safe[sizeof(id_safe) - 1U] = '\0';
    if (mtk_encode_set_id(pkt, sizeof(pkt), &off, (int32_t)sid->setid_type, id_safe) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_update_net_state(const char *hal2mnl_name,
                                         uint64_t net_handle,
                                         uint8_t is_connected,
                                         uint16_t caps,
                                         const char *apn)
{
    uint8_t pkt[160];
    size_t off = 0;
    if (mtk_encode_update_network_state(pkt, sizeof(pkt), &off,
                                        net_handle, is_connected, caps,
                                        apn ? apn : "") != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_update_net_avail(const char *hal2mnl_name,
                                         int32_t available,
                                         const char *apn)
{
    uint8_t pkt[160];
    size_t off = 0;
    if (mtk_encode_update_network_avail(pkt, sizeof(pkt), &off,
                                        available, apn ? apn : "") != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int create_ctrl_stream_socket(const char *ctrl_dir, const char *sock_name)
{
    if (!ctrl_dir || !*ctrl_dir || !sock_name || !*sock_name) return -1;
    struct sockaddr_un addr;
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", ctrl_dir, sock_name);
    if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) return -1;

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -1;
        (void)unlink(path);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, (size_t)n + 1U);
    mode_t old_mask = umask(0117);
    int brc = bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(old_mask);
    if (brc != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static const char *resolve_active_gnss_dev_rel(const RunnerCfg *cfg)
{
    static const char *const kOrder[4] = {
        "wwanD0GCCI0",
        "wwanD0GNSS",
        "gps2scp",
        "stpgps",
    };
    for (size_t i = 0; i < 4U; ++i) {
        if (file_exists_at(cfg->dev_dir, kOrder[i])) {
            return kOrder[i];
        }
    }
    return NULL;
}

static int child_dev_gate_ready(const RunnerCfg *cfg, const ManagedChild *ch)
{
    if (cfg->ignore_dev_gate) return 1;
    if (ch->is_gnssd) {
        /* Launch gnss_daemon if ANY T800/MT6639 GNSS transport node exists (wwanD0GCCI0 primary) */
        return resolve_active_gnss_dev_rel(cfg) != NULL ? 1 : 0;
    }
    if (ch->gate_dev_rel && !file_exists_at(cfg->dev_dir, ch->gate_dev_rel)) {
        return 0;
    }
    return 1;
}

static void maybe_spawn_child(const RunnerCfg *cfg, ManagedChild *ch, uint64_t now_ms,
                              const char *ctrl1, const char *ctrl2)
{
    if (cfg->no_spawn || !ch->bin_path || !*ch->bin_path) return;
    if (ch->pid > 0) return;
    if (ch->restarts >= ch->max_restarts) {
        if (!ch->gave_up_logged) {
            ch->gave_up_logged = 1;
            rlog("child=%s reached max_restarts=%d (last_exit=%d sig=%d), staying idle",
                 ch->name, ch->max_restarts, ch->last_exit_code, ch->last_exit_sig);
        }
        return;
    }
    if (now_ms < ch->next_allowed_ms) return;
    if (access(ch->bin_path, X_OK) != 0) {
        if (!ch->missing_logged) {
            ch->missing_logged = 1;
            rlog("child=%s binary absent/non-exec: %s", ch->name, ch->bin_path);
        }
        return;
    }
    if (!child_dev_gate_ready(cfg, ch)) return;

    int cfd1 = ctrl1 ? create_ctrl_stream_socket(cfg->ctrl_sock_dir, ctrl1) : -1;
    int cfd2 = ctrl2 ? create_ctrl_stream_socket(cfg->ctrl_sock_dir, ctrl2) : -1;

    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        if (cfd1 >= 0) close(cfd1);
        if (cfd2 >= 0) close(cfd2);
        ch->next_allowed_ms = now_ms + 2000ULL;
        rlog("child=%s fork failed errno=%d", ch->name, err);
        return;
    }
    if (pid == 0) {
        if (cfd1 >= 0 && ctrl1) {
            int fl = fcntl(cfd1, F_GETFD);
            if (fl >= 0) (void)fcntl(cfd1, F_SETFD, fl & ~FD_CLOEXEC);
            char envk[128], envv[32];
            snprintf(envk, sizeof(envk), "ANDROID_SOCKET_%s", ctrl1);
            snprintf(envv, sizeof(envv), "%d", cfd1);
            setenv(envk, envv, 1);
        }
        if (cfd2 >= 0 && ctrl2) {
            int fl = fcntl(cfd2, F_GETFD);
            if (fl >= 0) (void)fcntl(cfd2, F_SETFD, fl & ~FD_CLOEXEC);
            char envk[128], envv[32];
            snprintf(envk, sizeof(envk), "ANDROID_SOCKET_%s", ctrl2);
            snprintf(envv, sizeof(envv), "%d", cfd2);
            setenv(envk, envv, 1);
        }
        if (ch->is_gnssd) {
            const char *dev_rel = resolve_active_gnss_dev_rel(cfg);
            if (dev_rel != NULL) {
                char dev_full[384];
                snprintf(dev_full, sizeof(dev_full), "%s/%s", cfg->dev_dir, dev_rel);
                setenv("DIJUN_GNSS_DEV_NODE", dev_full, 1);
            }
        }
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);

        char *const argv_child[] = { (char *)ch->bin_path, NULL };
        execv(ch->bin_path, argv_child);
        (void)syscall(SYS_exit_group, 127);
        for (;;) {
            pause();
        }
    }

    if (cfd1 >= 0) close(cfd1);
    if (cfd2 >= 0) close(cfd2);
    ch->pid = pid;
    ch->last_start_ms = now_ms;
    rlog("child=%s spawned pid=%d attempt=%d/%d bin=%s",
         ch->name, (int)pid, ch->restarts + 1, ch->max_restarts, ch->bin_path);
}

static uint64_t calc_backoff_ms(int restarts, int base_ms)
{
    uint64_t mult = 1ULL;
    for (int i = 1; i < restarts && mult < 15ULL; ++i) mult *= 2ULL;
    if (mult > 15ULL) mult = 15ULL;
    uint64_t b = (base_ms > 0) ? (uint64_t)base_ms : 1000ULL;
    uint64_t res = mult * b;
    return res > 15000ULL ? 15000ULL : res;
}

static pid_t waitpid_eintr(pid_t pid, int *status, int options)
{
    pid_t r;
    do {
        r = waitpid(pid, status, options);
    } while (r < 0 && errno == EINTR);
    return r;
}

static void reap_managed_children(const RunnerCfg *cfg, ManagedChild *gnssd, ManagedChild *agnss, int *gnssd_reaped)
{
    int status = 0;
    pid_t pid;
    uint64_t now_ms = monotonic_ms();
    while ((pid = waitpid_eintr(-1, &status, WNOHANG)) > 0) {
        ManagedChild *hit = NULL;
        if (gnssd && gnssd->pid == pid) {
            hit = gnssd;
            if (gnssd_reaped) *gnssd_reaped = 1;
        } else if (agnss && agnss->pid == pid) {
            hit = agnss;
        }
        int ecode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        int esig  = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        if (hit) {
            hit->pid = -1;
            hit->last_exit_code = ecode;
            hit->last_exit_sig  = esig;
            if (now_ms >= hit->last_start_ms && (now_ms - hit->last_start_ms) >= 60000ULL) {
                hit->restarts = 1;
            } else {
                hit->restarts++;
            }
            uint64_t delay_ms = calc_backoff_ms(hit->restarts, cfg->base_backoff_ms);
            hit->next_allowed_ms = now_ms + delay_ms;
            rlog("child=%s exited pid=%d code=%d sig=%d restarts=%d/%d backoff_ms=%llu",
                 hit->name, (int)pid, ecode, esig, hit->restarts, hit->max_restarts,
                 (unsigned long long)delay_ms);
        }
    }
}

static void stop_single_child(ManagedChild *ch, int wait_ms)
{
    if (!ch || ch->pid <= 0) return;
    (void)kill(ch->pid, SIGTERM);
    int steps = (wait_ms > 0) ? ((wait_ms + 49) / 50) : 1;
    for (int i = 0; i < steps; ++i) {
        int st = 0;
        pid_t r = waitpid_eintr(ch->pid, &st, WNOHANG);
        if (r == ch->pid || (r < 0 && errno == ECHILD)) {
            ch->pid = -1;
            ch->last_exit_code = (r == ch->pid && WIFEXITED(st)) ? WEXITSTATUS(st) : -1;
            ch->last_exit_sig  = (r == ch->pid && WIFSIGNALED(st)) ? WTERMSIG(st) : SIGTERM;
            return;
        }
        usleep(50000);
    }
    (void)kill(ch->pid, SIGKILL);
    int st = 0;
    (void)waitpid_eintr(ch->pid, &st, 0);
    ch->last_exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    ch->last_exit_sig  = WIFSIGNALED(st) ? WTERMSIG(st) : SIGKILL;
    ch->pid = -1;
}

static void stop_managed_children(ManagedChild *gnssd, ManagedChild *agnss)
{
    if (gnssd && gnssd->pid > 0) (void)kill(gnssd->pid, SIGTERM);
    if (agnss && agnss->pid > 0) (void)kill(agnss->pid, SIGTERM);
    for (int i = 0; i < 30; ++i) {
        int st = 0;
        pid_t r;
        while ((r = waitpid_eintr(-1, &st, WNOHANG)) > 0) {
            if (gnssd && gnssd->pid == r) gnssd->pid = -1;
            if (agnss && agnss->pid == r) agnss->pid = -1;
        }
        if ((!gnssd || gnssd->pid <= 0) && (!agnss || agnss->pid <= 0)) return;
        usleep(50000);
    }
    if (gnssd && gnssd->pid > 0) {
        (void)kill(gnssd->pid, SIGKILL);
        (void)waitpid_eintr(gnssd->pid, NULL, 0);
        gnssd->pid = -1;
    }
    if (agnss && agnss->pid > 0) {
        (void)kill(agnss->pid, SIGKILL);
        (void)waitpid_eintr(agnss->pid, NULL, 0);
        agnss->pid = -1;
    }
}

static int send_all_nonblock(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    int eagain_tries = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && eagain_tries < 50) {
                struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                (void)poll(&pfd, 1, 20);
                eagain_tries++;
                continue;
            }
            return -errno;
        }
        if (n == 0) return -EPIPE;
        off += (size_t)n;
        eagain_tries = 0;
    }
    return 0;
}

static int send_wire_frame(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    if (fd < 0) return -ENOTCONN;
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = msg_type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    int rc = send_all_nonblock(fd, &hdr, sizeof(hdr));
    if (rc == 0 && plen > 0U && payload) {
        rc = send_all_nonblock(fd, payload, plen);
    }
    return rc;
}

static int setup_stream_listener(const char *sock_path)
{
    struct sockaddr_un addr;
    size_t plen = strlen(sock_path);
    if (plen == 0U || plen >= sizeof(addr.sun_path)) return -EINVAL;
    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -EEXIST;
        (void)unlink(sock_path);
    }
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -errno;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1U);

    mode_t old_mask = umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(old_mask);
    if (brc != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }
    if (listen(lfd, 4) != 0) {
        int err = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return err;
    }
    return lfd;
}

static int check_peer_cred(int cfd, int allow_self_uid)
{
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) return -errno;
    if (cred.uid == 0U ||
        cred.uid == DIJUN_UID_SYSTEM ||
        cred.uid == DIJUN_UID_GPS ||
        cred.uid == DIJUN_UID_LOCATION_HOST ||
        (allow_self_uid && cred.uid == geteuid())) {
        return 0;
    }
    rlog("SEC reject unauthorized peer uid=%u gid=%u", (unsigned)cred.uid, (unsigned)cred.gid);
    return -EACCES;
}

typedef struct {
    int               client_fd;
    int               enabled;
    int               started;
    int               meas_enabled;
    int               need_sync_to_mnl;
    int               offline_privacy_mode;
    uint64_t          net_handle;
    uint8_t           net_connected;
    uint8_t           net_available;
    uint16_t          net_caps;
    char              net_apn[64];
    uint64_t          last_sync_try_ms;

    uint8_t           hdr_buf[sizeof(DijunGnssFrameHdr)];
    size_t            hdr_off;
    int               have_hdr;
    DijunGnssFrameHdr cur_hdr;
    uint8_t          *pay_buf;
    size_t            pay_off;

    uint64_t          rx_loc_cnt;
    int64_t           last_loc_boot_ns;
    uint64_t          rx_sv_cnt;
    uint64_t          rx_nmea_cnt;
    uint64_t          rx_status_cnt;
    uint64_t          rx_meas_cnt;
    uint64_t          tx_cmd_cnt;
    uint32_t          mnl2hal_301_utc_req_cnt;
    uint32_t          mnl2hal_1_reboot_cnt;
    uint32_t          hal2mnl_501_502_cnt;
    int32_t           last_pos_mode;

    uint32_t          sap_ready;
    uint32_t          pending_sap_diag;
    uint32_t          sap_poll_tries;
    uint64_t          next_sap_poll_ms;
    char              sap_version[64];

    uint32_t          gnss_zombie_restarts;
    uint64_t          last_start_cmd_ms;
    uint64_t          last_mnl_alive_ms;
    uint64_t          last_zombie_kill_ms;
    uint64_t          zombie_win_ts[RUNNER_ZOMBIE_WIN_CAP];
    int               zombie_win_cnt;
    int               zombie_cap_logged;

    /* Cached A-GNSS/SUPL state replayed after MNLD_REBOOT(1) when not in offline privacy mode */
    int                      has_agnss_server;
    DijunGnssWireAgnssServer agnss_server;
    int                      has_ref_loc;
    DijunGnssWireRefLoc      ref_loc;
    int                      has_set_id;
    DijunGnssWireSetId       set_id;
} BridgeState;

static int runner_path_has_dotdot(const char *p)
{
    if (!p) return 0;
    const char *s = p;
    while (*s != '\0') {
        while (*s == '/') ++s;
        if (*s == '\0') break;
        const char *start = s;
        while (*s != '\0' && *s != '/') {
            if ((unsigned char)*s < 0x20u || (unsigned char)*s == 0x7Fu) return 1;
            ++s;
        }
        if ((size_t)(s - start) == 2u && start[0] == '.' && start[1] == '.') return 1;
    }
    return 0;
}

static size_t sanitize_sap_ver(const char *in, char *out, size_t cap)
{
    if (!out || cap == 0U) return 0U;
    out[0] = '\0';
    if (!in) return 0U;
    size_t w = 0U;
    for (size_t i = 0U; in[i] != '\0' && w + 1U < cap; ++i) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            out[w++] = (char)c;
        } else if (c == '\r' || c == '\n') {
            break;
        }
    }
    out[w] = '\0';
    return w;
}

static int runner_probe_sap_version(char *out, size_t cap)
{
    if (!out || cap == 0U) return 0;
    out[0] = '\0';
    const char *env_vf = getenv("DIJUN_GNSS_SAP_VER_FILE");
    if (env_vf && env_vf[0] != '\0') {
        if (runner_path_has_dotdot(env_vf)) return 0;
        struct stat lst;
        if (lstat(env_vf, &lst) != 0 || !S_ISREG(lst.st_mode)) return 0;
        int fd = open(env_vf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return 0;
        struct stat fst;
        if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
            close(fd);
            return 0;
        }
        char raw[128];
        ssize_t n = read(fd, raw, sizeof(raw) - 1U);
        close(fd);
        if (n <= 0) return 0;
        raw[n] = '\0';
        return (sanitize_sap_ver(raw, out, cap) > 0U) ? 1 : 0;
    }
#ifdef __ANDROID__
    char prop_val[PROP_VALUE_MAX];
    memset(prop_val, 0, sizeof(prop_val));
    int len = __system_property_get("vendor.gps.gps.version", prop_val);
    if (len > 0) {
        return (sanitize_sap_ver(prop_val, out, cap) > 0U) ? 1 : 0;
    }
#endif
    return 0;
}

static void runner_remove_sap_ready_marker(const char *data_dir)
{
    if (!data_dir || !*data_dir) return;
    char p[512];
    int n = snprintf(p, sizeof(p), "%s/%s", data_dir, DIJUN_GNSS_SAP_READY_MARKER_NAME);
    if (n <= 0 || (size_t)n >= sizeof(p)) return;
    struct stat st;
    if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) {
        (void)unlink(p);
    }
}

static void runner_write_sap_ready_marker(const char *data_dir, const BridgeState *bs)
{
    if (!data_dir || !*data_dir || !bs || !bs->sap_ready) return;
    char dst[512], tmp[576];
    int n = snprintf(dst, sizeof(dst), "%s/%s", data_dir, DIJUN_GNSS_SAP_READY_MARKER_NAME);
    if (n <= 0 || (size_t)n >= sizeof(dst)) return;
    struct stat est;
    if (lstat(dst, &est) == 0 && !S_ISREG(est.st_mode)) return;
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%u",
                      dst, (int)getpid(), (unsigned)(++g_tmp_seq));
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    char body[256];
    int bl = snprintf(body, sizeof(body),
                      "ready=1\nboot_ms=%llu\nrunner_pid=%d\nversion=%s\ngnss_zombie_restarts=%u\n",
                      (unsigned long long)monotonic_ms(),
                      (int)getpid(),
                      bs->sap_version[0] ? bs->sap_version : "unknown",
                      bs->gnss_zombie_restarts);
    int ok = 0;
    if (bl > 0 && (size_t)bl < sizeof(body)) {
        ssize_t wn = write(fd, body, (size_t)bl);
        ok = (wn == (ssize_t)bl);
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    if (ok && chmod(tmp, 0644) != 0) ok = 0;
    if (!ok || rename(tmp, dst) != 0) {
        (void)unlink(tmp);
    }
}

static void emit_sidecar_diag(BridgeState *bs)
{
    if (!bs || bs->client_fd < 0) return;
    DijunGnssWireSidecarDiagV2 dg;
    memset(&dg, 0, sizeof(dg));
    dg.base.mnl2hal_301_utc_req_cnt = bs->mnl2hal_301_utc_req_cnt;
    dg.base.mnl2hal_1_reboot_cnt    = bs->mnl2hal_1_reboot_cnt;
    dg.base.hal2mnl_501_502_cnt     = bs->hal2mnl_501_502_cnt;
    dg.base.last_pos_mode           = (uint32_t)bs->last_pos_mode;
    dg.sap_ready                    = bs->sap_ready;
    dg.gnss_zombie_restarts         = bs->gnss_zombie_restarts;
    (void)send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_SIDECAR_DIAG, &dg, (uint32_t)sizeof(dg));
}

static void flush_pending_sap_diag(BridgeState *bs)
{
    if (!bs || !bs->pending_sap_diag || bs->client_fd < 0) return;
    bs->pending_sap_diag = 0u;
    emit_sidecar_diag(bs);
}

static void runner_mark_sap_ready(BridgeState *bs, const RunnerCfg *cfg,
                                  const char *src, const char *ver, int emit_diag)
{
    if (!bs || !cfg || bs->sap_ready) return;
    bs->sap_ready = 1u;
    bs->next_sap_poll_ms = 0ULL;
    if (ver && ver[0]) {
        (void)sanitize_sap_ver(ver, bs->sap_version, sizeof(bs->sap_version));
    }
    if (!bs->sap_version[0]) {
        (void)sanitize_sap_ver(src ? src : "ready", bs->sap_version, sizeof(bs->sap_version));
    }
    runner_write_sap_ready_marker(cfg->data_dir, bs);
    rlog("sap_ready=1 source=%s version=%s",
         src ? src : "unknown", bs->sap_version[0] ? bs->sap_version : "unknown");
    if (emit_diag) {
        emit_sidecar_diag(bs);
    }
}

static int push_network_state_to_mnl(BridgeState *bs, const RunnerCfg *cfg)
{
    uint8_t conn  = bs->offline_privacy_mode ? 0u : (bs->net_connected ? 1u : 0u);
    int32_t avail = bs->offline_privacy_mode ? 0 : (bs->net_available ? 1 : 0);
    /* F3: Default 0ULL per libandroid_net.so contract (zero hardcoded 1ULL). */
    uint64_t nh   = bs->net_handle;
    uint16_t caps = (bs->net_caps != 0u) ? bs->net_caps
                                         : (uint16_t)(MTK_NET_CAP_NOT_METERED | MTK_NET_CAP_NOT_ROAMING);
    int rc501 = send_hal2mnl_update_net_state(cfg->hal2mnl_name, nh, conn, caps, bs->net_apn);
    if (rc501 == 0) bs->hal2mnl_501_502_cnt++;
    int rc502 = send_hal2mnl_update_net_avail(cfg->hal2mnl_name, avail, bs->net_apn);
    if (rc502 == 0) bs->hal2mnl_501_502_cnt++;
    rlog("hal2mnl net_state(501)=%d net_avail(502)=%d nh=%llu conn=%u avail=%d priv=%d cnt=%u",
         rc501, rc502, (unsigned long long)nh, (unsigned)conn, avail,
         bs->offline_privacy_mode, bs->hal2mnl_501_502_cnt);
    return (rc501 == 0 && rc502 == 0) ? 0 : (rc501 != 0 ? rc501 : rc502);
}

static int32_t effective_pos_mode(const BridgeState *bs)
{
    if (!bs || bs->offline_privacy_mode || !bs->net_connected) {
        return MTK_GPS_POSITION_MODE_STANDALONE;
    }
    return MTK_GPS_POSITION_MODE_MS_BASED;
}

static int32_t effective_time_uncertainty_ms(const BridgeState *bs)
{
    if (!bs || bs->offline_privacy_mode || !bs->net_connected) {
        return DIJUN_GNSS_OFFLINE_TIME_UNC_MS;
    }
    return DIJUN_GNSS_ONLINE_TIME_UNC_MS;
}

static int replay_agnss_state_to_mnl(const BridgeState *bs, const RunnerCfg *cfg)
{
    if (!bs || !cfg || bs->offline_privacy_mode) return 0;
    int rc = 0;
    if (bs->has_agnss_server) {
        int r1 = send_hal2mnl_agps_server(cfg->hal2mnl_name, &bs->agnss_server);
        rlog("hal2mnl replay SET_AGNSS_SERVER(301) type=%u port=%d rc=%d",
             (unsigned)bs->agnss_server.agnss_type, bs->agnss_server.port, r1);
        if (r1 != 0 && rc == 0) rc = r1;
    }
    if (bs->has_ref_loc) {
        int r2 = send_hal2mnl_ref_loc(cfg->hal2mnl_name, &bs->ref_loc);
        rlog("hal2mnl replay SET_REF_LOCATION(302) mcc=%u rc=%d",
             (unsigned)bs->ref_loc.mcc, r2);
        if (r2 != 0 && rc == 0) rc = r2;
    }
    if (bs->has_set_id) {
        int r3 = send_hal2mnl_set_id(cfg->hal2mnl_name, &bs->set_id);
        rlog("hal2mnl replay SET_SET_ID(303) type=%u rc=%d",
             (unsigned)bs->set_id.setid_type, r3);
        if (r3 != 0 && rc == 0) rc = r3;
    }
    return rc;
}

static void sync_state_to_mnl(BridgeState *bs, const RunnerCfg *cfg)
{
    int rc = 0;
    if (bs->enabled) {
        rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_INIT);
        if (rc == 0) {
            (void)push_network_state_to_mnl(bs, cfg);
            (void)replay_agnss_state_to_mnl(bs, cfg);
        }
    }
    if (rc == 0 && bs->meas_enabled) {
        rc = send_hal2mnl_set_meas(cfg->hal2mnl_name, 1);
    }
    if (rc == 0 && bs->started) {
        int32_t mode = effective_pos_mode(bs);
        bs->last_pos_mode = mode;
        rc = send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, mode, 1000);
        if (rc == 0) {
            rc = send_hal2mnl_gps_start(cfg->hal2mnl_name);
        }
    }
    if (rc == 0) {
        bs->need_sync_to_mnl = 0;
        if (bs->started) {
            bs->last_start_cmd_ms = monotonic_ms();
            bs->last_mnl_alive_ms = 0ULL;
        }
        rlog("hal2mnl sync ok (enabled=%d started=%d meas=%d mode=%d)",
             bs->enabled, bs->started, bs->meas_enabled, bs->last_pos_mode);
        emit_sidecar_diag(bs);
    } else {
        bs->need_sync_to_mnl = 1;
    }
}

static void close_client(BridgeState *bs, const char *hal2mnl_name)
{
    if (bs->client_fd >= 0) {
        close(bs->client_fd);
        bs->client_fd = -1;
    }
    if (bs->started) {
        (void)send_hal2mnl_simple(hal2mnl_name, MTK_HAL2MNL_GPS_STOP);
        bs->started = 0;
    }
    bs->last_start_cmd_ms = 0ULL;
    bs->last_mnl_alive_ms = 0ULL;
    if (bs->meas_enabled) {
        (void)send_hal2mnl_set_meas(hal2mnl_name, 0);
        bs->meas_enabled = 0;
    }
    if (bs->enabled) {
        (void)send_hal2mnl_simple(hal2mnl_name, MTK_HAL2MNL_GPS_CLEANUP);
        bs->enabled = 0;
    }
    bs->need_sync_to_mnl = 0;
    bs->pending_sap_diag = 0u;
    bs->has_agnss_server = 0;
    memset(&bs->agnss_server, 0, sizeof(bs->agnss_server));
    bs->has_ref_loc = 0;
    memset(&bs->ref_loc, 0, sizeof(bs->ref_loc));
    bs->has_set_id = 0;
    memset(&bs->set_id, 0, sizeof(bs->set_id));
    bs->hdr_off  = 0;
    bs->have_hdr = 0;
    bs->pay_off  = 0;
}

static void handle_client_cmd(BridgeState *bs, const RunnerCfg *cfg,
                              uint16_t msg_type, const uint8_t *payload, uint32_t plen)
{
    bs->tx_cmd_cnt++;
    if (msg_type == DIJUN_GNSS_CMD_ENABLE) {
        bs->enabled = 1;
        int rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_INIT);
        if (rc == 0) {
            (void)push_network_state_to_mnl(bs, cfg);
            (void)replay_agnss_state_to_mnl(bs, cfg);
        } else {
            bs->need_sync_to_mnl = 1;
        }
        rlog("cmd=ENABLE hal2mnl_init_rc=%d priv=%d", rc, bs->offline_privacy_mode);
        emit_sidecar_diag(bs);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_ENGINE_ON, .reserved = 0u };
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_START) {
        int rc_init = 0;
        if (!bs->enabled) {
            bs->enabled = 1;
            rc_init = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_INIT);
            if (rc_init == 0) {
                (void)push_network_state_to_mnl(bs, cfg);
                (void)replay_agnss_state_to_mnl(bs, cfg);
            }
        }
        bs->started = 1;
        bs->last_start_cmd_ms = monotonic_ms();
        bs->last_mnl_alive_ms = 0ULL;
        int32_t mode = effective_pos_mode(bs);
        bs->last_pos_mode = mode;
        int rc_pm = (rc_init == 0) ? send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, mode, 1000) : rc_init;
        int rc_st = (rc_pm == 0) ? send_hal2mnl_gps_start(cfg->hal2mnl_name) : rc_pm;
        bs->need_sync_to_mnl = (rc_init != 0 || rc_pm != 0 || rc_st != 0) ? 1 : 0;
        rlog("cmd=START mode=%d init_rc=%d set_pos_mode_rc=%d gps_start_rc=%d",
             mode, rc_init, rc_pm, rc_st);
        emit_sidecar_diag(bs);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_BEGIN, .reserved = 0u };
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_STOP) {
        bs->started = 0;
        bs->last_start_cmd_ms = 0ULL;
        bs->last_mnl_alive_ms = 0ULL;
        int rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_STOP);
        rlog("cmd=STOP gps_stop_rc=%d stats(loc=%llu sv=%llu nmea=%llu meas=%llu)",
             rc, (unsigned long long)bs->rx_loc_cnt,
             (unsigned long long)bs->rx_sv_cnt, (unsigned long long)bs->rx_nmea_cnt,
             (unsigned long long)bs->rx_meas_cnt);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_END, .reserved = 0u };
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_DISABLE) {
        if (bs->started) {
            (void)send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_STOP);
            bs->started = 0;
        }
        bs->last_start_cmd_ms = 0ULL;
        bs->last_mnl_alive_ms = 0ULL;
        bs->enabled = 0;
        bs->need_sync_to_mnl = 0;
        int rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_CLEANUP);
        rlog("cmd=DISABLE gps_cleanup_rc=%d", rc);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_ENGINE_OFF, .reserved = 0u };
        (void)send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws));
    } else if (msg_type == DIJUN_GNSS_CMD_MEAS_ENABLE) {
        bs->meas_enabled = 1;
        int rc = send_hal2mnl_set_meas(cfg->hal2mnl_name, 1);
        if (rc != 0) bs->need_sync_to_mnl = 1;
        rlog("cmd=MEAS_ENABLE rc=%d", rc);
    } else if (msg_type == DIJUN_GNSS_CMD_MEAS_DISABLE) {
        bs->meas_enabled = 0;
        int rc = send_hal2mnl_set_meas(cfg->hal2mnl_name, 0);
        rlog("cmd=MEAS_DISABLE rc=%d", rc);
    } else if (msg_type == DIJUN_GNSS_CMD_INJECT_TIME && plen >= sizeof(DijunGnssWireAgpsTime)) {
        DijunGnssWireAgpsTime t;
        memcpy(&t, payload, sizeof(t));
        int rc = send_hal2mnl_inject_time(cfg->hal2mnl_name, &t);
        rlog("cmd=INJECT_TIME rc=%d", rc);
    } else if (msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION && plen >= sizeof(DijunGnssWireAgpsLoc)) {
        DijunGnssWireAgpsLoc l;
        memcpy(&l, payload, sizeof(l));
        int rc = send_hal2mnl_inject_location(cfg->hal2mnl_name, &l);
        rlog("cmd=INJECT_LOCATION rc=%d acc=%.1fm", rc, (double)l.accuracy_m);
    } else if (msg_type == DIJUN_GNSS_CMD_DELETE_AIDING && plen >= sizeof(DijunGnssWireDeleteAiding)) {
        DijunGnssWireDeleteAiding d;
        memcpy(&d, payload, sizeof(d));
        int rc = send_hal2mnl_delete_aiding(cfg->hal2mnl_name, d.flags);
        rlog("cmd=DELETE_AIDING flags=0x%x rc=%d", (unsigned)d.flags, rc);
    } else if (msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER && plen >= sizeof(DijunGnssWireAgnssServer)) {
        DijunGnssWireAgnssServer srv;
        memcpy(&srv, payload, sizeof(srv));
        bs->agnss_server = srv;
        bs->has_agnss_server = 1;
        if (bs->offline_privacy_mode) {
            rlog("cmd=SET_AGNSS_SERVER type=%u port=%d deferred_by_privacy=1",
                 (unsigned)srv.agnss_type, srv.port);
        } else {
            int rc = send_hal2mnl_agps_server(cfg->hal2mnl_name, &srv);
            rlog("cmd=SET_AGNSS_SERVER type=%u port=%d rc=%d", (unsigned)srv.agnss_type, srv.port, rc);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION && plen >= sizeof(DijunGnssWireRefLoc)) {
        DijunGnssWireRefLoc ref;
        memcpy(&ref, payload, sizeof(ref));
        bs->ref_loc = ref;
        bs->has_ref_loc = 1;
        if (bs->offline_privacy_mode) {
            rlog("cmd=SET_REF_LOCATION mcc=%u deferred_by_privacy=1", (unsigned)ref.mcc);
        } else {
            int rc = send_hal2mnl_ref_loc(cfg->hal2mnl_name, &ref);
            rlog("cmd=SET_REF_LOCATION mcc=%u rc=%d", (unsigned)ref.mcc, rc);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_SET_SET_ID && plen >= sizeof(DijunGnssWireSetId)) {
        DijunGnssWireSetId sid;
        memcpy(&sid, payload, sizeof(sid));
        bs->set_id = sid;
        bs->has_set_id = 1;
        if (bs->offline_privacy_mode) {
            rlog("cmd=SET_SET_ID type=%u deferred_by_privacy=1", (unsigned)sid.setid_type);
        } else {
            int rc = send_hal2mnl_set_id(cfg->hal2mnl_name, &sid);
            rlog("cmd=SET_SET_ID type=%u rc=%d", (unsigned)sid.setid_type, rc);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_SET_PRIVACY_MODE && plen >= sizeof(DijunGnssWirePrivacyMode)) {
        DijunGnssWirePrivacyMode pm;
        memcpy(&pm, payload, sizeof(pm));
        int new_priv = pm.offline_privacy_mode ? 1 : 0;
        int changed = (new_priv != bs->offline_privacy_mode) ? 1 : 0;
        bs->offline_privacy_mode = new_priv;
        /* R2-6: Preserve underlying bs->net_connected / bs->net_available across privacy toggles;
         * push_network_state_to_mnl() masks them to 0 whenever offline_privacy_mode != 0. */
        rlog("cmd=SET_PRIVACY_MODE offline=%d changed=%d", new_priv, changed);
        if (changed) {
            if (bs->enabled || bs->started) {
                (void)push_network_state_to_mnl(bs, cfg);
                if (!new_priv) {
                    (void)replay_agnss_state_to_mnl(bs, cfg);
                }
            }
            if (bs->started) {
                int32_t mode = effective_pos_mode(bs);
                bs->last_pos_mode = mode;
                (void)send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, mode, 1000);
            }
            emit_sidecar_diag(bs);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_UPDATE_NET_STATE && plen >= sizeof(DijunGnssWireNetState)) {
        DijunGnssWireNetState ns;
        memcpy(&ns, payload, sizeof(ns));
        /* F3: Preserve 0ULL instead of forcing legacy 1ULL (libandroid_net.so rejects 1ULL). */
        bs->net_handle    = ns.network_handle;
        bs->net_connected = ns.is_connected ? 1u : 0u;
        bs->net_available = ns.available ? 1u : 0u;
        bs->net_caps      = ns.capabilities;
        memcpy(bs->net_apn, ns.apn, sizeof(bs->net_apn));
        bs->net_apn[sizeof(bs->net_apn) - 1U] = '\0';
        (void)push_network_state_to_mnl(bs, cfg);
        int32_t new_mode = effective_pos_mode(bs);
        if (bs->started && new_mode != bs->last_pos_mode) {
            bs->last_pos_mode = new_mode;
            int pm_rc = send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, new_mode, 1000);
            rlog("cmd=UPDATE_NET_STATE switched pos_mode=%d conn=%u priv=%d rc=%d",
                 new_mode, (unsigned)bs->net_connected, bs->offline_privacy_mode, pm_rc);
        } else {
            bs->last_pos_mode = new_mode;
        }
        emit_sidecar_diag(bs);
    }
}

static void pump_client_rx(BridgeState *bs, const RunnerCfg *cfg)
{
    if (bs->client_fd < 0) return;
    for (int iter = 0; iter < 16 && bs->client_fd >= 0; ++iter) {
        if (!bs->have_hdr) {
            ssize_t n = recv(bs->client_fd, bs->hdr_buf + bs->hdr_off,
                             sizeof(bs->hdr_buf) - bs->hdr_off, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
                close_client(bs, cfg->hal2mnl_name);
                return;
            }
            if (n == 0) {
                close_client(bs, cfg->hal2mnl_name);
                return;
            }
            bs->hdr_off += (size_t)n;
            if (bs->hdr_off < sizeof(bs->hdr_buf)) continue;

            memcpy(&bs->cur_hdr, bs->hdr_buf, sizeof(bs->cur_hdr));
            bs->hdr_off = 0;
            if (bs->cur_hdr.magic != DIJUN_GNSS_WIRE_MAGIC ||
                bs->cur_hdr.version != DIJUN_GNSS_WIRE_VERSION ||
                bs->cur_hdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
                rlog("client bad frame magic=0x%x ver=%u len=%u -> closing",
                     bs->cur_hdr.magic, (unsigned)bs->cur_hdr.version, bs->cur_hdr.payload_len);
                close_client(bs, cfg->hal2mnl_name);
                return;
            }
            bs->have_hdr = 1;
            bs->pay_off  = 0;
        }

        if (bs->have_hdr) {
            if (bs->pay_off < bs->cur_hdr.payload_len) {
                ssize_t n = recv(bs->client_fd, bs->pay_buf + bs->pay_off,
                                 (size_t)bs->cur_hdr.payload_len - bs->pay_off, MSG_DONTWAIT);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
                    close_client(bs, cfg->hal2mnl_name);
                    return;
                }
                if (n == 0) {
                    close_client(bs, cfg->hal2mnl_name);
                    return;
                }
                bs->pay_off += (size_t)n;
                if (bs->pay_off < bs->cur_hdr.payload_len) continue;
            }
            uint16_t mtype = bs->cur_hdr.msg_type;
            uint32_t plen  = bs->cur_hdr.payload_len;
            bs->have_hdr = 0;
            bs->pay_off  = 0;
            handle_client_cmd(bs, cfg, mtype, plen > 0U ? bs->pay_buf : NULL, plen);
        }
    }
}

/* Clamp PVT elapsed_realtime_ns to [now_ns - 500us, now_ns] for normal pipeline lag
 * (<= 5s) and strictly REJECT stale PVT (> 5s old) so old fixes are never laundered to now_ns,
 * while enforcing strict monotonicity to eliminate ReportManager::ResultCheck negative deltaMs. */
#define DIJUN_GNSS_BOOT_TS_MAX_LAG_NS   500000LL       /* 0.5 ms: preserve raw */
#define DIJUN_GNSS_BOOT_TS_MAX_STALE_NS 5000000000LL   /* 5 s: stale rejection cutoff */

static int runner_clamp_loc_boot_ns(uint64_t raw_elapsed_ns,
                                    int64_t now_ns,
                                    int64_t *last_emitted_ns,
                                    int64_t *out_boot_ns,
                                    int64_t *out_age_ms)
{
    if (out_age_ms) *out_age_ms = 0LL;
    if (raw_elapsed_ns > (uint64_t)INT64_MAX) {
        return -1;
    }
    int64_t ts = now_ns;
    if (raw_elapsed_ns > 0ULL) {
        int64_t raw = (int64_t)raw_elapsed_ns;
        if (now_ns >= raw) {
            int64_t age_ns = now_ns - raw;
            if (out_age_ms) *out_age_ms = age_ns / 1000000LL;
            if (age_ns > DIJUN_GNSS_BOOT_TS_MAX_STALE_NS) {
                return -1;
            }
            if (age_ns <= DIJUN_GNSS_BOOT_TS_MAX_LAG_NS) {
                ts = raw;
            }
        }
    }
    if (last_emitted_ns != NULL) {
        if (*last_emitted_ns > 0LL && ts <= *last_emitted_ns) {
            ts = (*last_emitted_ns < INT64_MAX) ? (*last_emitted_ns + 1LL) : *last_emitted_ns;
        }
        *last_emitted_ns = ts;
    }
    if (out_boot_ns) *out_boot_ns = ts;
    return 0;
}

static void handle_mnl2hal_dgram(BridgeState *bs, const RunnerCfg *cfg,
                                 const uint8_t *dgram, size_t dlen,
                                 MtkGnssSvInfoWire *sv_scratch,
                                 uint8_t *wire_sv_buf,
                                 OhosGnssMeasurementInfo *meas_scratch)
{
    size_t off = 0;
    int32_t ver = 0, evt = 0;
    if (mtk_get_int(dgram, dlen, &off, &ver) != 0 ||
        mtk_get_int(dgram, dlen, &off, &evt) != 0) {
        return;
    }

    switch (evt) {
    case MTK_MNL2HAL_LOCATION: {
        MtkGpsLocationWire mloc;
        size_t copied = 0;
        memset(&mloc, 0, sizeof(mloc));
        if (mtk_get_binary(dgram, dlen, &off, &mloc, sizeof(mloc), &copied) != 0 ||
            copied < offsetof(MtkGpsLocationWire, elapsed_realtime_flags)) {
            return;
        }
        bs->rx_loc_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int newly_ready = !bs->sap_ready;
        if (newly_ready) runner_mark_sap_ready(bs, cfg, "mnl2hal_loc", NULL, 0);
        if (bs->rx_loc_cnt == 1ULL || (bs->rx_loc_cnt % 60ULL) == 0ULL) {
            rlog("mnl2hal LOCATION#%llu flags=0x%x alt_valid=%u hAcc=%.1f vAcc=%.1f",
                 (unsigned long long)bs->rx_loc_cnt, mloc.flags,
                 (unsigned)((mloc.flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u),
                 (double)mloc.h_accuracy, (double)mloc.v_accuracy);
        }
        if (bs->client_fd < 0) return;
        DijunGnssWireLocation wl;
        memset(&wl, 0, sizeof(wl));
        wl.field_flags         = mloc.flags & 0xffU;
        wl.latitude            = mloc.lat;
        wl.longitude           = mloc.lng;
        wl.altitude            = mloc.alt;
        wl.horizontal_accuracy = mloc.h_accuracy;
        wl.vertical_accuracy   = mloc.v_accuracy;
        wl.speed               = mloc.speed;
        wl.bearing             = mloc.bearing;
        wl.speed_accuracy      = mloc.s_accuracy;
        wl.bearing_accuracy    = mloc.b_accuracy;
        wl.time_for_fix        = mloc.timestamp;
        int64_t clamped_boot_ns = 0LL;
        int64_t pvt_age_ms = 0LL;
        if (runner_clamp_loc_boot_ns(mloc.elapsed_realtime_ns,
                                     monotonic_ns(),
                                     &bs->last_loc_boot_ns,
                                     &clamped_boot_ns,
                                     &pvt_age_ms) != 0) {
            rlog("mnl2hal LOCATION#%llu dropped reason=stale_pvt age_ms=%lld",
                 (unsigned long long)bs->rx_loc_cnt, (long long)pvt_age_ms);
            break;
        }
        wl.time_since_boot     = clamped_boot_ns;
        wl.time_uncertainty    = (mloc.elapsed_realtime_unc_ns != 0ULL)
                                     ? mloc.elapsed_realtime_unc_ns
                                     : 5000000ULL;
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_LOCATION, &wl, (uint32_t)sizeof(wl)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        } else if (newly_ready) {
            bs->pending_sap_diag = 1u;
        }
        break;
    }
    case MTK_MNL2HAL_GPS_STATUS: {
        uint32_t st_val = 0;
        size_t copied = 0;
        if (mtk_get_binary(dgram, dlen, &off, &st_val, sizeof(st_val), &copied) != 0 || copied < 4U) {
            return;
        }
        bs->rx_status_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int newly_ready = !bs->sap_ready;
        if (newly_ready) runner_mark_sap_ready(bs, cfg, "mnl2hal_status", NULL, 0);
        if (bs->client_fd >= 0 && st_val >= 1U && st_val <= 4U) {
            DijunGnssWireStatus ws = { .status = (uint16_t)st_val, .reserved = 0u };
            if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
                close_client(bs, cfg->hal2mnl_name);
            } else if (newly_ready) {
                bs->pending_sap_diag = 1u;
            }
        } else if (newly_ready && bs->client_fd >= 0) {
            bs->pending_sap_diag = 1u;
        }
        break;
    }
    case MTK_MNL2HAL_GPS_SV: {
        size_t copied = 0;
        memset(sv_scratch, 0, sizeof(*sv_scratch));
        if (mtk_get_binary(dgram, dlen, &off, sv_scratch, sizeof(*sv_scratch), &copied) != 0 ||
            copied < 8U) {
            return;
        }
        int32_t raw_cnt = sv_scratch->num_svs;
        if (raw_cnt < 0) raw_cnt = 0;
        uint32_t max_from_bytes = (uint32_t)((copied - 8U) / sizeof(MtkGnssSvItemWire));
        uint32_t count = (uint32_t)raw_cnt;
        if (count > max_from_bytes) count = max_from_bytes;
        if (count > OHOS_GNSS_MAX_SVS) count = OHOS_GNSS_MAX_SVS;
        bs->rx_sv_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int newly_ready = !bs->sap_ready;
        if (newly_ready) runner_mark_sap_ready(bs, cfg, "mnl2hal_sv", NULL, 0);
        if (bs->rx_sv_cnt == 1ULL || (bs->rx_sv_cnt % 60ULL) == 0ULL) {
            rlog("mnl2hal SV#%llu num_svs=%u", (unsigned long long)bs->rx_sv_cnt, count);
        }
        if (bs->client_fd < 0) return;

        DijunGnssWireSvHdr sh = { .count = count, .reserved = 0u };
        memcpy(wire_sv_buf, &sh, sizeof(sh));
        for (uint32_t i = 0; i < count; ++i) {
            const MtkGnssSvItemWire *src = &sv_scratch->sv_list[i];
            DijunGnssWireSvItem dst;
            memset(&dst, 0, sizeof(dst));
            dst.satellite_id       = src->svid;
            dst.constellation_type = src->constellation;
            dst.reserved           = 0u;
            dst.cn0                = mtk_calibrate_sv_cn0_dbhz(src->c_n0_dbhz);
            dst.elevation          = mtk_sanitize_float(src->elevation);
            dst.azimuth            = mtk_sanitize_float(src->azimuth);
            dst.carrier_frequency  = (isfinite(src->carrier_frequency) && src->carrier_frequency > 0.0f)
                                         ? src->carrier_frequency : 0.0f;
            dst.additional_info    = src->flags & 0x0fU;
            if (dst.carrier_frequency > 1.0e8f) {
                dst.additional_info |= OHOS_SV_INFO_CARRIER_FREQ_EXIST;
            }
            memcpy(wire_sv_buf + sizeof(sh) + (size_t)i * sizeof(dst), &dst, sizeof(dst));
        }
        uint32_t plen = (uint32_t)(sizeof(sh) + (size_t)count * sizeof(DijunGnssWireSvItem));
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_SV_STATUS, wire_sv_buf, plen) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        } else if (newly_ready) {
            bs->pending_sap_diag = 1u;
        }
        break;
    }
    case MTK_MNL2HAL_NMEA: {
        int64_t ts_ms = 0;
        char nmea_str[512];
        size_t slen = 0;
        int32_t wire_len = 0;
        if (mtk_get_long(dgram, dlen, &off, &ts_ms) != 0 ||
            mtk_get_string(dgram, dlen, &off, nmea_str, sizeof(nmea_str), &slen) != 0) {
            return;
        }
        if (mtk_get_int(dgram, dlen, &off, &wire_len) == 0 && wire_len > 0 && (size_t)wire_len < slen) {
            slen = (size_t)wire_len;
            nmea_str[slen] = '\0';
        }
        if (slen == 0U || slen >= 512U) return;
        bs->rx_nmea_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int newly_ready = !bs->sap_ready;
        if (newly_ready) runner_mark_sap_ready(bs, cfg, "mnl2hal_nmea", NULL, 0);
        if (bs->client_fd < 0) return;

        uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 512U];
        DijunGnssWireNmeaHdr nh = {
            .timestamp_ms = ts_ms,
            .length       = (uint32_t)slen,
            .reserved     = 0u,
        };
        memcpy(nbuf, &nh, sizeof(nh));
        memcpy(nbuf + sizeof(nh), nmea_str, slen);
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + slen)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        } else if (newly_ready) {
            bs->pending_sap_diag = 1u;
        }
        break;
    }
    case MTK_MNL2HAL_GPS_MEASUREMENT: {
        int32_t blen = 0;
        if (!meas_scratch ||
            mtk_get_int(dgram, dlen, &off, &blen) != 0 ||
            blen != (int32_t)sizeof(MnlGpsDataWire) ||
            (size_t)blen > dlen - off) {
            rlog("mnl2hal MEAS(106) rejected (blen=%d avail=%zu)", blen, dlen - off);
            return;
        }
        if (mtk_decode_gps_measurement_106(dgram + off, (size_t)blen, meas_scratch) != 0) {
            rlog("mnl2hal MEAS(106) decode failed");
            return;
        }
        bs->rx_meas_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int newly_ready = !bs->sap_ready;
        if (newly_ready) runner_mark_sap_ready(bs, cfg, "mnl2hal_meas106", NULL, 0);
        if (bs->rx_meas_cnt == 1ULL || (bs->rx_meas_cnt % 60ULL) == 0ULL) {
            rlog("mnl2hal MEAS(106)#%llu count=%zu clk_flags=0x%x",
                 (unsigned long long)bs->rx_meas_cnt,
                 meas_scratch->measurementCount,
                 (unsigned)meas_scratch->gnssClock.fieldValidFlags);
        }
        if (bs->client_fd < 0) return;
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_MEASUREMENT,
                            meas_scratch, (uint32_t)sizeof(*meas_scratch)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        } else if (newly_ready) {
            bs->pending_sap_diag = 1u;
        }
        break;
    }
    case MTK_MNL2HAL_GNSS_MEASUREMENT: {
        int32_t blen = 0;
        if (!meas_scratch ||
            mtk_get_int(dgram, dlen, &off, &blen) != 0 ||
            blen != (int32_t)sizeof(MnlGnssDataWire) ||
            (size_t)blen > dlen - off) {
            rlog("mnl2hal MEAS(108) rejected (blen=%d avail=%zu)", blen, dlen - off);
            return;
        }
        if (mtk_decode_gnss_measurement_108(dgram + off, (size_t)blen, meas_scratch) != 0) {
            rlog("mnl2hal MEAS(108) decode failed");
            return;
        }
        bs->rx_meas_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int newly_ready = !bs->sap_ready;
        if (newly_ready) runner_mark_sap_ready(bs, cfg, "mnl2hal_meas108", NULL, 0);
        if (bs->rx_meas_cnt == 1ULL || (bs->rx_meas_cnt % 60ULL) == 0ULL) {
            rlog("mnl2hal MEAS(108)#%llu count=%zu clk_flags=0x%x",
                 (unsigned long long)bs->rx_meas_cnt,
                 meas_scratch->measurementCount,
                 (unsigned)meas_scratch->gnssClock.fieldValidFlags);
        }
        if (bs->client_fd < 0) return;
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_MEASUREMENT,
                            meas_scratch, (uint32_t)sizeof(*meas_scratch)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        } else if (newly_ready) {
            bs->pending_sap_diag = 1u;
        }
        break;
    }
    case MTK_MNL2HAL_GPS_CAPABILITIES: {
        uint32_t caps = 0;
        size_t copied = 0;
        if (mtk_get_binary(dgram, dlen, &off, &caps, sizeof(caps), &copied) == 0 && copied >= 4U) {
            rlog("mnl2hal CAPABILITIES=0x%x", caps);
        }
        break;
    }
    case MTK_MNL2HAL_MNLD_REBOOT: {
        bs->mnl2hal_1_reboot_cnt++;
        rlog("mnl2hal MNLD_REBOOT(1) detected cnt=%u (enabled=%d started=%d meas=%d)",
             bs->mnl2hal_1_reboot_cnt, bs->enabled, bs->started, bs->meas_enabled);
        sync_state_to_mnl(bs, cfg);
        /* R2-6: sync_state_to_mnl() already emits diag on success; emit once here only on failure. */
        if (bs->need_sync_to_mnl) {
            emit_sidecar_diag(bs);
        }
        break;
    }
    case MTK_MNL2HAL_REQUEST_UTC_TIME: {
        /* P0-B: OS4 gps.default.so @ 0xefac confirms case 301 is REQUEST_UTC_TIME.
         * NEVER call sync_state_to_mnl() here (that aborted acquisition in a loop!);
         * immediately reply with hal2mnl 105 (INJECT_TIME) anchored on CLOCK_BOOTTIME. */
        bs->mnl2hal_301_utc_req_cnt++;
        bs->last_mnl_alive_ms = monotonic_ms();
        int64_t now_utc = realtime_ms();
        if (!dijun_gnss_utc_time_is_valid(now_utc)) {
            rlog("mnl2hal REQUEST_UTC_TIME(301) cnt=%u -> skip invalid RTC utc_ms=%lld",
                 bs->mnl2hal_301_utc_req_cnt, (long long)now_utc);
            emit_sidecar_diag(bs);
            break;
        }
        DijunGnssWireAgpsTime itime;
        itime.time_ms        = now_utc;
        itime.time_ref_ms    = (int64_t)monotonic_ms();
        itime.uncertainty_ms = effective_time_uncertainty_ms(bs);
        itime.reserved       = 0u;
        int rc = send_hal2mnl_inject_time(cfg->hal2mnl_name, &itime);
        rlog("mnl2hal REQUEST_UTC_TIME(301) cnt=%u -> hal2mnl INJECT_TIME(105) unc=%d rc=%d",
             bs->mnl2hal_301_utc_req_cnt, itime.uncertainty_ms, rc);
        emit_sidecar_diag(bs);
        break;
    }
    default:
        break;
    }
}

/* F3: Default to Route B native musl proxy (1); only explicit "0" enables stock agnss_proxy. */
static int should_use_native_agnss_env(const char *env_val)
{
    if (env_val != NULL && strcmp(env_val, "0") == 0) {
        return 0;
    }
    return 1;
}

static int parse_env_int_clamped(const char *name, int min_v, int max_v, int fallback)
{
    const char *s = getenv(name);
    if (!s || !s[0]) return fallback;
    errno = 0;
    char *ep = NULL;
    long v = strtol(s, &ep, 10);
    if (errno != 0 || ep == s || *ep != '\0') return fallback;
    if (v < (long)min_v) return min_v;
    if (v > (long)max_v) return max_v;
    return (int)v;
}

static int parse_args(int argc, char **argv, RunnerCfg *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->sock_path           = RUNNER_DEFAULT_SOCK;
    cfg->gnssd_bin           = RUNNER_DEFAULT_GNSSD;
    cfg->agnss_bin           = RUNNER_DEFAULT_AGNSS;
    cfg->dev_dir             = RUNNER_DEFAULT_DEV_DIR;
    cfg->cfg_dir             = RUNNER_DEFAULT_CFG_DIR;
    cfg->data_dir            = RUNNER_DEFAULT_DATA_DIR;
    cfg->ctrl_sock_dir       = RUNNER_DEFAULT_CTRL_DIR;
    cfg->hal2mnl_name        = MTK_MNL_HAL2MNL_SOCK_DEFAULT;
    cfg->mnl2hal_name        = MTK_MNL_MNL2HAL_SOCK_DEFAULT;
    cfg->use_native_agnss    = should_use_native_agnss_env(getenv("DIJUN_GNSS_USE_NATIVE_AGNSS"));
    cfg->enable_agnss        = cfg->use_native_agnss ? 0 : 1;
    cfg->max_restarts        = RUNNER_MAX_RESTARTS_DEF;
    cfg->base_backoff_ms     = 1000;
    cfg->zombie_timeout_ms   = parse_env_int_clamped("DIJUN_GNSS_ZOMBIE_TIMEOUT_MS", 200, 120000,
                                                     RUNNER_ZOMBIE_TIMEOUT_DEF);
    cfg->zombie_cooldown_ms  = parse_env_int_clamped("DIJUN_GNSS_ZOMBIE_COOLDOWN_MS", 200, 300000,
                                                     RUNNER_ZOMBIE_COOLDOWN_DEF);
    cfg->zombie_window_ms    = parse_env_int_clamped("DIJUN_GNSS_ZOMBIE_WINDOW_MS", 500, 3600000,
                                                     RUNNER_ZOMBIE_WINDOW_DEF);
    cfg->zombie_max_restarts = parse_env_int_clamped("DIJUN_GNSS_ZOMBIE_MAX_RESTARTS", 1,
                                                     RUNNER_ZOMBIE_WIN_CAP, RUNNER_ZOMBIE_MAX_WIN_DEF);

    for (int i = 1; i < argc; ++i) {
        if ((strcmp(argv[i], "--socket") == 0 || strcmp(argv[i], "--sock") == 0) && i + 1 < argc) {
            cfg->sock_path = argv[++i];
        } else if (strcmp(argv[i], "--gnss-daemon") == 0 && i + 1 < argc) {
            cfg->gnssd_bin = argv[++i];
        } else if (strcmp(argv[i], "--agnss-proxy") == 0 && i + 1 < argc) {
            cfg->agnss_bin = argv[++i];
        } else if (strcmp(argv[i], "--dev-dir") == 0 && i + 1 < argc) {
            cfg->dev_dir = argv[++i];
        } else if (strcmp(argv[i], "--cfg-dir") == 0 && i + 1 < argc) {
            cfg->cfg_dir = argv[++i];
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            cfg->data_dir = argv[++i];
        } else if (strcmp(argv[i], "--ctrl-sock-dir") == 0 && i + 1 < argc) {
            cfg->ctrl_sock_dir = argv[++i];
        } else if (strcmp(argv[i], "--hal2mnl") == 0 && i + 1 < argc) {
            cfg->hal2mnl_name = argv[++i];
        } else if (strcmp(argv[i], "--mnl2hal") == 0 && i + 1 < argc) {
            cfg->mnl2hal_name = argv[++i];
        } else if (strcmp(argv[i], "--no-agnss") == 0) {
            cfg->enable_agnss = 0;
        } else if (strcmp(argv[i], "--no-spawn") == 0) {
            cfg->no_spawn = 1;
        } else if (strcmp(argv[i], "--ignore-dev-gate") == 0) {
            cfg->ignore_dev_gate = 1;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg->allow_self_uid = 1;
        } else if (strcmp(argv[i], "--offline-privacy") == 0) {
            cfg->offline_privacy_mode = 1;
        } else if (strcmp(argv[i], "--max-restarts") == 0 && i + 1 < argc) {
            cfg->max_restarts = atoi(argv[++i]);
            if (cfg->max_restarts < 1) cfg->max_restarts = 1;
            if (cfg->max_restarts > 64) cfg->max_restarts = 64;
        } else if (strcmp(argv[i], "--backoff-ms") == 0 && i + 1 < argc) {
            cfg->base_backoff_ms = atoi(argv[++i]);
            if (cfg->base_backoff_ms < 20) cfg->base_backoff_ms = 20;
            if (cfg->base_backoff_ms > 15000) cfg->base_backoff_ms = 15000;
        } else if (strcmp(argv[i], "--zombie-timeout-ms") == 0 && i + 1 < argc) {
            cfg->zombie_timeout_ms = atoi(argv[++i]);
            if (cfg->zombie_timeout_ms < 200) cfg->zombie_timeout_ms = 200;
            if (cfg->zombie_timeout_ms > 120000) cfg->zombie_timeout_ms = 120000;
        } else if (strcmp(argv[i], "--zombie-cooldown-ms") == 0 && i + 1 < argc) {
            cfg->zombie_cooldown_ms = atoi(argv[++i]);
            if (cfg->zombie_cooldown_ms < 200) cfg->zombie_cooldown_ms = 200;
            if (cfg->zombie_cooldown_ms > 300000) cfg->zombie_cooldown_ms = 300000;
        } else if (strcmp(argv[i], "--zombie-window-ms") == 0 && i + 1 < argc) {
            cfg->zombie_window_ms = atoi(argv[++i]);
            if (cfg->zombie_window_ms < 500) cfg->zombie_window_ms = 500;
            if (cfg->zombie_window_ms > 3600000) cfg->zombie_window_ms = 3600000;
        } else if (strcmp(argv[i], "--zombie-max-restarts") == 0 && i + 1 < argc) {
            cfg->zombie_max_restarts = atoi(argv[++i]);
            if (cfg->zombie_max_restarts < 1) cfg->zombie_max_restarts = 1;
            if (cfg->zombie_max_restarts > RUNNER_ZOMBIE_WIN_CAP) {
                cfg->zombie_max_restarts = RUNNER_ZOMBIE_WIN_CAP;
            }
        } else if (strcmp(argv[i], "--version") == 0) {
            cfg->show_version = 1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int merge_deadline_ms(int cur_timeout_ms, uint64_t now_ms, uint64_t deadline_ms)
{
    int rem_ms = 0;
    if (deadline_ms > now_ms) {
        uint64_t diff = deadline_ms - now_ms;
        rem_ms = (diff > (uint64_t)INT_MAX) ? INT_MAX : (int)diff;
    }
    if (cur_timeout_ms < 0 || rem_ms < cur_timeout_ms) {
        return rem_ms;
    }
    return cur_timeout_ms;
}

static void zombie_prune_window(BridgeState *bs, uint64_t now_ms, uint64_t window_ms)
{
    int keep = 0;
    for (int i = 0; i < bs->zombie_win_cnt; ++i) {
        uint64_t ts = bs->zombie_win_ts[i];
        if (ts != 0ULL && (now_ms < ts || (now_ms - ts) < window_ms)) {
            bs->zombie_win_ts[keep++] = ts;
        }
    }
    bs->zombie_win_cnt = keep;
    if (keep == 0) bs->zombie_cap_logged = 0;
}

static uint64_t zombie_liveness_ref_ms(const BridgeState *bs, const ManagedChild *gnssd)
{
    uint64_t ref = bs->last_start_cmd_ms;
    if (bs->last_mnl_alive_ms > ref) ref = bs->last_mnl_alive_ms;
    if (gnssd && gnssd->last_start_ms > ref) ref = gnssd->last_start_ms;
    return ref;
}

static int maybe_restart_zombie_gnssd(const RunnerCfg *cfg, BridgeState *bs,
                                      ManagedChild *gnssd, uint64_t now_ms)
{
    if (!cfg || !bs || !gnssd) return 0;
    if (cfg->no_spawn || !bs->started || bs->need_sync_to_mnl) return 0;
    if (gnssd->pid <= 0 || gnssd->restarts >= gnssd->max_restarts) return 0;

    uint64_t ref = zombie_liveness_ref_ms(bs, gnssd);
    uint64_t tmo = (uint64_t)((cfg->zombie_timeout_ms > 0) ? cfg->zombie_timeout_ms
                                                           : RUNNER_ZOMBIE_TIMEOUT_DEF);
    if (ref == 0ULL || now_ms < ref || (now_ms - ref) < tmo) return 0;

    uint64_t cd = (uint64_t)((cfg->zombie_cooldown_ms > 0) ? cfg->zombie_cooldown_ms
                                                            : RUNNER_ZOMBIE_COOLDOWN_DEF);
    if (bs->last_zombie_kill_ms != 0ULL && now_ms < bs->last_zombie_kill_ms + cd) return 0;

    uint64_t win = (uint64_t)((cfg->zombie_window_ms > 0) ? cfg->zombie_window_ms
                                                          : RUNNER_ZOMBIE_WINDOW_DEF);
    zombie_prune_window(bs, now_ms, win);
    if (bs->zombie_win_cnt >= cfg->zombie_max_restarts) {
        if (!bs->zombie_cap_logged) {
            bs->zombie_cap_logged = 1;
            rlog("WATCHDOG zombie_suppressed pid=%d silent_ms=%llu win=%d/%d win_ms=%llu",
                 (int)gnssd->pid, (unsigned long long)(now_ms - ref),
                 bs->zombie_win_cnt, cfg->zombie_max_restarts, (unsigned long long)win);
        }
        return 0;
    }

    bs->zombie_cap_logged = 0;
    uint64_t silent_ms = now_ms - ref;
    pid_t old_pid = gnssd->pid;
    uint64_t old_start_ms = gnssd->last_start_ms;
    stop_single_child(gnssd, 1000);
    if (now_ms >= old_start_ms && (now_ms - old_start_ms) >= 60000ULL) {
        gnssd->restarts = 1;
    } else {
        gnssd->restarts++;
    }
    gnssd->next_allowed_ms = now_ms + 250ULL;

    bs->gnss_zombie_restarts++;
    bs->last_zombie_kill_ms = now_ms;
    if (bs->zombie_win_cnt < RUNNER_ZOMBIE_WIN_CAP) {
        bs->zombie_win_ts[bs->zombie_win_cnt++] = now_ms;
    }
    bs->last_mnl_alive_ms = 0ULL;
    bs->last_start_cmd_ms = now_ms;
    bs->need_sync_to_mnl  = 1;

    rlog("WATCHDOG zombie_restart gnss_daemon pid=%d silent_ms=%llu total=%u win=%d/%d child_restarts=%d/%d",
         (int)old_pid, (unsigned long long)silent_ms, bs->gnss_zombie_restarts,
         bs->zombie_win_cnt, cfg->zombie_max_restarts, gnssd->restarts, gnssd->max_restarts);
    if (bs->sap_ready) {
        runner_write_sap_ready_marker(cfg->data_dir, bs);
    }
    emit_sidecar_diag(bs);
    return 1;
}

static int compute_runner_poll_timeout_ms(const RunnerCfg *cfg, const BridgeState *bs,
                                          const ManagedChild *gnssd, const ManagedChild *agnss,
                                          uint64_t now_ms)
{
    /* P1 (#10B): Default to -1 (0 Hz idle sleep); wake only for exact pending deadlines. */
    int timeout_ms = -1;
    if (bs->need_sync_to_mnl && (bs->enabled || bs->started)) {
        timeout_ms = merge_deadline_ms(timeout_ms, now_ms, bs->last_sync_try_ms + 250ULL);
    }
    if (!cfg->no_spawn && gnssd && gnssd->pid > 0 && !bs->sap_ready &&
        bs->sap_poll_tries < RUNNER_SAP_POLL_MAX_TRIES) {
        timeout_ms = merge_deadline_ms(timeout_ms, now_ms, bs->next_sap_poll_ms);
    }
    if (!cfg->no_spawn && bs->started && !bs->need_sync_to_mnl &&
        gnssd && gnssd->pid > 0 && gnssd->restarts < gnssd->max_restarts) {
        uint64_t ref = zombie_liveness_ref_ms(bs, gnssd);
        if (ref != 0ULL) {
            uint64_t tmo = (uint64_t)((cfg->zombie_timeout_ms > 0) ? cfg->zombie_timeout_ms
                                                                   : RUNNER_ZOMBIE_TIMEOUT_DEF);
            uint64_t cd  = (uint64_t)((cfg->zombie_cooldown_ms > 0) ? cfg->zombie_cooldown_ms
                                                                    : RUNNER_ZOMBIE_COOLDOWN_DEF);
            uint64_t win = (uint64_t)((cfg->zombie_window_ms > 0) ? cfg->zombie_window_ms
                                                                  : RUNNER_ZOMBIE_WINDOW_DEF);
            uint64_t due = ref + tmo;
            if (bs->last_zombie_kill_ms != 0ULL && (bs->last_zombie_kill_ms + cd) > due) {
                due = bs->last_zombie_kill_ms + cd;
            }
            int active_win = 0;
            uint64_t oldest = 0ULL;
            for (int i = 0; i < bs->zombie_win_cnt; ++i) {
                uint64_t ts = bs->zombie_win_ts[i];
                if (ts != 0ULL && (now_ms < ts || (now_ms - ts) < win)) {
                    active_win++;
                    if (oldest == 0ULL || ts < oldest) oldest = ts;
                }
            }
            if (active_win < cfg->zombie_max_restarts) {
                timeout_ms = merge_deadline_ms(timeout_ms, now_ms, due);
            } else if (oldest != 0ULL && (oldest + win) > due) {
                timeout_ms = merge_deadline_ms(timeout_ms, now_ms, oldest + win);
            } else if (oldest != 0ULL) {
                timeout_ms = merge_deadline_ms(timeout_ms, now_ms, due);
            }
        }
    }
    const ManagedChild *children[2] = { gnssd, agnss };
    for (size_t i = 0; i < 2u; ++i) {
        const ManagedChild *ch = children[i];
        if (!ch || cfg->no_spawn || !ch->bin_path || !*ch->bin_path) continue;
        if (ch->pid > 0 || ch->restarts >= ch->max_restarts || ch->missing_logged) continue;
        if (child_dev_gate_ready(cfg, ch)) {
            if (ch->next_allowed_ms > now_ms) {
                timeout_ms = merge_deadline_ms(timeout_ms, now_ms, ch->next_allowed_ms);
            } else {
                timeout_ms = 0;
            }
        } else if (bs->enabled || bs->started) {
            timeout_ms = merge_deadline_ms(timeout_ms, now_ms, now_ms + 5000ULL);
        }
    }
    return timeout_ms;
}

#ifndef DIJUN_GNSS_RUNNER_HOST_TEST
int main(int argc, char **argv)
#else
static int runner_main_entry(int argc, char **argv)
#endif
{
    RunnerCfg cfg;
    if (parse_args(argc, argv, &cfg) != 0) return 2;
    if (cfg.show_version) {
        printf("dijun_gnss_sidecar_runner %s\n", RUNNER_BUILD_ID);
        return 0;
    }

    snprintf(g_log_path, sizeof(g_log_path), "%s/gnss_sidecar_runner.log", cfg.data_dir);
    runner_remove_sap_ready_marker(cfg.data_dir);
    prepare_runtime_dirs_and_audit(&cfg);

    if (pipe2(g_sig_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        rlog("FATAL pipe2 failed errno=%d", errno);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGCHLD, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int mnl2hal_fd = bind_abstract_dgram(cfg.mnl2hal_name);
    if (mnl2hal_fd < 0) {
        rlog("FATAL bind abstract mnl2hal(%s) failed rc=%d", cfg.mnl2hal_name, mnl2hal_fd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        return 1;
    }

    int listen_fd = setup_stream_listener(cfg.sock_path);
    if (listen_fd < 0) {
        rlog("FATAL listen(%s) failed rc=%d", cfg.sock_path, listen_fd);
        close(mnl2hal_fd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        return 1;
    }

    uint8_t *dgram_buf  = (uint8_t *)malloc(MTK_MNL_MAX_DGRAM_BYTES);
    uint8_t *pay_buf    = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    MtkGnssSvInfoWire *sv_scratch = (MtkGnssSvInfoWire *)calloc(1, sizeof(MtkGnssSvInfoWire));
    size_t wire_sv_cap  = sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem);
    uint8_t *wire_sv_buf = (uint8_t *)malloc(wire_sv_cap);
    OhosGnssMeasurementInfo *meas_scratch =
        (OhosGnssMeasurementInfo *)calloc(1, sizeof(OhosGnssMeasurementInfo));
    if (!dgram_buf || !pay_buf || !sv_scratch || !wire_sv_buf || !meas_scratch) {
        rlog("FATAL malloc scratch buffers failed");
        free(dgram_buf); free(pay_buf); free(sv_scratch); free(wire_sv_buf); free(meas_scratch);
        close(listen_fd); (void)unlink(cfg.sock_path); close(mnl2hal_fd);
        close(g_sig_pipe[0]); close(g_sig_pipe[1]);
        return 1;
    }

    ManagedChild gnssd;
    memset(&gnssd, 0, sizeof(gnssd));
    gnssd.name         = "gnss_daemon";
    gnssd.bin_path     = cfg.gnssd_bin;
    gnssd.is_gnssd     = 1;
    gnssd.gate_dev_rel = "wwanD0GCCI0";
    gnssd.pid          = -1;
    gnssd.max_restarts = cfg.max_restarts;

    ManagedChild agnss;
    memset(&agnss, 0, sizeof(agnss));
    agnss.name         = "agnss_proxy";
    agnss.bin_path     = cfg.enable_agnss ? cfg.agnss_bin : NULL;
    agnss.is_gnssd     = 0;
    agnss.gate_dev_rel = "wwanD0AGNSS";
    agnss.pid          = -1;
    agnss.max_restarts = cfg.max_restarts;

    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd            = -1;
    bs.pay_buf              = pay_buf;
    bs.offline_privacy_mode = cfg.offline_privacy_mode ? 1 : 0;
    bs.net_handle           = 0ULL;
    bs.net_connected        = 1u;
    bs.net_available        = 1u;
    bs.net_caps             = (uint16_t)(MTK_NET_CAP_NOT_METERED | MTK_NET_CAP_NOT_ROAMING);
    bs.last_pos_mode        = bs.offline_privacy_mode ? MTK_GPS_POSITION_MODE_STANDALONE
                                                      : MTK_GPS_POSITION_MODE_MS_BASED;

    uint64_t now_ms = monotonic_ms();
    maybe_spawn_child(&cfg, &gnssd, now_ms, "gnss_daemon", NULL);
    maybe_spawn_child(&cfg, &agnss, now_ms, "agpsd2", "agpsd3");
    if (!cfg.no_spawn && gnssd.pid > 0) {
        char ver_buf[64];
        if (runner_probe_sap_version(ver_buf, sizeof(ver_buf))) {
            runner_mark_sap_ready(&bs, &cfg, "vendor_gps_version", ver_buf, 1);
        } else {
            bs.next_sap_poll_ms = now_ms + RUNNER_SAP_POLL_INTERVAL_MS;
        }
    }
    rlog("READY mnl2hal=@%s hal2mnl=@%s listen=%s gnssd_pid=%d agnss_pid=%d priv=%d sap_ready=%u z_tmo=%d z_cd=%d z_max=%d",
         cfg.mnl2hal_name, cfg.hal2mnl_name, cfg.sock_path, (int)gnssd.pid, (int)agnss.pid,
         bs.offline_privacy_mode, bs.sap_ready,
         cfg.zombie_timeout_ms, cfg.zombie_cooldown_ms, cfg.zombie_max_restarts);

    while (!g_stop) {
        now_ms = monotonic_ms();
        int poll_tmo = compute_runner_poll_timeout_ms(&cfg, &bs, &gnssd, &agnss, now_ms);

        struct pollfd pfds[4];
        nfds_t nfds = 3;
        pfds[0].fd = g_sig_pipe[0]; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = mnl2hal_fd;    pfds[1].events = POLLIN; pfds[1].revents = 0;
        pfds[2].fd = listen_fd;     pfds[2].events = POLLIN; pfds[2].revents = 0;
        if (bs.client_fd >= 0) {
            pfds[3].fd = bs.client_fd; pfds[3].events = POLLIN; pfds[3].revents = 0;
            nfds = 4;
        }

        int pr = poll(pfds, nfds, poll_tmo);
        if (pr < 0 && errno != EINTR) break;

        if (pr > 0 && (pfds[0].revents & POLLIN)) {
            char drain[64];
            while (read(g_sig_pipe[0], drain, sizeof(drain)) > 0) {}
            int gnssd_reaped = 0;
            reap_managed_children(&cfg, &gnssd, &agnss, &gnssd_reaped);
            if (gnssd_reaped && (bs.enabled || bs.started)) bs.need_sync_to_mnl = 1;
        }
        if (g_stop) break;

        if (pr > 0 && (pfds[1].revents & POLLIN)) {
            for (int k = 0; k < 32; ++k) {
                ssize_t dn = recv(mnl2hal_fd, dgram_buf, MTK_MNL_MAX_DGRAM_BYTES, MSG_DONTWAIT);
                if (dn <= 0) break;
                handle_mnl2hal_dgram(&bs, &cfg, dgram_buf, (size_t)dn, sv_scratch, wire_sv_buf,
                                     meas_scratch);
            }
            flush_pending_sap_diag(&bs);
        }

        if (pr > 0 && (pfds[2].revents & POLLIN)) {
            int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0) {
                if (check_peer_cred(cfd, cfg.allow_self_uid) == 0) {
                    if (bs.client_fd >= 0) {
                        close_client(&bs, cfg.hal2mnl_name);
                    }
                    bs.client_fd = cfd;
                    rlog("accepted gnss.v1 client fd=%d", cfd);
                    emit_sidecar_diag(&bs);
                } else {
                    close(cfd);
                }
            }
        }

        if (nfds == 4 && (pfds[3].revents & (POLLIN | POLLHUP | POLLERR))) {
            pump_client_rx(&bs, &cfg);
        }

        int gnssd_reaped2 = 0;
        reap_managed_children(&cfg, &gnssd, &agnss, &gnssd_reaped2);
        if (gnssd_reaped2 && (bs.enabled || bs.started)) bs.need_sync_to_mnl = 1;

        now_ms = monotonic_ms();
        if (!cfg.no_spawn && gnssd.pid > 0 && !bs.sap_ready &&
            bs.sap_poll_tries < RUNNER_SAP_POLL_MAX_TRIES &&
            now_ms >= bs.next_sap_poll_ms) {
            char ver_buf[64];
            bs.sap_poll_tries++;
            if (runner_probe_sap_version(ver_buf, sizeof(ver_buf))) {
                runner_mark_sap_ready(&bs, &cfg, "vendor_gps_version", ver_buf, 1);
            } else if (bs.sap_poll_tries < RUNNER_SAP_POLL_MAX_TRIES) {
                bs.next_sap_poll_ms = now_ms + RUNNER_SAP_POLL_INTERVAL_MS;
            } else {
                bs.next_sap_poll_ms = 0ULL;
            }
        }
        (void)maybe_restart_zombie_gnssd(&cfg, &bs, &gnssd, now_ms);
        pid_t prev_gnssd_pid = gnssd.pid;
        maybe_spawn_child(&cfg, &gnssd, now_ms, "gnss_daemon", NULL);
        if (prev_gnssd_pid <= 0 && gnssd.pid > 0) {
            if (bs.enabled || bs.started) {
                bs.need_sync_to_mnl = 1;
                bs.last_sync_try_ms = 0ULL;
            }
            if (!bs.sap_ready && !cfg.no_spawn) {
                bs.sap_poll_tries = 0U;
                bs.next_sap_poll_ms = now_ms + RUNNER_SAP_POLL_INTERVAL_MS;
            }
        }
        maybe_spawn_child(&cfg, &agnss, now_ms, "agpsd2", "agpsd3");
        if (bs.need_sync_to_mnl && (bs.enabled || bs.started) &&
            now_ms >= bs.last_sync_try_ms && (now_ms - bs.last_sync_try_ms) >= 250ULL) {
            bs.last_sync_try_ms = now_ms;
            sync_state_to_mnl(&bs, &cfg);
        }
    }

    rlog("shutting down (stats loc=%llu sv=%llu nmea=%llu status=%llu meas=%llu cmds=%llu)",
         (unsigned long long)bs.rx_loc_cnt, (unsigned long long)bs.rx_sv_cnt,
         (unsigned long long)bs.rx_nmea_cnt, (unsigned long long)bs.rx_status_cnt,
         (unsigned long long)bs.rx_meas_cnt, (unsigned long long)bs.tx_cmd_cnt);

    close_client(&bs, cfg.hal2mnl_name);
    stop_managed_children(&gnssd, &agnss);
    free(dgram_buf);
    free(pay_buf);
    free(sv_scratch);
    free(wire_sv_buf);
    free(meas_scratch);
    close(listen_fd);
    (void)unlink(cfg.sock_path);
    close(mnl2hal_fd);
    close(g_sig_pipe[0]);
    close(g_sig_pipe[1]);
    return 0;
}
