/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_diag.h - Bounded non-intrusive diagnostic logger for Fingerprint VDI
 * Strictly ZERO fchmod(), ZERO abort/assert/exit, ZERO PII/token plaintext.
 */
#ifndef DIJUN_FP_DIAG_H
#define DIJUN_FP_DIAG_H

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace dijun_fp_diag {
namespace {

static constexpr size_t kDiagCapBytes = 256u * 1024u;
static constexpr const char *kMirrorDiagPath = "/data/vendor/dijun/fp_vdi_diag.log";
static constexpr const char *kLegacyDiagPath = "/data/vendor/fingerprint_vdi_diag.log";

static inline uint64_t MonoMs()
{
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static inline const char *ResolveDiagPath()
{
#if defined(DIJUN_HOST_TEST_BUILD)
    const char *env = std::getenv("DIJUN_FP_DIAG_LOG");
    if (env != nullptr && env[0] != '\0') {
        return env;
    }
    return nullptr;
#else
    const char *env = std::getenv("DIJUN_FP_DIAG_LOG");
    if (env != nullptr && env[0] == '/') {
        return env;
    }
    return kMirrorDiagPath;
#endif
}

static inline const char *ResolveFallbackDiagPath(const char *primary)
{
#if defined(DIJUN_HOST_TEST_BUILD)
    const char *env = std::getenv("DIJUN_FP_DIAG_FALLBACK");
    if (env != nullptr && env[0] != '\0' && (primary == nullptr || std::strcmp(env, primary) != 0)) {
        return env;
    }
    return nullptr;
#else
    if (primary != nullptr && std::strcmp(primary, kMirrorDiagPath) == 0) {
        return kLegacyDiagPath;
    }
    return nullptr;
#endif
}

static inline int OpenRegularDiagFdLocked(const char *path, bool create_excl, struct stat *out_sb)
{
    if (path == nullptr || path[0] == '\0') {
        return -1;
    }
    int flags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK |
                (create_excl ? O_EXCL : 0);
    /* Strictly 0644 (world-readable for uid=2000 shell) via controlled umask(0022)
     * under g_diag_mu; ZERO fchmod()/chmod() calls. */
    mode_t old_um = umask(0022);
    int fd = open(path, flags, 0644);
    if (fd < 0 && create_excl && errno == EEXIST) {
        fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    }
    (void)umask(old_um);
    if (fd < 0) {
        return -1;
    }
    struct stat sb {};
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -1;
    }
    if (out_sb != nullptr) {
        *out_sb = sb;
    }
    return fd;
}

static inline void WriteAllFd(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            break;
        }
        off += static_cast<size_t>(n);
    }
}

static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_diag_banner_emitted = false;

static inline bool RotateRegularDiagFile(const char *path, const struct stat &opened_sb, int *io_fd)
{
    if (path == nullptr || io_fd == nullptr || *io_fd < 0) {
        return false;
    }
    char prev_path[320];
    int pn = std::snprintf(prev_path, sizeof(prev_path), "%s.prev", path);
    if (pn <= 0 || static_cast<size_t>(pn) >= sizeof(prev_path)) {
        return false;
    }
    struct stat cur_lst {};
    if (lstat(path, &cur_lst) != 0 || !S_ISREG(cur_lst.st_mode) ||
        cur_lst.st_dev != opened_sb.st_dev || cur_lst.st_ino != opened_sb.st_ino) {
        return false;
    }
    struct stat prev_lst {};
    if (lstat(prev_path, &prev_lst) == 0 && !S_ISREG(prev_lst.st_mode)) {
        return false;
    }
    close(*io_fd);
    *io_fd = -1;
    if (std::rename(path, prev_path) != 0) {
        return false;
    }
    struct stat new_sb {};
    int nfd = OpenRegularDiagFdLocked(path, true, &new_sb);
    if (nfd < 0) {
        return false;
    }
    *io_fd = nfd;
    return true;
}

static inline void Log(const char *role_tag, const char *fmt, ...)
{
    const char *path = ResolveDiagPath();
    if (path == nullptr || role_tag == nullptr || fmt == nullptr) {
        return;
    }

    char body[320];
    va_list ap;
    va_start(ap, fmt);
    int bn = std::vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (bn < 0) {
        body[0] = '\0';
    }

    uint64_t ms = MonoMs();
    long pid = static_cast<long>(getpid());
    unsigned uid = static_cast<unsigned>(getuid());

    char line[448];
    int ln = std::snprintf(line, sizeof(line),
                           "[%s] mono_ms=%llu pid=%ld uid=%u %s\n",
                           role_tag, static_cast<unsigned long long>(ms), pid, uid, body);
    size_t llen = 0u;
    if (ln > 0) {
        llen = static_cast<size_t>(ln);
        if (llen >= sizeof(line)) {
            llen = sizeof(line) - 1u;
        }
    }

    pthread_mutex_lock(&g_diag_mu);

    struct stat sb {};
    const char *active_path = path;
    int fd = OpenRegularDiagFdLocked(active_path, false, &sb);
    if (fd < 0) {
        const char *fb = ResolveFallbackDiagPath(path);
        if (fb != nullptr) {
            active_path = fb;
            fd = OpenRegularDiagFdLocked(active_path, false, &sb);
        }
    }
    if (fd < 0) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }

    size_t cur_size = (sb.st_size > 0) ? static_cast<size_t>(sb.st_size) : 0u;

    if (cur_size >= kDiagCapBytes || (cur_size > 0u && cur_size + llen > kDiagCapBytes)) {
        size_t prev_bytes = cur_size;
        if (!RotateRegularDiagFile(active_path, sb, &fd)) {
            if (fd >= 0) {
                close(fd);
            }
            pthread_mutex_unlock(&g_diag_mu);
            return;
        }
        cur_size = 0u;
        g_diag_banner_emitted = false;
        char rot_line[192];
        int rn = std::snprintf(rot_line, sizeof(rot_line),
                               "vdi-log role=%s mono_ms=%llu pid=%ld uid=%u rotated=1 prev_bytes=%zu\n",
                               role_tag, static_cast<unsigned long long>(ms), pid, uid, prev_bytes);
        if (rn > 0) {
            size_t rlen = static_cast<size_t>(rn);
            if (rlen >= sizeof(rot_line)) {
                rlen = sizeof(rot_line) - 1u;
            }
            WriteAllFd(fd, rot_line, rlen);
            cur_size += rlen;
        }
    }

    if (!g_diag_banner_emitted) {
        char hdr[224];
        int hn = std::snprintf(hdr, sizeof(hdr),
                               "vdi-build tag=%s mono_ms=%llu pid=%ld uid=%u existing_bytes=%zu capped=0\n",
                               role_tag, static_cast<unsigned long long>(ms), pid, uid, cur_size);
        if (hn > 0) {
            size_t hlen = static_cast<size_t>(hn);
            if (hlen >= sizeof(hdr)) {
                hlen = sizeof(hdr) - 1u;
            }
            WriteAllFd(fd, hdr, hlen);
            cur_size += hlen;
        }
        g_diag_banner_emitted = true;
    }

    if (llen > 0u && cur_size < kDiagCapBytes) {
        if (cur_size + llen > kDiagCapBytes) {
            llen = kDiagCapBytes - cur_size;
        }
        if (llen > 0u) {
            WriteAllFd(fd, line, llen);
        }
    }

    close(fd);
    pthread_mutex_unlock(&g_diag_mu);
}

} // namespace
} // namespace dijun_fp_diag

#endif /* DIJUN_FP_DIAG_H */
