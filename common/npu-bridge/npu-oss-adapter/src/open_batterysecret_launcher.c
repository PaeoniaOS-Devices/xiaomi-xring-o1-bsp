/* SPDX-License-Identifier: Apache-2.0 */
/*
 * open_batterysecret_launcher.c - Least-privilege fail-closed exec wrapper
 * for native /vendor/bin/open-batterysecret under u:r:dijun_pd_jeita_guard:s0.
 *
 * Guarantees:
 *   1. Zero resident overhead: validates invariants then execve()s directly
 *      into /vendor/bin/open-batterysecret (same PID, same SELinux domain).
 *   2. Stock sidecar /vendor/bin/batterysecret is permanently retired in
 *      dijun_sidecar_init; OHOS init stops the peer service before starting
 *      native or strict mode (zero dual-daemon collision).
 *   3. Keyfile policy (no key ever bundled in repo):
 *      - Resolution order:
 *          1) <state-dir>/local.keys (controlled runtime override)
 *          2) /vendor/etc/dijun/batterysecret.keys (read-only vendor seed,
 *             overridable via --vendor-key-file PATH for isolated host tests)
 *        Both paths enforce identical security checks: no ".." / "." / empty
 *        segments, parent-directory traversal with O_DIRECTORY|O_NOFOLLOW,
 *        openat(..., O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC), S_ISREG,
 *        st_uid == expected_key_uid(), 1 <= st_size <= 32 KiB
 *        (obs_sysfs.c:36), and (st_mode & 0022) == 0.
 *      - Fail-Safe behavior:
 *          * valid local.keys -> --strict-mi-key --key-file <local.keys>
 *            (log: key_file=1 key_src=local auth=strict-mi-key).
 *          * local.keys present but unsafe/invalid -> NEVER silently skip to
 *            vendor key; emit explicit security warning to log and reject.
 *            native mode runs --probe-zero-key (key_file=0 key_src=none
 *            auth=probe-zero-key); strict mode Fail-Closed exit 1.
 *          * local.keys ENOENT and valid vendor key -> --strict-mi-key
 *            --key-file <vendor-key-file>
 *            (log: key_file=1 key_src=vendor_etc auth=strict-mi-key).
 *          * local.keys ENOENT and vendor key present but unsafe/invalid ->
 *            emit explicit security warning to log and reject (native mode
 *            runs --probe-zero-key; strict mode Fail-Closed exit 1).
 *          * both ENOENT (public CLEAN build) -> native runs --probe-zero-key
 *            (key_file=0 key_src=none auth=probe-zero-key); strict exits 1.
 *   4. Native 0644 bounded log & stats output under umask(0022) (zero chmod).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define OBS_DEFAULT_BIN         "/vendor/bin/open-batterysecret"
#define OBS_DEFAULT_STATE_DIR   "/data/vendor/dijun/uf_gray/open_batterysecret"
#define OBS_DEFAULT_VENDOR_KEY  "/vendor/etc/dijun/batterysecret.keys"
#define OBS_KEYS_NAME           "local.keys"
#define OBS_STATS_NAME          "open_batterysecret.stats"
#define OBS_LOCK_NAME           "open_batterysecret.lock"
#define OBS_LOG_NAME            "open_batterysecret.log"
#define OBS_LOG_MAX_BYTES       (256u * 1024u)
#define OBS_KEYFILE_MAX_BYTES   (32u * 1024u)
#define OBS_DEFAULT_LOCK_WAIT_MS 3000u
#define OBS_MAX_LOCK_WAIT_MS     10000u
#define OBS_LOCK_POLL_MS         20u

static uid_t expected_key_uid(void)
{
#ifdef OBS_LAUNCHER_HOST_TEST
    const char *env_u = getenv("OBS_TEST_EXPECT_KEY_UID");
    if (env_u && env_u[0] != '\0') {
        char *end = NULL;
        errno = 0;
        long v = strtol(env_u, &end, 10);
        if (errno == 0 && end && *end == '\0' && v >= 0) {
            return (uid_t)v;
        }
    }
#endif
    return (uid_t)0;
}

static bool has_unsafe_path(const char *p)
{
    if (!p || p[0] == '\0') {
        return true;
    }
    if (strlen(p) >= 384u) {
        return true;
    }
    if (strchr(p, '\n') != NULL || strchr(p, '\r') != NULL) {
        return true;
    }
    const char *s = p;
    while (*s != '\0') {
        if (s[0] == '.' && s[1] == '.' &&
            (s == p || s[-1] == '/') &&
            (s[2] == '\0' || s[2] == '/')) {
            return true;
        }
        s++;
    }
    return false;
}

static bool is_safe_abs_key_path(const char *p)
{
    if (has_unsafe_path(p)) {
        return false;
    }
    size_t n = strlen(p);
    if (n < 2u || p[0] != '/' || p[n - 1u] == '/') {
        return false;
    }
    const char *s = p + 1u;
    while (*s != '\0') {
        if (*s == '/') {
            return false; /* reject '//' empty segments */
        }
        const char *slash = strchr(s, '/');
        size_t len = slash ? (size_t)(slash - s) : strlen(s);
        if (len == 0u || len >= 256u) {
            return false;
        }
        if ((len == 1u && s[0] == '.') || (len == 2u && s[0] == '.' && s[1] == '.')) {
            return false;
        }
        if (!slash) {
            break;
        }
        s = slash + 1u;
    }
    return true;
}

static bool is_valid_mode(const char *m)
{
    return (m != NULL) && (strcmp(m, "native") == 0 || strcmp(m, "strict") == 0);
}

/*
 * Returns:
 *   1 = valid regular keyfile
 *   0 = absent (ENOENT)
 *  -1 = fstat/path validation error
 *  -2 = not a regular file (FIFO/dir/device/etc.)
 *  -3 = owner uid != expected_key_uid()
 *  -4 = file size == 0 or > OBS_KEYFILE_MAX_BYTES
 *  -5 = group/other write bits set ((st_mode & 0022) != 0)
 *  -6 = openat error other than ENOENT (e.g. ELOOP/ENOTDIR/EACCES)
 */
static int probe_keyfile_at(int dirfd, const char *name, int *out_errno)
{
    if (out_errno) {
        *out_errno = 0;
    }
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (out_errno) {
            *out_errno = e;
        }
        return (e == ENOENT) ? 0 : -6;
    }
    struct stat st;
    int rc = -1;
    if (fstat(fd, &st) != 0) {
        if (out_errno) {
            *out_errno = errno;
        }
        rc = -1;
    } else if (!S_ISREG(st.st_mode)) {
        rc = -2;
    } else if (st.st_uid != expected_key_uid()) {
        rc = -3;
    } else if (st.st_size <= 0 || (uint64_t)st.st_size > OBS_KEYFILE_MAX_BYTES) {
        rc = -4;
    } else if ((st.st_mode & 0022) != 0) {
        rc = -5;
    } else {
        rc = 1;
    }
    close(fd);
    return rc;
}

static int probe_keyfile_abs_nofollow(const char *abs_path, int *out_errno)
{
    if (out_errno) {
        *out_errno = 0;
    }
    if (!is_safe_abs_key_path(abs_path)) {
        if (out_errno) {
            *out_errno = EINVAL;
        }
        return -1;
    }
    int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        if (out_errno) {
            *out_errno = errno;
        }
        return -6;
    }
    const char *p = abs_path + 1u;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        if (!slash) {
            break;
        }
        size_t len = (size_t)(slash - p);
        if (len == 0u || len >= 256u) {
            close(dirfd);
            if (out_errno) {
                *out_errno = EINVAL;
            }
            return -1;
        }
        char comp[256];
        memcpy(comp, p, len);
        comp[len] = '\0';
        int next_fd = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved_errno = errno;
        close(dirfd);
        if (next_fd < 0) {
            if (out_errno) {
                *out_errno = saved_errno;
            }
            return (saved_errno == ENOENT) ? 0 : -6;
        }
        dirfd = next_fd;
        p = slash + 1u;
    }
    int rc = probe_keyfile_at(dirfd, p, out_errno);
    close(dirfd);
    return rc;
}

static bool join_path(char *out, size_t cap, const char *dir, const char *base)
{
    int n = snprintf(out, cap, "%s/%s", dir, base);
    return (n > 0 && (size_t)n < cap);
}

static int open_log_0644_bounded(int state_dirfd, const char *name)
{
    int fd = openat(state_dirfd, name,
                    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EPERM;
    }
    if (st.st_size >= (off_t)OBS_LOG_MAX_BYTES) {
        close(fd);
        fd = openat(state_dirfd, name,
                    O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd < 0) {
            return -errno;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return -EPERM;
        }
    }
    return fd;
}

static bool parse_u32_range(const char *s, unsigned min_v, unsigned max_v, unsigned *out)
{
    if (!s || s[0] == '\0' || !out) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || s[0] == '-') {
        return false;
    }
    if (v < (unsigned long)min_v || v > (unsigned long)max_v) {
        return false;
    }
    *out = (unsigned)v;
    return true;
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int wait_for_lock_release(int state_dirfd, const char *lock_name, unsigned max_wait_ms)
{
    int lfd = openat(state_dirfd, lock_name,
                     O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    if (lfd < 0) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_open_lock errno=%d\n", errno);
        return -1;
    }
    struct stat st;
    if (fstat(lfd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_unsafe_lock_file\n");
        close(lfd);
        return -1;
    }
    uint64_t start_ms = monotonic_ms();
    for (;;) {
        if (flock(lfd, LOCK_EX | LOCK_NB) == 0) {
            close(lfd);
            return 0;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_flock_error errno=%d\n", errno);
            close(lfd);
            return -1;
        }
        uint64_t elapsed = monotonic_ms() - start_ms;
        if (elapsed >= (uint64_t)max_wait_ms) {
            fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_lock_wait_timeout wait_ms=%u\n",
                    max_wait_ms);
            close(lfd);
            return -1;
        }
        uint64_t remain = (uint64_t)max_wait_ms - elapsed;
        uint64_t nap_ms = (remain < (uint64_t)OBS_LOCK_POLL_MS) ? remain : (uint64_t)OBS_LOCK_POLL_MS;
        struct timespec req = {
            .tv_sec = (time_t)(nap_ms / 1000u),
            .tv_nsec = (long)((nap_ms % 1000u) * 1000000u),
        };
        (void)nanosleep(&req, NULL);
    }
}

int main(int argc, char **argv, char **envp)
{
    umask(0022);

    const char *mode = "native";
    const char *bin_path = OBS_DEFAULT_BIN;
    const char *state_dir = OBS_DEFAULT_STATE_DIR;
    const char *vendor_key_path = OBS_DEFAULT_VENDOR_KEY;
    unsigned lock_wait_ms = OBS_DEFAULT_LOCK_WAIT_MS;
    bool dry_run = false;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (strcmp(a, "--bin") == 0 && i + 1 < argc) {
            bin_path = argv[++i];
        } else if (strcmp(a, "--state-dir") == 0 && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (strcmp(a, "--vendor-key-file") == 0 && i + 1 < argc) {
            vendor_key_path = argv[++i];
        } else if (strcmp(a, "--lock-wait-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_range(argv[++i], 0u, OBS_MAX_LOCK_WAIT_MS, &lock_wait_ms)) {
                fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_invalid_lock_wait_ms\n");
                return 2;
            }
        } else if (strcmp(a, "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            fprintf(stdout,
                    "Usage: %s [--mode native|strict] [--bin PATH] [--state-dir DIR] [--vendor-key-file PATH] [--lock-wait-ms 0..10000] [--dry-run]\n",
                    (argc > 0 && argv[0]) ? argv[0] : "open_batterysecret_launcher");
            return 0;
        } else {
            fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_unknown_arg arg=%s\n", a);
            return 2;
        }
    }

    if (!is_valid_mode(mode)) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_invalid_mode\n");
        return 2;
    }
    if (has_unsafe_path(bin_path) || has_unsafe_path(state_dir) ||
        !is_safe_abs_key_path(vendor_key_path)) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_unsafe_path\n");
        return 2;
    }

    int state_dirfd = open(state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (state_dirfd < 0) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_open_state_dir errno=%d\n", errno);
        return 1;
    }

    char stats_path[512];
    char lock_path[512];
    char keys_path[512];
    if (!join_path(stats_path, sizeof(stats_path), state_dir, OBS_STATS_NAME) ||
        !join_path(lock_path, sizeof(lock_path), state_dir, OBS_LOCK_NAME) ||
        !join_path(keys_path, sizeof(keys_path), state_dir, OBS_KEYS_NAME)) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_path_too_long\n");
        close(state_dirfd);
        return 1;
    }

    if (!dry_run) {
        int logfd = open_log_0644_bounded(state_dirfd, OBS_LOG_NAME);
        if (logfd >= 0) {
            (void)dup2(logfd, STDERR_FILENO);
            if (logfd != STDERR_FILENO) {
                close(logfd);
            }
        }
    }

    int local_errno = 0;
    int vendor_errno = 0;
    int local_state = probe_keyfile_at(state_dirfd, OBS_KEYS_NAME, &local_errno);
    int vendor_state = 0;
    bool is_strict = (strcmp(mode, "strict") == 0);
    bool use_keyed = false;
    const char *key_src = "none";
    const char *selected_key_path = NULL;

    if (local_state == 1) {
        use_keyed = true;
        key_src = "local";
        selected_key_path = keys_path;
    } else if (local_state < 0) {
        /* Fail-Safe: never silently bypass an unsafe/corrupt local override to load vendor seed. */
        fprintf(stderr,
                "OPEN_BATTERYSECRET_GUARD=warn_rejected_unsafe_local_keys key_state=%d errno=%d skipped_vendor_fallback=1\n",
                local_state, local_errno);
        if (is_strict) {
            fprintf(stderr,
                    "OPEN_BATTERYSECRET_GUARD=abort_missing_or_unsafe_keys key_src=local local_state=%d errno=%d\n",
                    local_state, local_errno);
            close(state_dirfd);
            return 1;
        }
    } else {
        vendor_state = probe_keyfile_abs_nofollow(vendor_key_path, &vendor_errno);
        if (vendor_state == 1) {
            use_keyed = true;
            key_src = "vendor_etc";
            selected_key_path = vendor_key_path;
        } else if (vendor_state < 0) {
            fprintf(stderr,
                    "OPEN_BATTERYSECRET_GUARD=warn_rejected_unsafe_vendor_keys key_state=%d errno=%d\n",
                    vendor_state, vendor_errno);
            if (is_strict) {
                fprintf(stderr,
                        "OPEN_BATTERYSECRET_GUARD=abort_missing_or_unsafe_keys key_src=vendor_etc local_state=0 vendor_state=%d errno=%d\n",
                        vendor_state, vendor_errno);
                close(state_dirfd);
                return 1;
            }
        } else if (is_strict) {
            fprintf(stderr,
                    "OPEN_BATTERYSECRET_GUARD=abort_missing_or_unsafe_keys key_src=none local_state=0 vendor_state=0 errno=0\n");
            close(state_dirfd);
            return 1;
        }
    }

    char *exec_argv[16];
    size_t ac = 0u;
    exec_argv[ac++] = (char *)bin_path;
    exec_argv[ac++] = "--fg-mode";
    exec_argv[ac++] = "auto";
    exec_argv[ac++] = "--verbose";
    exec_argv[ac++] = "--stats-file";
    exec_argv[ac++] = stats_path;
    exec_argv[ac++] = "--lock-file";
    exec_argv[ac++] = lock_path;
    if (use_keyed) {
        exec_argv[ac++] = "--strict-mi-key";
        exec_argv[ac++] = "--key-file";
        exec_argv[ac++] = (char *)selected_key_path;
    } else {
        exec_argv[ac++] = "--probe-zero-key";
    }
    exec_argv[ac] = NULL;

    if (dry_run) {
        fprintf(stdout, "OPEN_BATTERYSECRET_DRY_RUN=OK mode=%s key_file=%d key_src=%s auth=%s\n",
                mode, use_keyed ? 1 : 0, key_src, use_keyed ? "strict-mi-key" : "probe-zero-key");
        for (size_t i = 0u; i < ac; ++i) {
            fprintf(stdout, "ARGV[%zu]=%s\n", i, exec_argv[i]);
        }
        close(state_dirfd);
        return 0;
    }

    struct stat bst;
    if (lstat(bin_path, &bst) != 0 || !S_ISREG(bst.st_mode) || access(bin_path, X_OK) != 0) {
        fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_unsafe_or_missing_bin bin=%s\n", bin_path);
        close(state_dirfd);
        return 1;
    }

    if (wait_for_lock_release(state_dirfd, OBS_LOCK_NAME, lock_wait_ms) != 0) {
        close(state_dirfd);
        return 1;
    }
    close(state_dirfd);

    fprintf(stderr, "OPEN_BATTERYSECRET_LAUNCH=exec mode=%s key_file=%d key_src=%s auth=%s\n",
            mode, use_keyed ? 1 : 0, key_src, use_keyed ? "strict-mi-key" : "probe-zero-key");
    execve(bin_path, exec_argv, envp);
    fprintf(stderr, "OPEN_BATTERYSECRET_GUARD=abort_execve_failed errno=%d\n", errno);
    return 127;
}
