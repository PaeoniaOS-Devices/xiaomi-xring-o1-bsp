/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_notrace_shim.c - Wave R3 (P1-12) zero-CIL LD_PRELOAD shim for
 * Stock OS4 Sidecar daemons (dijun_sidecar_sm / dijun_sidecar_cam).
 *
 * Root causes proven by R6 dmesg_post.txt + binary disassembly:
 *   1. system/lib64/libcutils.so:atrace_init_once (0x149a8) and
 *      vendor/lib64/libcutils.so:atrace_init_once (0xfd84) call __open_2() on
 *      "/sys/kernel/tracing/trace_marker" and fall back to
 *      "/sys/kernel/debug/tracing/trace_marker", emitting 12 debugfs/tracefs
 *      dir {search} AVCs across 3 restarts (6 cam + 6 sm).
 *   2. vendor/lib64/libmicamera_hal_core.so (0x6631e) opens
 *      "/proc/pressure/memory" with write access ("[Monitor][PSI]"), emitting
 *      3 proc_file (file) {write} AVCs across 3 restarts.
 *
 * Design invariants:
 *   - Pure C11, zero abort(), zero fchmod(), zero __thread, zero FD leak.
 *   - ZERO eager __attribute__((constructor)) race: lazily invokes
 *     atrace_set_tracing_enabled(false) once on first suppressed probe after
 *     libcutils.so is already mapped.
 *   - Full //, ., and .. canonicalization prevents traversal bypasses.
 *   - Intercepts open/open64/openat/openat64/__open_2/__openat_2, fopen/fopen64,
 *     access/faccessat, and stat/stat64/lstat/lstat64/fstatat/fstatat64.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_sidecar_notrace_shim.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static _Atomic uint64_t g_notrace_suppressed_count = 0;
static _Atomic int g_atrace_disable_attempted = 0;

/* Canonicalize path by collapsing redundant '/', '.', and '..' segments into dst.
 * Returns 0 on empty/null/overflow input (Fail-Safe: never match truncated paths). */
static size_t canonicalize_path(const char *src, char *dst, size_t cap)
{
    if (!src || src[0] == '\0' || !dst || cap < 2u) {
        if (dst && cap > 0u) dst[0] = '\0';
        return 0u;
    }
    const bool is_abs = (src[0] == '/');
    const char *segs[64];
    size_t seg_lens[64];
    size_t nsegs = 0u;

    const char *p = src;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - start);
        if (slen == 1u && start[0] == '.') {
            continue;
        }
        if (slen == 2u && start[0] == '.' && start[1] == '.') {
            if (nsegs > 0u &&
                !(seg_lens[nsegs - 1u] == 2u &&
                  segs[nsegs - 1u][0] == '.' &&
                  segs[nsegs - 1u][1] == '.')) {
                nsegs--;
            } else if (!is_abs) {
                if (nsegs >= 64u) {
                    dst[0] = '\0';
                    return 0u;
                }
                segs[nsegs] = start;
                seg_lens[nsegs] = slen;
                nsegs++;
            }
            continue;
        }
        if (nsegs >= 64u) {
            dst[0] = '\0';
            return 0u;
        }
        segs[nsegs] = start;
        seg_lens[nsegs] = slen;
        nsegs++;
    }

    size_t out = 0u;
    if (is_abs) {
        dst[out++] = '/';
    }
    for (size_t i = 0u; i < nsegs; i++) {
        if (i > 0u) {
            if (out + 1u >= cap) {
                dst[0] = '\0';
                return 0u;
            }
            dst[out++] = '/';
        }
        if (out + seg_lens[i] >= cap) {
            dst[0] = '\0';
            return 0u;
        }
        memcpy(dst + out, segs[i], seg_lens[i]);
        out += seg_lens[i];
    }
    if (out == 0u) {
        if (cap < 2u) {
            dst[0] = '\0';
            return 0u;
        }
        dst[out++] = '.';
    }
    dst[out] = '\0';
    return out;
}

static bool has_path_prefix(const char *norm, const char *prefix)
{
    size_t plen = strlen(prefix);
    if (strncmp(norm, prefix, plen) != 0) {
        return false;
    }
    return norm[plen] == '\0' || norm[plen] == '/';
}

bool dijun_notrace_should_suppress_path(const char *path, int flags)
{
    if (!path || path[0] != '/') {
        return false;
    }
    char norm[256];
    if (canonicalize_path(path, norm, sizeof(norm)) == 0u) {
        return false;
    }
    if (has_path_prefix(norm, "/sys/kernel/tracing") ||
        has_path_prefix(norm, "/sys/kernel/debug")) {
        return true;
    }
    if (strcmp(norm, "/proc/pressure/memory") == 0 &&
        (flags & O_ACCMODE) != O_RDONLY) {
        return true;
    }
    return false;
}

bool dijun_notrace_should_suppress_at(int dirfd, const char *path, int flags)
{
    (void)dirfd;
    if (!path || path[0] == '\0') {
        return false;
    }
    if (path[0] == '/') {
        return dijun_notrace_should_suppress_path(path, flags);
    }
    char norm[256];
    if (canonicalize_path(path, norm, sizeof(norm)) == 0u) {
        return false;
    }
    if (strcmp(norm, "trace_marker") == 0 ||
        has_path_prefix(norm, "tracing/trace_marker") ||
        has_path_prefix(norm, "debug/tracing")) {
        return true;
    }
    return false;
}

void dijun_notrace_try_disable_atrace_once(void)
{
    if (atomic_exchange_explicit(&g_atrace_disable_attempted, 1, memory_order_acq_rel) != 0) {
        return;
    }
    typedef void (*atrace_set_fn_t)(bool);
    void *sym = dlsym(RTLD_DEFAULT, "atrace_set_tracing_enabled");
    if (sym != NULL) {
        atrace_set_fn_t set_fn = NULL;
        memcpy(&set_fn, &sym, sizeof(set_fn));
        if (set_fn != NULL) {
            set_fn(false);
        }
    }
}

uint64_t dijun_notrace_get_suppressed_count(void)
{
    return atomic_load_explicit(&g_notrace_suppressed_count, memory_order_relaxed);
}

void dijun_notrace_reset_suppressed_count(void)
{
    atomic_store_explicit(&g_notrace_suppressed_count, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_atrace_disable_attempted, 0, memory_order_relaxed);
}

#ifndef DIJUN_NOTRACE_SHIM_NO_INTERPOSE

static void note_suppressed_probe(void)
{
    atomic_fetch_add_explicit(&g_notrace_suppressed_count, 1ULL, memory_order_relaxed);
    dijun_notrace_try_disable_atrace_once();
}

static int raw_openat_passthrough(int dirfd, const char *path, int flags, mode_t mode)
{
    return (int)syscall(SYS_openat, dirfd, path, flags, mode);
}

static bool flags_need_mode(int flags)
{
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        return true;
    }
#endif
    return (flags & O_CREAT) != 0;
}

static int fopen_mode_to_flags(const char *mode)
{
    if (!mode) return O_RDONLY;
    for (const char *p = mode; *p != '\0'; p++) {
        if (*p == 'w' || *p == 'a' || *p == '+') {
            return O_RDWR;
        }
    }
    return O_RDONLY;
}

static int access_mode_to_flags(int mode)
{
    return (mode & W_OK) ? O_WRONLY : O_RDONLY;
}

static void *resolve_next_sym(_Atomic uintptr_t *slot, const char *name)
{
    uintptr_t cached = atomic_load_explicit(slot, memory_order_acquire);
    if (cached != 0u) {
        return (void *)cached;
    }
    void *sym = dlsym(RTLD_NEXT, name);
    if (sym != NULL) {
        atomic_store_explicit(slot, (uintptr_t)sym, memory_order_release);
    }
    return sym;
}

int open(const char *path, int flags, ...)
{
    if (dijun_notrace_should_suppress_path(path, flags)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (flags_need_mode(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return raw_openat_passthrough(AT_FDCWD, path, flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...)
{
    if (dijun_notrace_should_suppress_at(dirfd, path, flags)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (flags_need_mode(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return raw_openat_passthrough(dirfd, path, flags, mode);
}

#if (defined(__GLIBC__) || defined(__ANDROID__)) && !defined(open64)
int open64(const char *path, int flags, ...)
{
    if (dijun_notrace_should_suppress_path(path, flags)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (flags_need_mode(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return raw_openat_passthrough(AT_FDCWD, path, flags, mode);
}
#endif

#if (defined(__GLIBC__) || defined(__ANDROID__)) && !defined(openat64)
int openat64(int dirfd, const char *path, int flags, ...)
{
    if (dijun_notrace_should_suppress_at(dirfd, path, flags)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (flags_need_mode(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return raw_openat_passthrough(dirfd, path, flags, mode);
}
#endif

/* Fortify symbols invoked directly by Android Bionic libcutils.so:atrace_init_once */
int __open_2(const char *path, int flags);
int __open_2(const char *path, int flags)
{
    if (dijun_notrace_should_suppress_path(path, flags)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    return raw_openat_passthrough(AT_FDCWD, path, flags, 0);
}

int __openat_2(int dirfd, const char *path, int flags);
int __openat_2(int dirfd, const char *path, int flags)
{
    if (dijun_notrace_should_suppress_at(dirfd, path, flags)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    return raw_openat_passthrough(dirfd, path, flags, 0);
}

FILE *fopen(const char *path, const char *mode)
{
    if (dijun_notrace_should_suppress_path(path, fopen_mode_to_flags(mode))) {
        note_suppressed_probe();
        errno = ENOENT;
        return NULL;
    }
    static _Atomic uintptr_t s_real_fopen = 0u;
    typedef FILE *(*fopen_fn_t)(const char *, const char *);
    void *sym = resolve_next_sym(&s_real_fopen, "fopen");
    if (!sym) {
        errno = ENOSYS;
        return NULL;
    }
    fopen_fn_t fn = NULL;
    memcpy(&fn, &sym, sizeof(fn));
    return fn(path, mode);
}

#if (defined(__GLIBC__) || defined(__ANDROID__)) && !defined(fopen64)
FILE *fopen64(const char *path, const char *mode)
{
    if (dijun_notrace_should_suppress_path(path, fopen_mode_to_flags(mode))) {
        note_suppressed_probe();
        errno = ENOENT;
        return NULL;
    }
    static _Atomic uintptr_t s_real_fopen64 = 0u;
    typedef FILE *(*fopen_fn_t)(const char *, const char *);
    void *sym = resolve_next_sym(&s_real_fopen64, "fopen64");
    if (!sym) {
        sym = dlsym(RTLD_NEXT, "fopen");
    }
    if (!sym) {
        errno = ENOSYS;
        return NULL;
    }
    fopen_fn_t fn = NULL;
    memcpy(&fn, &sym, sizeof(fn));
    return fn(path, mode);
}
#endif

int access(const char *path, int mode)
{
    if (dijun_notrace_should_suppress_path(path, access_mode_to_flags(mode))) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    return (int)syscall(SYS_faccessat, AT_FDCWD, path, mode);
}

int faccessat(int dirfd, const char *path, int mode, int flags)
{
    if (dijun_notrace_should_suppress_at(dirfd, path, access_mode_to_flags(mode))) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    if (flags == 0) {
        return (int)syscall(SYS_faccessat, dirfd, path, mode);
    }
#ifdef SYS_faccessat2
    long r = syscall(SYS_faccessat2, dirfd, path, mode, flags);
    if (r == 0 || errno != ENOSYS) {
        return (int)r;
    }
#endif
    static _Atomic uintptr_t s_real_faccessat = 0u;
    typedef int (*faccessat_fn_t)(int, const char *, int, int);
    void *sym = resolve_next_sym(&s_real_faccessat, "faccessat");
    if (!sym) {
        errno = ENOSYS;
        return -1;
    }
    faccessat_fn_t fn = NULL;
    memcpy(&fn, &sym, sizeof(fn));
    return fn(dirfd, path, mode, flags);
}

int stat(const char *path, struct stat *st)
{
    if (dijun_notrace_should_suppress_path(path, O_RDONLY)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    static _Atomic uintptr_t s_real_stat = 0u;
    typedef int (*stat_fn_t)(const char *, struct stat *);
    void *sym = resolve_next_sym(&s_real_stat, "stat");
    if (sym != NULL) {
        stat_fn_t fn = NULL;
        memcpy(&fn, &sym, sizeof(fn));
        return fn(path, st);
    }
#ifdef SYS_newfstatat
    return (int)syscall(SYS_newfstatat, AT_FDCWD, path, st, 0);
#else
    errno = ENOSYS;
    return -1;
#endif
}

int lstat(const char *path, struct stat *st)
{
    if (dijun_notrace_should_suppress_path(path, O_RDONLY)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    static _Atomic uintptr_t s_real_lstat = 0u;
    typedef int (*stat_fn_t)(const char *, struct stat *);
    void *sym = resolve_next_sym(&s_real_lstat, "lstat");
    if (sym != NULL) {
        stat_fn_t fn = NULL;
        memcpy(&fn, &sym, sizeof(fn));
        return fn(path, st);
    }
#ifdef SYS_newfstatat
    return (int)syscall(SYS_newfstatat, AT_FDCWD, path, st, AT_SYMLINK_NOFOLLOW);
#else
    errno = ENOSYS;
    return -1;
#endif
}

int fstatat(int dirfd, const char *path, struct stat *st, int flags)
{
    if (dijun_notrace_should_suppress_at(dirfd, path, O_RDONLY)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    static _Atomic uintptr_t s_real_fstatat = 0u;
    typedef int (*fstatat_fn_t)(int, const char *, struct stat *, int);
    void *sym = resolve_next_sym(&s_real_fstatat, "fstatat");
    if (sym != NULL) {
        fstatat_fn_t fn = NULL;
        memcpy(&fn, &sym, sizeof(fn));
        return fn(dirfd, path, st, flags);
    }
#ifdef SYS_newfstatat
    return (int)syscall(SYS_newfstatat, dirfd, path, st, flags);
#else
    errno = ENOSYS;
    return -1;
#endif
}

#if (defined(__GLIBC__) || defined(__ANDROID__)) && !defined(stat64)
int stat64(const char *path, struct stat64 *st)
{
    if (dijun_notrace_should_suppress_path(path, O_RDONLY)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    static _Atomic uintptr_t s_real_stat64 = 0u;
    typedef int (*stat64_fn_t)(const char *, struct stat64 *);
    void *sym = resolve_next_sym(&s_real_stat64, "stat64");
    if (sym != NULL) {
        stat64_fn_t fn = NULL;
        memcpy(&fn, &sym, sizeof(fn));
        return fn(path, st);
    }
#ifdef SYS_newfstatat
    return (int)syscall(SYS_newfstatat, AT_FDCWD, path, st, 0);
#else
    errno = ENOSYS;
    return -1;
#endif
}
#endif

#if (defined(__GLIBC__) || defined(__ANDROID__)) && !defined(fstatat64)
int fstatat64(int dirfd, const char *path, struct stat64 *st, int flags)
{
    if (dijun_notrace_should_suppress_at(dirfd, path, O_RDONLY)) {
        note_suppressed_probe();
        errno = ENOENT;
        return -1;
    }
    static _Atomic uintptr_t s_real_fstatat64 = 0u;
    typedef int (*fstatat64_fn_t)(int, const char *, struct stat64 *, int);
    void *sym = resolve_next_sym(&s_real_fstatat64, "fstatat64");
    if (sym != NULL) {
        fstatat64_fn_t fn = NULL;
        memcpy(&fn, &sym, sizeof(fn));
        return fn(dirfd, path, st, flags);
    }
#ifdef SYS_newfstatat
    return (int)syscall(SYS_newfstatat, dirfd, path, st, flags);
#else
    errno = ENOSYS;
    return -1;
#endif
}
#endif

#endif /* DIJUN_NOTRACE_SHIM_NO_INTERPOSE */
