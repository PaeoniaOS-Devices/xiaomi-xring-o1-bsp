/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef DIJUN_HOST_TEST
#include <dlfcn.h>
#endif

#ifndef DIJUN_BUF_VDI_BUILD_TAG
#define DIJUN_BUF_VDI_BUILD_TAG "w44-dpu-d1p-impl-20261127"
#endif

#ifndef DIJUN_BUF_LOG_PRIMARY
#ifdef DIJUN_HOST_TEST
#define DIJUN_BUF_LOG_PRIMARY "./tmp/dijun-buffer-vdi-host-test.log"
#else
#define DIJUN_BUF_LOG_PRIMARY "/data/vendor/display/buffer_vdi_s2_diag.log"
#endif
#endif

#ifndef DIJUN_BUF_LOG_FALLBACK
#ifdef DIJUN_HOST_TEST
#define DIJUN_BUF_LOG_FALLBACK "./tmp/dijun-buffer-vdi-host-test-fallback.log"
#else
#define DIJUN_BUF_LOG_FALLBACK "/data/local/tmp/buffer_vdi_s2_diag.log"
#endif
#endif

#ifndef DIJUN_BUF_LOG_CAP_BYTES
#define DIJUN_BUF_LOG_CAP_BYTES (256ULL * 1024ULL)
#endif

#ifndef DIJUN_BUF_LOG_MARKER_RESERVE
#define DIJUN_BUF_LOG_MARKER_RESERVE 128ULL
#endif

namespace dijun_buf_log {

inline int &LogFd()
{
    static int fd = -1;
    return fd;
}

inline int &KmsgFd()
{
    static int fd = -1;
    return fd;
}

inline bool &LogTried()
{
    static bool tried = false;
    return tried;
}

inline bool &KmsgTried()
{
    static bool tried = false;
    return tried;
}

inline bool &LogCapped()
{
    static bool capped = false;
    return capped;
}

inline unsigned long long &LogBytes()
{
    static unsigned long long bytes = 0;
    return bytes;
}

inline bool &ChannelBannerPending()
{
    static bool pending = false;
    return pending;
}

inline char *ChannelBannerText()
{
    static char text[512]{};
    return text;
}

inline std::atomic<uint64_t> &FallbackCount()
{
    static std::atomic<uint64_t> count{0};
    return count;
}

inline std::atomic<bool> &IdentityEmitted()
{
    static std::atomic<bool> emitted{false};
    return emitted;
}

inline std::atomic_flag &LogSpinLock()
{
    static std::atomic_flag lock = ATOMIC_FLAG_INIT;
    return lock;
}

inline void LockLog()
{
    while (LogSpinLock().test_and_set(std::memory_order_acquire)) {
        sched_yield();
    }
}

inline void UnlockLog()
{
    LogSpinLock().clear(std::memory_order_release);
}

inline long long NowMs()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<long long>(ts.tv_sec) * 1000LL +
           static_cast<long long>(ts.tv_nsec) / 1000000LL;
}

inline unsigned long long EffectiveCapBytes()
{
#ifdef DIJUN_HOST_TEST
    const char *env = getenv("DIJUN_BUF_TEST_LOG_CAP_BYTES");
    if (env && env[0] != '\0') {
        char *end = nullptr;
        unsigned long long v = strtoull(env, &end, 10);
        if (end && *end == '\0' && v > DIJUN_BUF_LOG_MARKER_RESERVE) {
            return v;
        }
    }
#endif
    return static_cast<unsigned long long>(DIJUN_BUF_LOG_CAP_BYTES);
}

inline const char *SelectPrimaryPath()
{
#ifdef DIJUN_HOST_TEST
    const char *env = getenv("DIJUN_BUF_TEST_LOG_PRIMARY");
    if (env && env[0] != '\0') {
        return env;
    }
#endif
    return DIJUN_BUF_LOG_PRIMARY;
}

inline const char *SelectFallbackPath()
{
#ifdef DIJUN_HOST_TEST
    const char *env = getenv("DIJUN_BUF_TEST_LOG_FALLBACK");
    if (env && env[0] != '\0') {
        return env;
    }
#endif
    return DIJUN_BUF_LOG_FALLBACK;
}

inline int EnsureKmsgFdLocked()
{
#ifndef DIJUN_HOST_TEST
    if (!KmsgTried()) {
        KmsgTried() = true;
        KmsgFd() = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    }
    return KmsgFd();
#else
    (void)KmsgTried();
    (void)KmsgFd();
    return -1;
#endif
}

inline void WriteKmsgAndStderr(const char *line, int kmsgFd)
{
    if (!line) {
        return;
    }
#ifndef DIJUN_HOST_TEST
    if (kmsgFd >= 0) {
        char kbuf[512];
        int kn = snprintf(kbuf, sizeof(kbuf), "dijun buffer-vdi: %s\n", line);
        if (kn > 0) {
            size_t len = static_cast<size_t>(kn < static_cast<int>(sizeof(kbuf))
                                                 ? kn
                                                 : static_cast<int>(sizeof(kbuf)) - 1);
            ssize_t unused = write(kmsgFd, kbuf, len);
            (void)unused;
        }
    }
#else
    (void)kmsgFd;
#endif
    fprintf(stderr, "dijun buffer-vdi: %s\n", line);
}

inline int OpenLogPath(const char *path, int &errOut, unsigned long long &existingBytes)
{
    existingBytes = 0;
    if (!path || path[0] == '\0') {
        errOut = EINVAL;
        return -1;
    }
    // Seccomp-safe open: never alter file permissions or ownership via syscalls
    // (blocked by restricted media_service uid=1013 sandbox, triggers SIGSYS).
    // Open without O_CREAT first so non-owners appending in sticky dirs do not hit
    // protected_regular EACCES; create with mode 0666 (subject to process umask) on ENOENT,
    // and silently degrade to kmsg/stderr if DAC/SELinux denies access.
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) {
        fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    }
    if (fd < 0) {
        errOut = errno;
        return -1;
    }
    struct stat st {};
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        existingBytes = static_cast<unsigned long long>(st.st_size);
    }
    return fd;
}

inline unsigned long long QueryFileSizeLocked(int fd)
{
    struct stat st {};
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
        unsigned long long sz = static_cast<unsigned long long>(st.st_size);
        if (sz > LogBytes()) {
            LogBytes() = sz;
        }
        return sz;
    }
    return LogBytes();
}

inline void AppendFileLineLocked(const char *payload)
{
    int fd = LogFd();
    if (fd < 0 || LogCapped() || !payload) {
        return;
    }
    char record[768];
    int n = snprintf(record, sizeof(record),
                     "dijun buffer-vdi: mono_ms=%lld pid=%d uid=%d %s\n",
                     NowMs(), static_cast<int>(getpid()), static_cast<int>(getuid()),
                     payload);
    if (n <= 0) {
        return;
    }
    if (n >= static_cast<int>(sizeof(record))) {
        n = static_cast<int>(sizeof(record)) - 1;
        record[n] = '\n';
    }
    const unsigned long long capBytes = EffectiveCapBytes();
    const unsigned long long curSize = QueryFileSizeLocked(fd);
    if (curSize + static_cast<unsigned long long>(n) + DIJUN_BUF_LOG_MARKER_RESERVE > capBytes) {
        if (curSize + DIJUN_BUF_LOG_MARKER_RESERVE <= capBytes) {
            char marker[256];
            int m = snprintf(marker, sizeof(marker),
                             "dijun buffer-vdi: mono_ms=%lld pid=%d uid=%d capped=1 cap=%llu written=%llu\n",
                             NowMs(), static_cast<int>(getpid()), static_cast<int>(getuid()),
                             capBytes, curSize);
            if (m > 0) {
                size_t mlen = static_cast<size_t>(m < static_cast<int>(sizeof(marker))
                                                      ? m
                                                      : static_cast<int>(sizeof(marker)) - 1);
                ssize_t w = write(fd, marker, mlen);
                if (w > 0) {
                    LogBytes() = curSize + static_cast<unsigned long long>(w);
                }
            }
        }
        LogCapped() = true;
        return;
    }
    ssize_t w = write(fd, record, static_cast<size_t>(n));
    if (w > 0) {
        LogBytes() = curSize + static_cast<unsigned long long>(w);
    }
}

inline void EnsureFileLogLocked(int kmsgFd)
{
    if (LogTried()) {
        return;
    }
    LogTried() = true;

    const char *primaryPath = SelectPrimaryPath();
    const char *fallbackPath = SelectFallbackPath();

    int primaryErr = 0;
    int fallbackErr = 0;
    unsigned long long existingBytes = 0;
    bool isFallback = false;
    const char *chosenPath = primaryPath;

    int fd = OpenLogPath(primaryPath, primaryErr, existingBytes);
    if (fd < 0) {
#ifndef DIJUN_HOST_TEST
        /* Service domains (e.g. face_auth_host uid=1114) MUST NOT probe /data/local/tmp
         * (triggers data_local dir search AVC under SELinux Enforcing=1). Only allow
         * fallback probing for root(0) or shell(2000) diagnostic sessions. */
        const uid_t euid = geteuid();
        if (euid == 0U || euid == 2000U) {
            fd = OpenLogPath(fallbackPath, fallbackErr, existingBytes);
        } else {
            fallbackErr = EACCES;
        }
#else
        fd = OpenLogPath(fallbackPath, fallbackErr, existingBytes);
#endif
        if (fd >= 0) {
            isFallback = true;
            chosenPath = fallbackPath;
        }
    }
    if (fd < 0) {
        char note[512];
        snprintf(note, sizeof(note),
                 "file-channel unavailable primary=%s errno=%d fallback=%s errno=%d note=keep-kmsg-stderr",
                 primaryPath, primaryErr, fallbackPath, fallbackErr);
        WriteKmsgAndStderr(note, kmsgFd);
        return;
    }

    LogFd() = fd;
    LogBytes() = existingBytes;
    const unsigned long long capBytes = EffectiveCapBytes();
    if (existingBytes + DIJUN_BUF_LOG_MARKER_RESERVE > capBytes) {
        LogCapped() = true;
        return;
    }

    if (isFallback) {
        snprintf(ChannelBannerText(), 512,
                 "channel=file open=fallback path=%s primary=%s errno=%d cap=%llu capped=0 mode=0666-umask seccomp_safe=1 perm_syscalls=0 rotate=append-existing existing=%llu",
                 chosenPath, primaryPath, primaryErr, capBytes, existingBytes);
    } else {
        snprintf(ChannelBannerText(), 512,
                 "channel=file open=primary path=%s cap=%llu capped=0 mode=0666-umask seccomp_safe=1 perm_syscalls=0 rotate=append-existing existing=%llu",
                 chosenPath, capBytes, existingBytes);
    }
    ChannelBannerPending() = true;
}

inline void ReadBootIdPrefix(char *out, size_t outSize)
{
    if (!out || outSize == 0) {
        return;
    }
    /* Zero-AVC process instance tag via kernel getrandom() (avoids reading
     * /proc/sys/kernel/random/boot_id which triggers proc_boot_id AVC in
     * restricted HDI service domains like face_auth_host under Enforcing=1). */
    uint8_t raw[4]{};
    bool ok = false;
#ifdef SYS_getrandom
    long gr = syscall(SYS_getrandom, raw, sizeof(raw), 1U /* GRND_NONBLOCK */);
    if (gr == static_cast<long>(sizeof(raw))) {
        ok = true;
    }
#endif
    if (!ok) {
        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint32_t mix = static_cast<uint32_t>(ts.tv_nsec) ^
                       (static_cast<uint32_t>(ts.tv_sec) * 2654435761U) ^
                       (static_cast<uint32_t>(getpid()) << 16U);
        raw[0] = static_cast<uint8_t>((mix >> 24U) & 0xFFU);
        raw[1] = static_cast<uint8_t>((mix >> 16U) & 0xFFU);
        raw[2] = static_cast<uint8_t>((mix >> 8U) & 0xFFU);
        raw[3] = static_cast<uint8_t>(mix & 0xFFU);
    }
    snprintf(out, outSize, "%02x%02x%02x%02x",
             static_cast<unsigned>(raw[0]), static_cast<unsigned>(raw[1]),
             static_cast<unsigned>(raw[2]), static_cast<unsigned>(raw[3]));
}

inline void LogMessageWithLevel(int hilogLevel, const char *format, va_list args)
{
    char message[512];
    vsnprintf(message, sizeof(message), format, args);

    LockLog();
    const int kmsgFd = EnsureKmsgFdLocked();
    EnsureFileLogLocked(kmsgFd);
    AppendFileLineLocked(message);
    if (ChannelBannerPending()) {
        ChannelBannerPending() = false;
        AppendFileLineLocked(ChannelBannerText());
    }
    UnlockLog();

    WriteKmsgAndStderr(message, kmsgFd);

#ifndef DIJUN_HOST_TEST
    using DijunHiLogPrint = void (*)(int, int, unsigned int, const char *, const char *, ...);
    static auto print = reinterpret_cast<DijunHiLogPrint>(dlsym(RTLD_DEFAULT, "HiLogPrint"));
    if (print) {
        print(0, hilogLevel, 0xD002515, "DIJUN_BUFFER_VDI", "%{public}s", message);
    }
#else
    (void)hilogLevel;
#endif
}

inline void LogMessage(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    LogMessageWithLevel(4, format, args);
    va_end(args);
}

inline void LogWarnMessage(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    LogMessageWithLevel(5, format, args);
    va_end(args);
}

inline void EmitIdentityOnce(const char *stage)
{
    bool expected = false;
    if (!IdentityEmitted().compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }
    char bootId[16]{};
    ReadBootIdPrefix(bootId, sizeof(bootId));
#ifndef DIJUN_HOST_TEST
    Dl_info dli{};
    const void *symAddr = reinterpret_cast<const void *>(&EmitIdentityOnce);
    const char *fname = (dladdr(symAddr, &dli) && dli.dli_fname) ? dli.dli_fname : "unknown";
    unsigned long base = reinterpret_cast<unsigned long>(dli.dli_fbase);
    LogMessage("vdi-build component=buffer-vdi tag=%s boot=%s stage=%s base=0x%lx path=%s",
               DIJUN_BUF_VDI_BUILD_TAG, bootId, stage ? stage : "init", base, fname);
#else
    LogMessage("vdi-build component=buffer-vdi tag=%s boot=%s stage=%s",
               DIJUN_BUF_VDI_BUILD_TAG, bootId, stage ? stage : "init");
#endif
}

} // namespace dijun_buf_log

#define DijunLog(...) ::dijun_buf_log::LogMessage(__VA_ARGS__)
#define DijunLogWarn(...) ::dijun_buf_log::LogWarnMessage(__VA_ARGS__)
