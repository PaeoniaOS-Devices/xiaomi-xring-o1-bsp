/* SPDX-License-Identifier: Apache-2.0 */
#include "cam_hal_types.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

namespace {

constexpr const char *kDefaultDiagLogPath = "/data/vendor/sidecar_diag.log";
constexpr const char *kDefaultHostLogPath = "/data/vendor/xring_cam_host.log";
constexpr off_t kMaxDiagLogBytes = 1048576L;
constexpr off_t kMaxHostLogBytes = 524288L;

alignas(16) uint8_t g_host_altstack[65536];
volatile int g_host_handling_crash = 0;
pid_t g_host_pid = 0;
char g_crash_diag_path[256];
char g_crash_host_path[256];

uint32_t g_atomic_file_tmp_seq = 1u;
uint32_t g_tof_idle_cleanup_count = 0u;
#if defined(DIJUN_HOST_UNITTEST)
pthread_mutex_t g_tof_cleanup_hook_mu = PTHREAD_MUTEX_INITIALIZER;
dijun_cam_tof_cleanup_hook_fn g_tof_cleanup_hook_fn = nullptr;
void *g_tof_cleanup_hook_ctx = nullptr;
#endif

uint64_t cam_util_mono_ms() noexcept
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

[[noreturn]] void host_raw_exit(int code) noexcept
{
    (void)syscall(SYS_exit_group, code);
    for (;;) {
        (void)syscall(SYS_exit, code);
    }
}

void append_capped_log_file(const char *path, off_t cap_bytes, const char *line, size_t len) noexcept
{
    if (!path || !path[0] || !line || len == 0u) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0660);
    if (fd < 0) return;
    struct stat st{};
    if (fstat(fd, &st) == 0 && st.st_size > cap_bytes) {
        (void)ftruncate(fd, 0);
    }
    (void)write(fd, line, len);
    close(fd);
}

void init_crash_log_paths_once() noexcept
{
    if (!g_crash_diag_path[0]) {
        const char *env_diag = getenv("DIJUN_CAM_DIAG_LOG");
        const char *src = (env_diag && env_diag[0]) ? env_diag : kDefaultDiagLogPath;
        size_t i = 0u;
        for (; i + 1u < sizeof(g_crash_diag_path) && src[i] != '\0'; ++i) {
            g_crash_diag_path[i] = src[i];
        }
        g_crash_diag_path[i] = '\0';
    }
    if (!g_crash_host_path[0]) {
        const char *env_host = getenv("DIJUN_CAM_HOST_LOG");
        const char *src = (env_host && env_host[0]) ? env_host : kDefaultHostLogPath;
        size_t i = 0u;
        for (; i + 1u < sizeof(g_crash_host_path) && src[i] != '\0'; ++i) {
            g_crash_host_path[i] = src[i];
        }
        g_crash_host_path[i] = '\0';
    }
}

template <size_t Cap>
struct SigBuf {
    char   data[Cap];
    size_t len;

    SigBuf() : data{}, len(0u) {}

    void put_char(char c)
    {
        if (len + 1u < Cap) {
            data[len++] = c;
            data[len] = '\0';
        }
    }

    void put_str(const char *s)
    {
        if (!s) return;
        for (size_t i = 0u; s[i] != '\0'; ++i) {
            put_char(s[i]);
        }
    }

    void put_basename(const char *path)
    {
        if (!path || !path[0]) {
            put_str("<unknown>");
            return;
        }
        const char *base = path;
        for (const char *p = path; *p != '\0'; ++p) {
            if (*p == '/' && p[1] != '\0') {
                base = p + 1;
            }
        }
        put_str(base);
    }

    void put_u64(uint64_t v)
    {
        char tmp[24];
        size_t n = 0u;
        do {
            tmp[n++] = static_cast<char>('0' + (v % 10ULL));
            v /= 10ULL;
        } while (v > 0ULL && n < sizeof(tmp));
        while (n > 0u) {
            put_char(tmp[--n]);
        }
    }

    void put_i64(int64_t v)
    {
        if (v < 0) {
            put_char('-');
            uint64_t uv = static_cast<uint64_t>(-(v + 1)) + 1ULL;
            put_u64(uv);
        } else {
            put_u64(static_cast<uint64_t>(v));
        }
    }

    void put_hex(uint64_t v)
    {
        static const char kHex[] = "0123456789abcdef";
        put_str("0x");
        char tmp[20];
        size_t n = 0u;
        do {
            tmp[n++] = kHex[v & 0xFULL];
            v >>= 4;
        } while (v > 0ULL && n < sizeof(tmp));
        while (n > 0u) {
            put_char(tmp[--n]);
        }
    }

    void put_dladdr_loc(uint64_t addr, const Dl_info *dli, bool has_dl)
    {
        if (has_dl && dli && dli->dli_fname && addr >= reinterpret_cast<uintptr_t>(dli->dli_fbase)) {
            put_basename(dli->dli_fname);
            put_char('+');
            put_hex(addr - reinterpret_cast<uintptr_t>(dli->dli_fbase));
        } else {
            put_str("<unknown>+0x0");
        }
    }

    void put_dladdr_sym(uint64_t addr, const Dl_info *dli, bool has_dl)
    {
        if (has_dl && dli && dli->dli_sname && addr >= reinterpret_cast<uintptr_t>(dli->dli_saddr)) {
            put_str(dli->dli_sname);
            put_char('+');
            put_hex(addr - reinterpret_cast<uintptr_t>(dli->dli_saddr));
        } else {
            put_str("<nosym>+0x0");
        }
    }
};

void write_sig_line(const char *line, size_t len) noexcept
{
    append_capped_log_file(g_crash_diag_path, kMaxDiagLogBytes, line, len);
    if (strcmp(g_crash_host_path, g_crash_diag_path) != 0) {
        append_capped_log_file(g_crash_host_path, kMaxHostLogBytes, line, len);
    }
    (void)write(STDERR_FILENO, line, len);
}

#if defined(__aarch64__)
bool resolve_dladdr_pac_aware(uint64_t raw_lr, uint64_t *out_addr, Dl_info *out_dli) noexcept
{
    uint64_t a0 = (raw_lr >= 4ULL) ? (raw_lr - 4ULL) : raw_lr;
    if (out_dli) memset(out_dli, 0, sizeof(*out_dli));
    if (a0 != 0ULL && dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(a0)), out_dli) != 0) {
        if (out_addr) *out_addr = a0;
        return true;
    }
    if ((raw_lr >> 48) != 0ULL) {
        uint64_t s1 = raw_lr & 0x0000FFFFFFFFFFFFULL;
        uint64_t a1 = (s1 >= 4ULL) ? (s1 - 4ULL) : s1;
        if (out_dli) memset(out_dli, 0, sizeof(*out_dli));
        if (a1 != 0ULL && dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(a1)), out_dli) != 0) {
            if (out_addr) *out_addr = a1;
            return true;
        }
    }
    if ((raw_lr >> 39) != 0ULL) {
        uint64_t s2 = raw_lr & 0x0000007FFFFFFFFFULL;
        uint64_t a2 = (s2 >= 4ULL) ? (s2 - 4ULL) : s2;
        if (out_dli) memset(out_dli, 0, sizeof(*out_dli));
        if (a2 != 0ULL && dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(a2)), out_dli) != 0) {
            if (out_addr) *out_addr = a2;
            return true;
        }
    }
    if (out_dli) memset(out_dli, 0, sizeof(*out_dli));
    if (out_addr) *out_addr = a0;
    return false;
}
#endif

void host_crash_handler(int sig, siginfo_t *info, void *uctx)
{
    if (__atomic_exchange_n(&g_host_handling_crash, 1, __ATOMIC_ACQ_REL) != 0) {
        (void)syscall(SYS_exit, 128 + sig);
    }
    const uint64_t now_ms = cam_util_mono_ms();
    const pid_t proc_pid = (g_host_pid > 0) ? g_host_pid : getpid();
    const long tid = static_cast<long>(syscall(SYS_gettid));
    const int si_code = info ? info->si_code : 0;
    const uint64_t fault_addr = info ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(info->si_addr)) : 0ULL;

    uint64_t pc = 0ULL, lr = 0ULL, sp = 0ULL, fp = 0ULL, x0 = 0ULL, x1 = 0ULL;
    if (uctx) {
        const auto *uc = static_cast<const ucontext_t *>(uctx);
#if defined(__aarch64__)
        pc = static_cast<uint64_t>(uc->uc_mcontext.pc);
        lr = static_cast<uint64_t>(uc->uc_mcontext.regs[30]);
        fp = static_cast<uint64_t>(uc->uc_mcontext.regs[29]);
        sp = static_cast<uint64_t>(uc->uc_mcontext.sp);
        x0 = static_cast<uint64_t>(uc->uc_mcontext.regs[0]);
        x1 = static_cast<uint64_t>(uc->uc_mcontext.regs[1]);
#elif defined(__x86_64__)
        pc = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
        sp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
        x0 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDI]);
        x1 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSI]);
#endif
    }

    SigBuf<640> line1;
    line1.put_char('[');
    line1.put_u64(now_ms);
    line1.put_str(" ms] [xring_cam_host] host_crash: pid=");
    line1.put_i64(static_cast<int64_t>(proc_pid));
    line1.put_str(" tid=");
    line1.put_i64(static_cast<int64_t>(tid));
    line1.put_str(" sig=");
    line1.put_i64(static_cast<int64_t>(sig));
    line1.put_str(" si_code=");
    line1.put_i64(static_cast<int64_t>(si_code));
    line1.put_str(" addr=");
    line1.put_hex(fault_addr);
    line1.put_str(" pc=");
    line1.put_hex(pc);
    line1.put_str(" lr=");
    line1.put_hex(lr);
    line1.put_str(" sp=");
    line1.put_hex(sp);
    line1.put_str(" fp=");
    line1.put_hex(fp);
    line1.put_str(" x0=");
    line1.put_hex(x0);
    line1.put_str(" x1=");
    line1.put_hex(x1);
    line1.put_char('\n');
    write_sig_line(line1.data, line1.len);

    Dl_info dli_pc{}, dli_lr{};
    const bool has_pc_dl = (pc != 0ULL) && (dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(pc)), &dli_pc) != 0);
    const bool has_lr_dl = (lr != 0ULL) && (dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(lr)), &dli_lr) != 0);

    SigBuf<640> line2;
    line2.put_char('[');
    line2.put_u64(now_ms);
    line2.put_str(" ms] [xring_cam_host] host_crash_symbol: pid=");
    line2.put_i64(static_cast<int64_t>(proc_pid));
    line2.put_str(" tid=");
    line2.put_i64(static_cast<int64_t>(tid));
    line2.put_str(" pc_mod=");
    line2.put_dladdr_loc(pc, &dli_pc, has_pc_dl);
    line2.put_str(" pc_sym=");
    line2.put_dladdr_sym(pc, &dli_pc, has_pc_dl);
    line2.put_str(" lr_mod=");
    line2.put_dladdr_loc(lr, &dli_lr, has_lr_dl);
    line2.put_char('\n');
    write_sig_line(line2.data, line2.len);

#if defined(__aarch64__)
    {
        uint64_t prev_fp = sp;
        uint64_t cur_fp = fp;
        for (int depth = 0; depth < 14; ++depth) {
            if (cur_fp == 0ULL || (cur_fp & 0x7ULL) != 0ULL || cur_fp < prev_fp || (cur_fp - sp) > (2ULL << 20)) {
                break;
            }
            const auto *frame = reinterpret_cast<const uint64_t *>(static_cast<uintptr_t>(cur_fp));
            const uint64_t next_fp = frame[0];
            const uint64_t raw_lr = frame[1];
            if (raw_lr == 0ULL) break;
            uint64_t resolved_addr = 0ULL;
            Dl_info dli_bt{};
            const bool has_bt_dl = resolve_dladdr_pac_aware(raw_lr, &resolved_addr, &dli_bt);

            SigBuf<512> bt_line;
            bt_line.put_char('[');
            bt_line.put_u64(now_ms);
            bt_line.put_str(" ms] [xring_cam_host] host_crash_symbol_bt: pid=");
            bt_line.put_i64(static_cast<int64_t>(proc_pid));
            bt_line.put_str(" tid=");
            bt_line.put_i64(static_cast<int64_t>(tid));
            bt_line.put_str(" f=");
            bt_line.put_i64(static_cast<int64_t>(depth));
            bt_line.put_str(" fp=");
            bt_line.put_hex(cur_fp);
            bt_line.put_str(" lr=");
            bt_line.put_hex(raw_lr);
            bt_line.put_str(" mod=");
            bt_line.put_dladdr_loc(resolved_addr, &dli_bt, has_bt_dl);
            bt_line.put_str(" sym=");
            bt_line.put_dladdr_sym(resolved_addr, &dli_bt, has_bt_dl);
            bt_line.put_char('\n');
            write_sig_line(bt_line.data, bt_line.len);

            if (next_fp <= cur_fp) break;
            prev_fp = cur_fp;
            cur_fp = next_fp;
        }
    }
#endif

    host_raw_exit(128 + sig);
}

void write_diag_v(const char *fmt, va_list ap, bool mirror_stderr)
{
    if (!fmt) return;
    const char *diag_path = getenv("DIJUN_CAM_DIAG_LOG");
    if (!diag_path || !diag_path[0]) diag_path = kDefaultDiagLogPath;
    const char *host_path = getenv("DIJUN_CAM_HOST_LOG");
    if (!host_path || !host_path[0]) host_path = kDefaultHostLogPath;

    char line[768];
    int pos = snprintf(line, sizeof(line), "[%llu ms] [xring_cam_host] ",
                       static_cast<unsigned long long>(cam_util_mono_ms()));
    if (pos < 0) pos = 0;
    if (static_cast<size_t>(pos) < sizeof(line) - 2u) {
        int n = vsnprintf(line + pos, sizeof(line) - static_cast<size_t>(pos) - 2u, fmt, ap);
        if (n > 0) {
            pos += n;
            if (static_cast<size_t>(pos) > sizeof(line) - 2u) {
                pos = static_cast<int>(sizeof(line) - 2u);
            }
        }
    }
    line[pos++] = '\n';
    line[pos] = '\0';

    append_capped_log_file(diag_path, kMaxDiagLogBytes, line, static_cast<size_t>(pos));
    if (strcmp(host_path, diag_path) != 0) {
        append_capped_log_file(host_path, kMaxHostLogBytes, line, static_cast<size_t>(pos));
    }
    if (mirror_stderr) {
        (void)write(STDERR_FILENO, line, static_cast<size_t>(pos));
    }
}

size_t fmt_u64_dec_async_safe(uint64_t v, char *dst, size_t cap) noexcept
{
    if (!dst || cap == 0u) return 0u;
    char rev[24];
    size_t n = 0u;
    do {
        rev[n++] = static_cast<char>('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v != 0ULL && n < sizeof(rev));
    if (n > cap) return 0u;
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = rev[n - 1u - i];
    }
    return n;
}

bool append_async_safe(char *dst, size_t cap, size_t *pos, const char *src, size_t len) noexcept
{
    if (!dst || !pos || !src || len > cap || *pos > cap - len) return false;
    for (size_t i = 0u; i < len; ++i) {
        dst[*pos + i] = src[i];
    }
    *pos += len;
    return true;
}

bool has_dot_component_async_safe(const char *dir, size_t dlen) noexcept
{
    size_t i = 0u;
    while (i < dlen) {
        while (i < dlen && dir[i] == '/') ++i;
        size_t start = i;
        while (i < dlen && dir[i] != '/') ++i;
        const size_t clen = i - start;
        if ((clen == 1u && dir[start] == '.') ||
            (clen == 2u && dir[start] == '.' && dir[start + 1u] == '.')) {
            return true;
        }
    }
    return false;
}

} // namespace

extern "C" {

void dijun_xring_init_private_handle(
    struct dijun_xring_private_handle *out,
    int share_fd,
    int attr_fd,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t format,
    uint32_t size)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->version = DIJUN_XRING_HANDLE_VERSION;
    out->numFds = DIJUN_XRING_HANDLE_NUM_FDS;
    out->numInts = DIJUN_XRING_HANDLE_NUM_INTS;
    out->share_fd = share_fd;
    out->attr_fd = attr_fd;
    out->magic = DIJUN_XRING_HANDLE_MAGIC;
    out->width = width;
    out->height = height;
    out->stride = stride;
    out->format = format;
    out->size = size;
}

int dijun_xring_validate_private_handle(
    const void *native_handle_bytes,
    size_t byte_len,
    uint32_t *out_magic)
{
    if (out_magic) *out_magic = 0u;
    if (!native_handle_bytes || byte_len < sizeof(struct dijun_xring_private_handle)) {
        return -EINVAL;
    }
    const auto *h = reinterpret_cast<const struct dijun_xring_private_handle *>(native_handle_bytes);
    if (out_magic) *out_magic = h->magic;
    if (h->version != DIJUN_XRING_HANDLE_VERSION ||
        h->numFds != DIJUN_XRING_HANDLE_NUM_FDS ||
        h->numInts != DIJUN_XRING_HANDLE_NUM_INTS ||
        h->share_fd < 0 ||
        h->magic != DIJUN_XRING_HANDLE_MAGIC) {
        return -EINVAL;
    }
    return 0;
}

void dijun_cam_write_diag_line(const char *fmt, ...)
{
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    write_diag_v(fmt, ap, false);
    va_end(ap);
}

void dijun_cam_write_host_event_line(const char *fmt, ...)
{
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    write_diag_v(fmt, ap, true);
    va_end(ap);
}

const char *dijun_cam_signal_name(int sig)
{
    switch (sig) {
    case SIGABRT: return "SIGABRT";
    case SIGSEGV: return "SIGSEGV";
    case SIGBUS:  return "SIGBUS";
    case SIGILL:  return "SIGILL";
    case SIGFPE:  return "SIGFPE";
    case SIGKILL: return "SIGKILL";
    case SIGTERM: return "SIGTERM";
    case SIGSYS:  return "SIGSYS";
    case SIGTRAP: return "SIGTRAP";
    default:      return "SIGUNKNOWN";
    }
}

void dijun_cam_install_host_crash_logger(void)
{
    init_crash_log_paths_once();
    g_host_pid = getpid();
    __atomic_store_n(&g_host_handling_crash, 0, __ATOMIC_RELEASE);

    stack_t altss{};
    altss.ss_sp = g_host_altstack;
    altss.ss_size = sizeof(g_host_altstack);
    altss.ss_flags = 0;
    (void)sigaltstack(&altss, nullptr);

    struct sigaction crash_sa{};
    sigemptyset(&crash_sa.sa_mask);
    crash_sa.sa_sigaction = host_crash_handler;
    crash_sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
    static const int kCrashSigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGFPE};
    for (int csig : kCrashSigs) {
        (void)sigaction(csig, &crash_sa, nullptr);
    }
}

bool dijun_cam_atomic_write_ro_0644(
    const char *path,
    const char *data,
    size_t len,
    int *out_errno)
{
    auto fail = [&](int err) noexcept -> bool {
        if (out_errno) *out_errno = err;
        return false;
    };
    if (!path || (len > 0u && !data)) return fail(EINVAL);
    size_t plen = 0u;
    while (plen < 256u && path[plen] != '\0') ++plen;
    if (plen < 2u || plen >= 256u || path[0] != '/' || path[plen - 1u] == '/') return fail(EINVAL);

    size_t slash_idx = 0u;
    for (size_t i = plen; i > 0u; --i) {
        if (path[i - 1u] == '/') {
            slash_idx = i - 1u;
            break;
        }
    }
    size_t dir_len = slash_idx;
    while (dir_len > 0u && path[dir_len - 1u] == '/') --dir_len;
    if (dir_len == 0u) return fail(EINVAL);

    const char *base = path + slash_idx + 1u;
    const size_t blen = plen - slash_idx - 1u;
    if (blen == 0u || blen > 64u ||
        (blen == 1u && base[0] == '.') ||
        (blen == 2u && base[0] == '.' && base[1] == '.')) {
        return fail(EINVAL);
    }
    if (has_dot_component_async_safe(path, dir_len)) return fail(EINVAL);

    int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return fail(errno);

    char norm_dir[256];
    size_t norm_len = 0u;
    size_t seg_pos = 0u;
    while (seg_pos < dir_len) {
        while (seg_pos < dir_len && path[seg_pos] == '/') ++seg_pos;
        if (seg_pos >= dir_len) break;
        const size_t seg_start = seg_pos;
        while (seg_pos < dir_len && path[seg_pos] != '/') ++seg_pos;
        const size_t seg_len = seg_pos - seg_start;
        if (seg_len == 0u || seg_len >= 256u) {
            close(dirfd);
            return fail(EINVAL);
        }
        char seg[256];
        for (size_t k = 0u; k < seg_len; ++k) seg[k] = path[seg_start + k];
        seg[seg_len] = '\0';
        int next_fd = openat(dirfd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int oerr = errno;
            if (oerr == ENOTDIR) {
                struct stat pst{};
                if (fstatat(dirfd, seg, &pst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(pst.st_mode)) {
                    oerr = ELOOP;
                }
            }
            close(dirfd);
            return fail(oerr);
        }
        close(dirfd);
        dirfd = next_fd;
        if (!append_async_safe(norm_dir, sizeof(norm_dir) - 1u, &norm_len, "/", 1u) ||
            !append_async_safe(norm_dir, sizeof(norm_dir) - 1u, &norm_len, seg, seg_len)) {
            close(dirfd);
            return fail(ENAMETOOLONG);
        }
    }
    if (norm_len == 0u) {
        close(dirfd);
        return fail(EINVAL);
    }
    norm_dir[norm_len] = '\0';

    struct stat dst_st{};
    if (fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(dst_st.st_mode)) {
            const int rej_err = S_ISLNK(dst_st.st_mode) ? ELOOP : EINVAL;
            close(dirfd);
            return fail(rej_err);
        }
    } else if (errno != ENOENT) {
        const int st_err = errno;
        close(dirfd);
        return fail(st_err);
    }

    const uint64_t pid_u = static_cast<uint64_t>(getpid());
    char tmp_name[128];
    size_t tlen = 0u;
    int tfd = -1;
    int last_open_err = EEXIST;
    for (int attempt = 0; attempt < 16; ++attempt) {
        const uint64_t seq_u = static_cast<uint64_t>(
            __atomic_fetch_add(&g_atomic_file_tmp_seq, 1u, __ATOMIC_RELAXED));
        tlen = 0u;
        char pid_buf[24], seq_buf[24];
        const size_t pid_len = fmt_u64_dec_async_safe(pid_u, pid_buf, sizeof(pid_buf));
        const size_t seq_len = fmt_u64_dec_async_safe(seq_u, seq_buf, sizeof(seq_buf));
        if (pid_len == 0u || seq_len == 0u ||
            !append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, ".", 1u) ||
            !append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, base, blen) ||
            !append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, ".tmp.", 5u) ||
            !append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, pid_buf, pid_len) ||
            !append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, ".", 1u) ||
            !append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, seq_buf, seq_len)) {
            close(dirfd);
            return fail(ENAMETOOLONG);
        }
        tmp_name[tlen] = '\0';
        tfd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (tfd >= 0) break;
        last_open_err = errno;
        if (last_open_err != EEXIST) break;
    }
    if (tfd < 0) {
        close(dirfd);
        return fail(last_open_err);
    }

    size_t off = 0u;
    int io_err = 0;
    while (off < len) {
        ssize_t wr = write(tfd, data + off, len - off);
        if (wr > 0) {
            off += static_cast<size_t>(wr);
        } else if (wr < 0 && errno == EINTR) {
            continue;
        } else {
            io_err = (wr < 0) ? errno : EIO;
            break;
        }
    }

    struct stat tst{};
    const bool have_tst = (io_err == 0 && off == len && fstat(tfd, &tst) == 0);
    if (io_err == 0 && off == len && !have_tst) io_err = errno;
    if (close(tfd) != 0 && io_err == 0) io_err = errno;
    if (io_err != 0 || off != len || !have_tst || !S_ISREG(tst.st_mode)) {
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return fail(io_err != 0 ? io_err : EINVAL);
    }

    if ((tst.st_mode & 0777) != 0644) {
        char full_tmp[400];
        size_t flen = 0u;
        if (!append_async_safe(full_tmp, sizeof(full_tmp) - 1u, &flen, norm_dir, norm_len) ||
            !append_async_safe(full_tmp, sizeof(full_tmp) - 1u, &flen, "/", 1u) ||
            !append_async_safe(full_tmp, sizeof(full_tmp) - 1u, &flen, tmp_name, tlen)) {
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return fail(ENAMETOOLONG);
        }
        full_tmp[flen] = '\0';
        struct stat lst{}, lst2{};
        errno = 0;
        if (lstat(full_tmp, &lst) != 0 || !S_ISREG(lst.st_mode) ||
            lst.st_dev != tst.st_dev || lst.st_ino != tst.st_ino ||
            chmod(full_tmp, 0644) != 0 ||
            fstatat(dirfd, tmp_name, &lst2, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(lst2.st_mode) ||
            lst2.st_dev != tst.st_dev || lst2.st_ino != tst.st_ino ||
            (lst2.st_mode & 0777) != 0644) {
            const int ch_err = (errno != 0) ? errno : EACCES;
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return fail(ch_err);
        }
    }

    if (fstatat(dirfd, base, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(dst_st.st_mode)) {
            const int rej_err = S_ISLNK(dst_st.st_mode) ? ELOOP : EINVAL;
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return fail(rej_err);
        }
    } else if (errno != ENOENT) {
        const int st_err = errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return fail(st_err);
    }

    if (renameat(dirfd, tmp_name, dirfd, base) != 0) {
        const int ren_err = errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return fail(ren_err);
    }

    close(dirfd);
    if (out_errno) *out_errno = 0;
    return true;
}

void dijun_cam_measure_nv12_zone_stats(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    struct dijun_nv12_zone_stats *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!nv12_buf || !out || width < 4u || height < 4u) return;
    const uint32_t eff_stride = (stride >= width) ? stride : width;
    const uint32_t gx = (width >= 48u) ? 48u : width;
    const uint32_t gy = (height >= 36u) ? 36u : height;

    uint64_t sum_y = 0ULL;
    uint32_t clipped = 0u, total = 0u;
    uint64_t c_sum_y = 0ULL;
    uint32_t c_clipped = 0u, c_total = 0u;
    uint64_t zone_sum[9]{};
    uint32_t zone_cnt[9]{};

    const uint32_t cx0 = width / 4u, cx1 = width - cx0;
    const uint32_t cy0 = height / 4u, cy1 = height - cy0;

    for (uint32_t iy = 0u; iy < gy; ++iy) {
        const uint32_t y = (iy * height) / gy;
        const uint32_t zy = (y * 3u) / height;
        const uint32_t eff_zy = (zy < 3u) ? zy : 2u;
        const bool in_cy = (y >= cy0 && y < cy1);
        const uint8_t *row = nv12_buf + static_cast<size_t>(y) * eff_stride;
        for (uint32_t ix = 0u; ix < gx; ++ix) {
            const uint32_t x = (ix * width) / gx;
            const uint32_t zx = (x * 3u) / width;
            const uint32_t eff_zx = (zx < 3u) ? zx : 2u;
            const uint8_t yv = row[x];
            sum_y += yv;
            if (yv >= 245u) ++clipped;
            ++total;
            if (in_cy && x >= cx0 && x < cx1) {
                c_sum_y += yv;
                if (yv >= 245u) ++c_clipped;
                ++c_total;
            }
            const uint32_t zidx = eff_zy * 3u + eff_zx;
            zone_sum[zidx] += yv;
            ++zone_cnt[zidx];
        }
    }

    if (total > 0u) {
        uint64_t m = (sum_y + total / 2u) / total;
        out->mean_y = static_cast<uint8_t>(m > 255ULL ? 255ULL : m);
        uint32_t pct = (clipped * 100u + total / 2u) / total;
        out->clip245_pct = static_cast<uint8_t>(pct > 100u ? 100u : pct);
    }
    if (c_total > 0u) {
        uint64_t cm = (c_sum_y + c_total / 2u) / c_total;
        out->center_mean_y = static_cast<uint8_t>(cm > 255ULL ? 255ULL : cm);
        uint32_t cpct = (c_clipped * 100u + c_total / 2u) / c_total;
        out->center_clip245_pct = static_cast<uint8_t>(cpct > 100u ? 100u : cpct);
    } else {
        out->center_mean_y = out->mean_y;
        out->center_clip245_pct = out->clip245_pct;
    }

    uint8_t peak_z = out->mean_y;
    for (uint32_t z = 0u; z < 9u; ++z) {
        if (zone_cnt[z] > 0u) {
            uint64_t zm = (zone_sum[z] + zone_cnt[z] / 2u) / zone_cnt[z];
            uint8_t zb = static_cast<uint8_t>(zm > 255ULL ? 255ULL : zm);
            if (zb > peak_z) peak_z = zb;
        }
    }
    out->peak_zone_mean_y = peak_z;
}

void dijun_cam_measure_nv12_luma_stats(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint8_t *out_mean_y,
    uint8_t *out_clip245_pct)
{
    struct dijun_nv12_zone_stats zs{};
    dijun_cam_measure_nv12_zone_stats(nv12_buf, width, height, stride, &zs);
    if (out_mean_y) *out_mean_y = zs.mean_y;
    if (out_clip245_pct) *out_clip245_pct = zs.clip245_pct;
}

void dijun_cam_measure_p010_luma_stats(
    const uint8_t *p010_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride_bytes,
    uint8_t *out_mean_y,
    uint8_t *out_clip245_pct)
{
    if (out_mean_y) *out_mean_y = 0u;
    if (out_clip245_pct) *out_clip245_pct = 0u;
    if (!p010_buf || width < 4u || height < 4u) return;
    const uint32_t eff_stride = (stride_bytes >= width * 2u) ? stride_bytes : (width * 2u);
    const uint32_t gx = (width >= 48u) ? 48u : width;
    const uint32_t gy = (height >= 36u) ? 36u : height;
    uint64_t sum_y = 0ULL;
    uint32_t clipped = 0u, total = 0u;
    for (uint32_t iy = 0u; iy < gy; ++iy) {
        const uint32_t y = (iy * height) / gy;
        const auto *row = reinterpret_cast<const uint16_t *>(p010_buf + static_cast<size_t>(y) * eff_stride);
        for (uint32_t ix = 0u; ix < gx; ++ix) {
            const uint32_t x = (ix * width) / gx;
            const uint8_t yv = static_cast<uint8_t>(row[x] >> 8);
            sum_y += yv;
            if (yv >= 245u) ++clipped;
            ++total;
        }
    }
    if (total > 0u) {
        if (out_mean_y) {
            const uint64_t m = (sum_y + total / 2u) / total;
            *out_mean_y = static_cast<uint8_t>(m > 255ULL ? 255ULL : m);
        }
        if (out_clip245_pct) {
            const uint32_t pct = (clipped * 100u + total / 2u) / total;
            *out_clip245_pct = static_cast<uint8_t>(pct > 100u ? 100u : pct);
        }
    }
}

uint32_t dijun_cam_tof_idle_cleanup_count(void)
{
    return __atomic_load_n(&g_tof_idle_cleanup_count, __ATOMIC_ACQUIRE);
}

#if defined(DIJUN_HOST_UNITTEST)
void dijun_cam_set_tof_cleanup_hook_for_test(dijun_cam_tof_cleanup_hook_fn fn, void *ctx)
{
    pthread_mutex_lock(&g_tof_cleanup_hook_mu);
    g_tof_cleanup_hook_fn = fn;
    g_tof_cleanup_hook_ctx = ctx;
    pthread_mutex_unlock(&g_tof_cleanup_hook_mu);
}

void dijun_cam_reset_tof_idle_cleanup_count_for_test(void)
{
    __atomic_store_n(&g_tof_idle_cleanup_count, 0u, __ATOMIC_RELEASE);
}
#endif

int dijun_cam_ensure_vi530x_tof_powered_off_idle(const char *reason)
{
    const char *env_dev = getenv("DIJUN_TOF_CLEANUP_DEV_PATH");
    const char *dev_path = (env_dev && env_dev[0]) ? env_dev : "/dev/vi530x";
    const char *rsn = (reason && reason[0]) ? reason : "idle";

    const uint32_t cnt = __atomic_add_fetch(&g_tof_idle_cleanup_count, 1u, __ATOMIC_ACQ_REL);
#if defined(DIJUN_HOST_UNITTEST)
    dijun_cam_tof_cleanup_hook_fn hook_fn = nullptr;
    void *hook_ctx = nullptr;
    pthread_mutex_lock(&g_tof_cleanup_hook_mu);
    hook_fn = g_tof_cleanup_hook_fn;
    hook_ctx = g_tof_cleanup_hook_ctx;
    pthread_mutex_unlock(&g_tof_cleanup_hook_mu);
    if (hook_fn) {
        hook_fn(hook_ctx, rsn, dev_path);
    }
#endif

    int dev_rc = 0;
    struct stat lst{};
    if (lstat(dev_path, &lst) != 0) {
        dev_rc = -errno;
    } else if (S_ISLNK(lst.st_mode)) {
        dev_rc = -ELOOP;
    } else if (!S_ISCHR(lst.st_mode)) {
        dev_rc = -ENODEV;
    } else {
        int fd = open(dev_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            dev_rc = -errno;
        } else {
            struct stat fst{};
            if (fstat(fd, &fst) != 0 || !S_ISCHR(fst.st_mode)) {
                dev_rc = -ENODEV;
            }
            close(fd);
        }
    }

    uint32_t sysfs_reset = 0u;
    const char *env_inp = getenv("DIJUN_TOF_INPUT_SYSFS_DIR");
    const bool allow_sysfs_scan = (env_inp && env_inp[0]) || !(env_dev && env_dev[0]);
    if (allow_sysfs_scan) {
        const char *inp_dir = (env_inp && env_inp[0]) ? env_inp : "/sys/class/input";
        DIR *dp = opendir(inp_dir);
        if (dp) {
            struct dirent *de = nullptr;
            while ((de = readdir(dp)) != nullptr) {
                if (strncmp(de->d_name, "input", 5u) != 0 || de->d_name[5] < '0' || de->d_name[5] > '9') {
                    continue;
                }
                char name_path[256]{};
                int nn = snprintf(name_path, sizeof(name_path), "%s/%s/name", inp_dir, de->d_name);
                if (nn <= 0 || static_cast<size_t>(nn) >= sizeof(name_path)) continue;
                int nfd = open(name_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                if (nfd < 0) continue;
                char nbuf[32]{};
                ssize_t nr = read(nfd, nbuf, sizeof(nbuf) - 1u);
                close(nfd);
                if (nr <= 0) continue;
                nbuf[nr] = '\0';
                while (nr > 0 && (nbuf[nr - 1] == '\n' || nbuf[nr - 1] == '\r' || nbuf[nr - 1] == ' ')) {
                    nbuf[--nr] = '\0';
                }
                if (strcmp(nbuf, "vi530x") != 0) continue;

                const char *ce_sub[2] = {"chip_enable", "device/chip_enable"};
                for (int ci = 0; ci < 2; ++ci) {
                    char ce_path[256]{};
                    int cn = snprintf(ce_path, sizeof(ce_path), "%s/%s/%s", inp_dir, de->d_name, ce_sub[ci]);
                    if (cn <= 0 || static_cast<size_t>(cn) >= sizeof(ce_path)) continue;
                    struct stat cst{};
                    if (lstat(ce_path, &cst) != 0 || !S_ISREG(cst.st_mode)) continue;
                    int rfd = open(ce_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                    if (rfd < 0) continue;
                    char cbuf[16]{};
                    ssize_t cr = read(rfd, cbuf, sizeof(cbuf) - 1u);
                    close(rfd);
                    if (cr > 0 && cbuf[0] == '1') {
                        int wfd = open(ce_path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                        if (wfd >= 0) {
                            struct stat wfst{};
                            if (fstat(wfd, &wfst) == 0 && S_ISREG(wfst.st_mode)) {
                                if (write(wfd, "0\n", 2u) == 2) sysfs_reset = 1u;
                            }
                            close(wfd);
                        }
                    }
                    break;
                }
                break;
            }
            closedir(dp);
        }
    }

    dijun_cam_write_diag_line("os4_tof_idle_cleanup: reason=%s dev=%s dev_rc=%d sysfs_reset=%u count=%u",
                              rsn, dev_path, dev_rc, sysfs_reset, cnt);
    return dev_rc;
}

} // extern "C"
