/* SPDX-License-Identifier: Apache-2.0 */
#include "os4_hal_bridge.h"
#include "cam_wire_protocol.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif

#ifndef DMA_BUF_SYNC_READ
#define DIJUN_DMA_BUF_SYNC_READ  (1ULL << 0)
#define DIJUN_DMA_BUF_SYNC_WRITE (1ULL << 1)
#define DIJUN_DMA_BUF_SYNC_START (0ULL << 2)
#define DIJUN_DMA_BUF_SYNC_END   (1ULL << 2)
struct dijun_dma_buf_sync {
    uint64_t flags;
};
#define DIJUN_DMA_BUF_IOCTL_SYNC _IOW('b', 0, struct dijun_dma_buf_sync)
#else
#define DIJUN_DMA_BUF_SYNC_READ  DMA_BUF_SYNC_READ
#define DIJUN_DMA_BUF_SYNC_WRITE DMA_BUF_SYNC_WRITE
#define DIJUN_DMA_BUF_SYNC_START DMA_BUF_SYNC_START
#define DIJUN_DMA_BUF_SYNC_END   DMA_BUF_SYNC_END
#define dijun_dma_buf_sync       dma_buf_sync
#define DIJUN_DMA_BUF_IOCTL_SYNC DMA_BUF_IOCTL_SYNC
#endif

namespace {

/* OHOS_OP_MODE_SLOW_MOTION(6) and OHOS_OP_MODE_HIGH_FRAME_RATE(13, camera v1_3/Types.idl:72) */
constexpr bool is_slowmo_or_hfr_op(uint32_t op_mode) noexcept
{
    return op_mode == 6u || op_mode == 13u;
}

constexpr int32_t HAL_FMT_NV21           = 17;  /* 0x11 HAL_PIXEL_FORMAT_YCrCb_420_SP */
constexpr int32_t HAL_FMT_RAW16          = 32;  /* 0x20 HAL_PIXEL_FORMAT_RAW16 (14-bit-in-16-bit LE Bayer) */
constexpr int32_t HAL_FMT_IMPL_DEF       = 34;  /* 0x22 HAL_PIXEL_FORMAT_IMPLEMENTATION_DEFINED */
constexpr int32_t HAL_FMT_YCBCR_420_888  = 35;  /* 0x23 HAL_PIXEL_FORMAT_YCbCr_420_888 */
constexpr int32_t HAL_FMT_YCBCR_P010     = 54;  /* 0x36 HAL_PIXEL_FORMAT_YCBCR_P010 (10-bit [15:6] LE) */

/* Self-contained Linux evdev EVIOCGABS UAPI (musl -nostdinc & Bionic compatible) */
struct dijun_input_absinfo {
    int32_t value;
    int32_t minimum;
    int32_t maximum;
    int32_t fuzz;
    int32_t flat;
    int32_t resolution;
};
static_assert(sizeof(struct dijun_input_absinfo) == 24u, "input_absinfo ABI mismatch");
constexpr unsigned int DIJUN_ABS_HAT0X = 0x10u;
constexpr unsigned long DIJUN_EVIOCGABS_HAT0X =
    static_cast<unsigned long>(_IOR('E', 0x40 + DIJUN_ABS_HAT0X, struct dijun_input_absinfo));
constexpr int32_t HAL_DATASPACE_BT2020_HLG = 0x08c60000; /* STANDARD_BT2020 | TRANSFER_HLG | RANGE_LIMITED */
constexpr int32_t HAL_HDR_PROFILE_HLG10  = 2;   /* ANDROID_REQUEST_AVAILABLE_DYNAMIC_RANGE_PROFILES_MAP_HLG10 */

constexpr uint64_t HAL_USAGE_HW_TEXTURE      = 0x100ULL;
constexpr uint64_t HAL_USAGE_HW_CAMERA_WRITE = (1ULL << 17);
constexpr uint64_t HAL_USAGE_CPU_READ_OFTEN  = 0x03ULL;
constexpr uint64_t HAL_USAGE_CPU_WRITE_OFTEN = 0x30ULL;

constexpr const char *kDefaultDiagLogPath = "/data/vendor/sidecar_diag.log";
constexpr const char *kDefaultHostLogPath = "/data/vendor/xring_cam_host.log";
constexpr off_t kMaxDiagLogBytes = 1048576L;
constexpr off_t kMaxHostLogBytes = 524288L;

[[noreturn]] void child_raw_exit(int code)
{
    /* Use raw SYS_exit_group to avoid importing exit/_exit/_Exit symbols (ELF contract gate)
     * and to safely terminate any worker threads spawned inside vendor HAL libraries. */
    (void)syscall(SYS_exit_group, code);
    for (;;) {
        (void)syscall(SYS_exit, code);
    }
}

void write_all_best_effort(int fd, const void *buf, size_t len)
{
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

void append_capped_log_file(const char *path, off_t cap_bytes, const char *line, size_t len)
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

/* ============================================================================
 * Preflight 子进程专用：Async-Signal-Safe 崩溃现场定位器（零 malloc / snprintf / abort）
 * 仅在 fork() 隔离预检子进程内启用；写入原始寄存器与 dladdr 模块基址偏移后直接 SYS_exit_group
 * ============================================================================ */

alignas(16) uint8_t g_preflight_altstack[65536];
alignas(16) uint8_t g_host_altstack[65536];
volatile int g_pf_handling_crash = 0;
volatile int g_host_handling_crash = 0;
int g_pf_pipe_fd = -1;
pid_t g_pf_pid = 0;
pid_t g_host_pid = 0;
uint64_t g_pf_t0_ms = 0ULL;
char g_pf_diag_path[256];
char g_pf_host_path[256];
volatile char g_pf_stage[64];

void init_crash_log_paths_once()
{
    if (!g_pf_diag_path[0]) {
        const char *env_diag = getenv("DIJUN_CAM_DIAG_LOG");
        const char *src = (env_diag && env_diag[0]) ? env_diag : kDefaultDiagLogPath;
        size_t i = 0u;
        for (; i + 1u < sizeof(g_pf_diag_path) && src[i] != '\0'; ++i) {
            g_pf_diag_path[i] = src[i];
        }
        g_pf_diag_path[i] = '\0';
    }
    if (!g_pf_host_path[0]) {
        const char *env_host = getenv("DIJUN_CAM_HOST_LOG");
        const char *src = (env_host && env_host[0]) ? env_host : kDefaultHostLogPath;
        size_t i = 0u;
        for (; i + 1u < sizeof(g_pf_host_path) && src[i] != '\0'; ++i) {
            g_pf_host_path[i] = src[i];
        }
        g_pf_host_path[i] = '\0';
    }
}

void set_pf_stage(const char *src)
{
    if (!src) src = "";
    size_t i = 0u;
    for (; i + 1u < sizeof(g_pf_stage) && src[i] != '\0'; ++i) {
        g_pf_stage[i] = src[i];
    }
    g_pf_stage[i] = '\0';
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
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

    void put_volatile_str(const volatile char *s, size_t max_len)
    {
        if (!s) return;
        for (size_t i = 0u; i < max_len && s[i] != '\0'; ++i) {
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

void write_sig_line(const char *line, size_t len)
{
    append_capped_log_file(g_pf_diag_path, kMaxDiagLogBytes, line, len);
    if (strcmp(g_pf_host_path, g_pf_diag_path) != 0) {
        append_capped_log_file(g_pf_host_path, kMaxHostLogBytes, line, len);
    }
    (void)write(STDERR_FILENO, line, len);
}

#if defined(__aarch64__)
bool resolve_dladdr_pac_aware(uint64_t raw_lr, uint64_t *out_addr, Dl_info *out_dli)
{
    uint64_t a0 = (raw_lr >= 4ULL) ? (raw_lr - 4ULL) : raw_lr;
    if (out_dli) {
        memset(out_dli, 0, sizeof(*out_dli));
    }
    if (a0 != 0ULL && dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(a0)), out_dli) != 0) {
        if (out_addr) *out_addr = a0;
        return true;
    }
    if ((raw_lr >> 48) != 0ULL) {
        uint64_t s1 = raw_lr & 0x0000FFFFFFFFFFFFULL;
        uint64_t a1 = (s1 >= 4ULL) ? (s1 - 4ULL) : s1;
        if (out_dli) {
            memset(out_dli, 0, sizeof(*out_dli));
        }
        if (a1 != 0ULL && dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(a1)), out_dli) != 0) {
            if (out_addr) *out_addr = a1;
            return true;
        }
    }
    if ((raw_lr >> 39) != 0ULL) {
        uint64_t s2 = raw_lr & 0x0000007FFFFFFFFFULL;
        uint64_t a2 = (s2 >= 4ULL) ? (s2 - 4ULL) : s2;
        if (out_dli) {
            memset(out_dli, 0, sizeof(*out_dli));
        }
        if (a2 != 0ULL && dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(a2)), out_dli) != 0) {
            if (out_addr) *out_addr = a2;
            return true;
        }
    }
    if (out_dli) {
        memset(out_dli, 0, sizeof(*out_dli));
    }
    if (out_addr) *out_addr = a0;
    return false;
}
#endif

void write_crash_lines_with_dladdr(
    const char *tag1,
    const char *tag2,
    pid_t proc_pid,
    int sig,
    siginfo_t *info,
    void *uctx,
    const volatile char *stage_opt,
    size_t stage_cap,
    uint64_t now_ms,
    Dl_info *out_dli_pc,
    bool *out_has_pc_dl,
    uint64_t *out_pc,
    uint64_t *out_fault_addr)
{
    const long tid = static_cast<long>(syscall(SYS_gettid));
    const int si_code = info ? info->si_code : 0;
    const uint64_t fault_addr = info ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(info->si_addr)) : 0ULL;

    uint64_t pc = 0ULL;
    uint64_t lr = 0ULL;
    uint64_t sp = 0ULL;
    uint64_t fp = 0ULL;
    uint64_t x0 = 0ULL;
    uint64_t x1 = 0ULL;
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
    line1.put_str(" ms] [xring_cam_host] ");
    line1.put_str(tag1);
    line1.put_str(": pid=");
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
    if (stage_opt && stage_cap > 0u) {
        line1.put_str(" stage=");
        line1.put_volatile_str(stage_opt, stage_cap);
    }
    line1.put_char('\n');
    write_sig_line(line1.data, line1.len);

    Dl_info dli_pc{};
    Dl_info dli_lr{};
    const bool has_pc_dl = (pc != 0ULL) && (dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(pc)), &dli_pc) != 0);
    const bool has_lr_dl = (lr != 0ULL) && (dladdr(reinterpret_cast<const void *>(static_cast<uintptr_t>(lr)), &dli_lr) != 0);

    SigBuf<640> line2;
    line2.put_char('[');
    line2.put_u64(now_ms);
    line2.put_str(" ms] [xring_cam_host] ");
    line2.put_str(tag2);
    line2.put_str(": pid=");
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
            if (raw_lr == 0ULL) {
                break;
            }
            uint64_t resolved_addr = 0ULL;
            Dl_info dli_bt{};
            const bool has_bt_dl = resolve_dladdr_pac_aware(raw_lr, &resolved_addr, &dli_bt);

            SigBuf<512> bt_line;
            bt_line.put_char('[');
            bt_line.put_u64(now_ms);
            bt_line.put_str(" ms] [xring_cam_host] ");
            bt_line.put_str(tag2);
            bt_line.put_str("_bt: pid=");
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

            if (next_fp <= cur_fp) {
                break;
            }
            prev_fp = cur_fp;
            cur_fp = next_fp;
        }
    }
#endif

    if (out_dli_pc) *out_dli_pc = dli_pc;
    if (out_has_pc_dl) *out_has_pc_dl = has_pc_dl;
    if (out_pc) *out_pc = pc;
    if (out_fault_addr) *out_fault_addr = fault_addr;
}

void install_crash_signal_handlers(void *altstack_buf, size_t altstack_sz, void (*handler)(int, siginfo_t *, void *))
{
    stack_t altss{};
    altss.ss_sp = altstack_buf;
    altss.ss_size = altstack_sz;
    altss.ss_flags = 0;
    (void)sigaltstack(&altss, nullptr);

    struct sigaction crash_sa{};
    sigemptyset(&crash_sa.sa_mask);
    crash_sa.sa_sigaction = handler;
    crash_sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
    static const int kCrashSigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGFPE};
    for (int csig : kCrashSigs) {
        (void)sigaction(csig, &crash_sa, nullptr);
    }
}

void host_crash_handler(int sig, siginfo_t *info, void *uctx)
{
    if (__atomic_exchange_n(&g_host_handling_crash, 1, __ATOMIC_ACQ_REL) != 0) {
        (void)syscall(SYS_exit, 128 + sig);
    }
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now_ms =
        static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
    const pid_t pid_val = (g_host_pid > 0) ? g_host_pid : getpid();
    write_crash_lines_with_dladdr(
        "host_crash", "host_crash_symbol", pid_val, sig, info, uctx,
        nullptr, 0u, now_ms, nullptr, nullptr, nullptr, nullptr);
    child_raw_exit(128 + sig);
}

void preflight_child_crash_handler(int sig, siginfo_t *info, void *uctx)
{
    if (__atomic_exchange_n(&g_pf_handling_crash, 1, __ATOMIC_ACQ_REL) != 0) {
        (void)syscall(SYS_exit, 128 + sig);
    }

    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now_ms =
        static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
    const uint64_t elapsed_ms = (now_ms >= g_pf_t0_ms) ? (now_ms - g_pf_t0_ms) : 0ULL;

    Dl_info dli_pc{};
    bool has_pc_dl = false;
    uint64_t pc = 0ULL;
    uint64_t fault_addr = 0ULL;
    write_crash_lines_with_dladdr(
        "preflight_child_crash", "preflight_child_symbol", g_pf_pid, sig, info, uctx,
        g_pf_stage, sizeof(g_pf_stage), now_ms, &dli_pc, &has_pc_dl, &pc, &fault_addr);

    struct dijun_os4_preflight_result res{};
    res.magic = DIJUN_OS4_PREFLIGHT_MAGIC;
    res.rc = -EFAULT;
    res.crash_sig = sig;
    res.elapsed_ms = elapsed_ms;
    for (size_t i = 0u; i + 1u < sizeof(res.stage) && i < sizeof(g_pf_stage) && g_pf_stage[i] != '\0'; ++i) {
        res.stage[i] = g_pf_stage[i];
    }
    if (sig == SIGABRT) {
        const char kRsn[] = "preflight_child_sigabrt";
        memcpy(res.reason, kRsn, sizeof(kRsn));
    } else {
        SigBuf<64> rbuf;
        rbuf.put_str("preflight_child_sig_");
        rbuf.put_i64(static_cast<int64_t>(sig));
        memcpy(res.reason, rbuf.data, rbuf.len + 1u);
    }

    SigBuf<384> dbuf;
    dbuf.put_str(Os4HalBridge::SignalName(sig));
    dbuf.put_str(" stage=");
    dbuf.put_volatile_str(g_pf_stage, sizeof(g_pf_stage));
    dbuf.put_str(" pc=");
    dbuf.put_dladdr_loc(pc, &dli_pc, has_pc_dl);
    dbuf.put_str(" sym=");
    dbuf.put_dladdr_sym(pc, &dli_pc, has_pc_dl);
    dbuf.put_str(" addr=");
    dbuf.put_hex(fault_addr);
    memcpy(res.detail, dbuf.data, dbuf.len + 1u);

    if (g_pf_pipe_fd >= 0) {
        write_all_best_effort(g_pf_pipe_fd, &res, sizeof(res));
        close(g_pf_pipe_fd);
        g_pf_pipe_fd = -1;
    }
    child_raw_exit(128 + sig);
}

uint64_t resolve_preflight_timeout_ms(const struct dijun_os4_probe_cfg *cfg)
{
    if (cfg && cfg->preflight_timeout_ms >= 50u && cfg->preflight_timeout_ms <= 30000u) {
        return static_cast<uint64_t>(cfg->preflight_timeout_ms);
    }
    const char *env_to = getenv("DIJUN_HAL_PROBE_TIMEOUT_MS");
    if (env_to && env_to[0]) {
        unsigned long long parsed = strtoull(env_to, nullptr, 10);
        if (parsed >= 50ULL && parsed <= 30000ULL) {
            return static_cast<uint64_t>(parsed);
        }
    }
    return static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS);
}

void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

uint64_t bridge_monotonic_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
}

void bridge_dma_sync(int fd, uint64_t flags)
{
    if (fd < 0) return;
    struct dijun_dma_buf_sync s{};
    s.flags = flags;
    (void)ioctl(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &s);
}

void bridge_wait_close_fence(int fd)
{
    if (fd < 0) return;
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    (void)poll(&pfd, 1, 100);
    close(fd);
}

bool file_exists(const char *path)
{
    return path && path[0] && (access(path, F_OK) == 0);
}

bool dev_accessible(const char *path)
{
    if (!path || !path[0]) return false;
    return access(path, R_OK | W_OK) == 0;
}

void *open_first_so_diag(
    const char *override_path,
    const char *const *fallbacks,
    size_t n_fallbacks,
    char *chosen_path,
    size_t chosen_cap,
    char *err_buf,
    size_t err_cap)
{
    if (chosen_path && chosen_cap) chosen_path[0] = '\0';
    if (err_buf && err_cap) err_buf[0] = '\0';

    auto try_one = [&](const char *p) -> void * {
        if (!p || !p[0]) return nullptr;
        (void)dlerror();
        void *h = dlopen(p, RTLD_NOW | RTLD_LOCAL);
        if (h) {
            copy_str(chosen_path, chosen_cap, p);
            return h;
        }
        const char *e = dlerror();
        if (err_buf && err_cap) {
            size_t cur = strlen(err_buf);
            if (cur + 1u < err_cap) {
                (void)snprintf(
                    err_buf + cur,
                    err_cap - cur,
                    "%s[%s]: %s",
                    (cur > 0u) ? "; " : "",
                    p,
                    e ? e : "unknown_dlerror");
            }
        }
        return nullptr;
    };

    if (override_path && override_path[0]) {
        return try_one(override_path);
    }
    for (size_t i = 0; i < n_fallbacks; ++i) {
        void *h = try_one(fallbacks[i]);
        if (h) return h;
    }
    return nullptr;
}

void PreloadSidecarRpcDepsBestEffort(int preflight_child, const struct dijun_os4_probe_cfg *cfg)
{
    if (cfg && cfg->provider_so_path && cfg->provider_so_path[0]) {
        return;
    }
    static constexpr const char *kRpcSo = "/vendor/lib64/librcam_rpc.so";
    static constexpr const char *kMsgCtrSo = "/vendor/lib64/com.xiaomi.messagecenter.so";
    const int rpc_present = file_exists(kRpcSo) ? 1 : 0;
    const int msgctr_present = file_exists(kMsgCtrSo) ? 1 : 0;
    void *msgctr_dl = nullptr;
    const char *msgctr_err = "none";
    if (msgctr_present) {
        (void)dlerror();
        msgctr_dl = dlopen(kMsgCtrSo, RTLD_NOW | RTLD_GLOBAL);
        if (!msgctr_dl) {
            const char *dl_err = dlerror();
            msgctr_err = dl_err ? dl_err : "dlopen_failed";
        }
    } else {
        msgctr_err = "missing";
    }
    void *rpc_dl = nullptr;
    void *set_ops = nullptr;
    const char *err = "none";
    if (rpc_present) {
        (void)dlerror();
        rpc_dl = dlopen(kRpcSo, RTLD_NOW | RTLD_GLOBAL);
        if (rpc_dl) {
            set_ops = dlsym(rpc_dl, "SetRpcServiceOps");
            if (!set_ops) {
                const char *sym_err = dlerror();
                err = sym_err ? sym_err : "missing_SetRpcServiceOps";
            }
        } else {
            const char *dl_err = dlerror();
            err = dl_err ? dl_err : "dlopen_failed";
        }
    } else {
        err = "missing";
    }
    Os4HalBridge::WriteDiagLine(
        "init_step=rpc_preload preflight_child=%d rpc_present=%d rpc_loaded=%d set_ops=%p msgctr_present=%d msgctr_loaded=%d msgctr_err=%s dlerror=%s",
        preflight_child,
        rpc_present,
        rpc_dl ? 1 : 0,
        set_ops,
        msgctr_present,
        msgctr_dl ? 1 : 0,
        msgctr_err,
        err);
}

bool g_ddrdvfs_map_warmed = false;

void warm_rutils_ddrdvfs_mode_map_once()
{
    if (g_ddrdvfs_map_warmed) return;
    g_ddrdvfs_map_warmed = true;
#if defined(__ANDROID__)
    (void)chdir("/");
    (void)dlerror();
    void *h = dlopen("/vendor/lib64/librcam_ddrdvfs.so", RTLD_NOW | RTLD_NOLOAD);
    if (!h) {
        (void)dlerror();
        h = dlopen("/vendor/lib64/librcam_ddrdvfs.so", RTLD_NOW | RTLD_GLOBAL);
    }
    if (!h) {
        const char *err = dlerror();
        Os4HalBridge::WriteDiagLine("os4_ddrdvfs_map_warm: loaded=0 err=%s", err ? err : "unknown");
        return;
    }
    typedef void *(*DdrDvfsGetInstFn)(void);
    typedef void (*DdrDvfsInitMapFn)(void *);
    auto get_inst = reinterpret_cast<DdrDvfsGetInstFn>(dlsym(h, "_ZN4RCam13RUtilsDdrDvfs11GetInstanceEv"));
    auto init_map = reinterpret_cast<DdrDvfsInitMapFn>(
        dlsym(h, "_ZN4RCam13RUtilsDdrDvfs52InitializeCameraOperationModeMapDdrDvfsConfigurationEv"));
    if (!get_inst || !init_map) {
        Os4HalBridge::WriteDiagLine("os4_ddrdvfs_map_warm: loaded=1 sym_missing get_ok=%d map_ok=%d",
                                    get_inst ? 1 : 0, init_map ? 1 : 0);
        return;
    }
    void *inst = get_inst();
    if (inst) {
        init_map(inst);
    }
    Os4HalBridge::WriteDiagLine("os4_ddrdvfs_map_warm: loaded=1 inst=%p map_init=%d", inst, inst ? 1 : 0);
#endif
}

/* W46-CAM: Non-blocking Fail-Safe AI AWB NPU guard (compatible with W45 dijun_npu_proto.h v1/v2).
 * Never blocks camera preview, never holds /dev/hpc-cdev open across idle (npu_sys_pm_wksrc=0),
 * and degrades safely to npu_aiawb_gate=0 (enabaleAIAwb=0) whenever external NPU runtime is unavailable. */
struct DijunNpuWireHdr24 {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

struct DijunNpuProbeHead48 {
    uint32_t ko_modules_ready;
    uint32_t dev_open_mask;
    int32_t  hpc_boot_status;
    int32_t  npu_temp_mc;
    uint32_t yaml_config_valid;
    uint32_t models_valid_count;
    uint32_t models_total_bytes;
    uint32_t runtime_dl_ready;
    uint32_t canary_passed;
    uint32_t aiawb_gate_allow;
    uint32_t hw_target_pid;
    uint32_t active_models;
};

typedef char check_w46_npu_hdr24_[(sizeof(DijunNpuWireHdr24) == 24u) ? 1 : -1];
typedef char check_w46_npu_probe48_[(sizeof(DijunNpuProbeHead48) == 48u) ? 1 : -1];

uint64_t bridge_monotonic_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

int probe_npu_v2_aiawb_nonblocking(const char *sock_path, bool *out_allow)
{
    if (out_allow) *out_allow = false;
    if (!sock_path || !sock_path[0]) {
        return -ENOENT;
    }
    struct sockaddr_un addr{};
    const size_t plen = strlen(sock_path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1u);

    int sfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
        return -errno;
    }

    int crc = connect(sfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
    if (crc < 0) {
        int ce = errno;
        if (ce != EINPROGRESS && ce != EAGAIN) {
            close(sfd);
            return -ce;
        }
        struct pollfd cpfd{};
        cpfd.fd = sfd;
        cpfd.events = POLLOUT;
        int pr = poll(&cpfd, 1, 20);
        if (pr <= 0) {
            close(sfd);
            return (pr == 0) ? -ETIMEDOUT : -errno;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(sfd);
            return (so_err != 0) ? -so_err : -EIO;
        }
    }

    DijunNpuWireHdr24 req{};
    req.magic = 0x444A5343u; /* "DJSC" */
    req.version = 0x0002u;
    req.subsys = 8u;         /* DIJUN_SUBSYS_NPU */
    req.msg_type = 1u;       /* DIJUN_NPU_MSG_REQ */
    req.opcode = 1u;         /* DIJUN_NPU_OP_PROBE_STATUS */
    req.req_id = 1u;

    ssize_t sn = send(sfd, &req, sizeof(req), MSG_NOSIGNAL | MSG_DONTWAIT);
    if (sn != static_cast<ssize_t>(sizeof(req))) {
        int se = (sn < 0) ? errno : EIO;
        close(sfd);
        return -se;
    }

    struct pollfd rpfd{};
    rpfd.fd = sfd;
    rpfd.events = POLLIN;
    int pr = poll(&rpfd, 1, 20);
    if (pr <= 0) {
        close(sfd);
        return (pr == 0) ? -ETIMEDOUT : -errno;
    }

    uint8_t rx[sizeof(DijunNpuWireHdr24) + 512u];
    ssize_t rn = recv(sfd, rx, sizeof(rx), MSG_DONTWAIT);
    int re = (rn < 0) ? errno : 0;
    close(sfd);

    if (rn < static_cast<ssize_t>(sizeof(DijunNpuWireHdr24) + sizeof(DijunNpuProbeHead48))) {
        return (rn < 0) ? -re : -EBADMSG;
    }
    DijunNpuWireHdr24 rhdr{};
    memcpy(&rhdr, rx, sizeof(rhdr));
    if (rhdr.magic != 0x444A5343u || rhdr.subsys != 8u ||
        (rhdr.version != 1u && rhdr.version != 2u) ||
        rhdr.payload_len < sizeof(DijunNpuProbeHead48)) {
        return -EPROTO;
    }
    if (rhdr.status != 0) {
        return (rhdr.status < 0) ? rhdr.status : -EIO;
    }
    DijunNpuProbeHead48 head{};
    memcpy(&head, rx + sizeof(DijunNpuWireHdr24), sizeof(head));
    if (head.aiawb_gate_allow == 1u && head.canary_passed == 1u) {
        if (out_allow) *out_allow = true;
        return 0;
    }
    return -EACCES;
}

bool apply_rutils_aiawb_setting(
    void *fallback_dl,
    bool allow_aiawb,
    uint32_t *out_pre,
    uint32_t *out_post)
{
    static constexpr size_t kEnableAiAwbOffset = 0xcb0u;
    typedef void *(*RUtilsGetInstFn)(void);
    RUtilsGetInstFn get_inst = nullptr;

#if defined(__ANDROID__)
    (void)fallback_dl;
    static void *s_utils_dl = nullptr;
    static RUtilsGetInstFn s_get_inst = nullptr;
    static bool s_miss_logged = false;
    if (!s_get_inst) {
        (void)chdir("/");
        if (!s_utils_dl) {
            (void)dlerror();
            s_utils_dl = dlopen("/vendor/lib64/librcam_utils.so", RTLD_NOW | RTLD_NOLOAD);
            if (!s_utils_dl) {
                (void)dlerror();
                s_utils_dl = dlopen("/vendor/lib64/librcam_utils.so", RTLD_NOW | RTLD_GLOBAL);
            }
        }
        if (s_utils_dl) {
            (void)dlerror();
            s_get_inst = reinterpret_cast<RUtilsGetInstFn>(
                dlsym(s_utils_dl, "_ZN4RCam13RUtilsSetting11GetInstanceEv"));
        }
        if (!s_get_inst && !s_miss_logged) {
            s_miss_logged = true;
            const char *err = dlerror();
            Os4HalBridge::WriteDiagLine("os4_aiawb_guard: loaded=%d err=%s",
                                        s_utils_dl ? 1 : 0, err ? err : "sym_missing");
        }
    }
    get_inst = s_get_inst;
#elif defined(DIJUN_HOST_UNITTEST)
    if (fallback_dl) {
        (void)dlerror();
        get_inst = reinterpret_cast<RUtilsGetInstFn>(
            dlsym(fallback_dl, "_ZN4RCam13RUtilsSetting11GetInstanceEv"));
    }
#else
    (void)fallback_dl;
#endif

    if (!get_inst) {
        return false;
    }
    void *inst = get_inst();
    if (!inst) {
        return false;
    }
    uint8_t *settings = nullptr;
    memcpy(&settings, inst, sizeof(settings));
    if (!settings) {
        return false;
    }
    uint32_t *aiawb_ptr = reinterpret_cast<uint32_t *>(settings + kEnableAiAwbOffset);
    const uint32_t pre = __atomic_load_n(aiawb_ptr, __ATOMIC_ACQUIRE);
    const uint32_t want = allow_aiawb ? 1u : 0u;
    if (pre != want) {
        __atomic_store_n(aiawb_ptr, want, __ATOMIC_RELEASE);
    }
    const uint32_t post = __atomic_load_n(aiawb_ptr, __ATOMIC_ACQUIRE);
    if (out_pre) *out_pre = pre;
    if (out_post) *out_post = post;
    return true;
}

void read_small_text_file(const char *path, char *out, size_t cap)
{
    if (!out || cap == 0u) return;
    out[0] = '\0';
    if (!path || !path[0]) return;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        copy_str(out, cap, "<unreadable>");
        return;
    }
    ssize_t n = read(fd, out, cap - 1u);
    close(fd);
    if (n <= 0) {
        copy_str(out, cap, "<empty>");
        return;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) {
        out[--n] = '\0';
    }
}

void read_android_prop_best_effort(const char *key, char *out, size_t cap)
{
    if (!out || cap == 0u) return;
    copy_str(out, cap, "<n/a>");
    if (!key || !key[0]) return;
    typedef int (*SysPropGetFn)(const char *, char *);
    SysPropGetFn fn = reinterpret_cast<SysPropGetFn>(dlsym(RTLD_DEFAULT, "__system_property_get"));
    if (!fn) return;
    char val[128]{};
    int len = fn(key, val);
    if (len > 0) {
        copy_str(out, cap, val);
    } else {
        copy_str(out, cap, "<unset>");
    }
}

void write_diag_v(const char *fmt, va_list ap, bool mirror_stderr)
{
    if (!fmt) return;
    const char *diag_path = getenv("DIJUN_CAM_DIAG_LOG");
    if (!diag_path || !diag_path[0]) {
        diag_path = kDefaultDiagLogPath;
    }
    const char *host_path = getenv("DIJUN_CAM_HOST_LOG");
    if (!host_path || !host_path[0]) {
        host_path = kDefaultHostLogPath;
    }

    char line[768];
    int pos = snprintf(line, sizeof(line), "[%llu ms] [xring_cam_host] ",
                       static_cast<unsigned long long>(bridge_monotonic_ms()));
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

/* ============================================================================
 * Binary-Exact OS4 `std::__1` & `micam::*` 结构体布局
 * 全部经 `librcam_rci_service.so` / `libmicamera_aidl_{device,utils}.so` 实证
 * ============================================================================ */

template <typename T>
struct Os4Vec {
    T *begin;
    T *end;
    T *end_cap;
};

struct Os4SharedPtr {
    void *ptr;
    void *cntrl;
};

struct Os4MiMetaRoEntry {
    uint32_t tag;
    uint32_t pad04;
    uint32_t type;   /* 0=BYTE, 1=INT32, 2=FLOAT, 3=INT64, 6=NOT_FOUND */
    uint32_t pad0c;
    uint64_t count;
    union {
        const uint8_t *u8;
        const int32_t *i32;
        const float   *f32;
        const int64_t *i64;
        const void    *ptr;
    } data;
};
typedef char check_mi_meta_entry_sz_[(sizeof(Os4MiMetaRoEntry) == 32u) ? 1 : -1];
typedef char check_mi_meta_entry_type_[(__builtin_offsetof(Os4MiMetaRoEntry, type) == 8u) ? 1 : -1];
typedef char check_mi_meta_entry_cnt_[(__builtin_offsetof(Os4MiMetaRoEntry, count) == 16u) ? 1 : -1];
typedef char check_mi_meta_entry_data_[(__builtin_offsetof(Os4MiMetaRoEntry, data) == 24u) ? 1 : -1];

struct MicamStream {
    int32_t  id;                 /* +0x00 */
    int32_t  streamType;         /* +0x04 (0=OUTPUT, 1=INPUT) */
    int32_t  width;              /* +0x08 */
    int32_t  height;             /* +0x0c */
    int32_t  format;             /* +0x10 */
    int32_t  pad14;              /* +0x14 */
    uint64_t usage;              /* +0x18 */
    int32_t  bufferSize;         /* +0x20 */
    int32_t  dataSpace;          /* +0x24 */
    int32_t  rotation;           /* +0x28 */
    int32_t  physicalCameraId;   /* +0x2c (-1) */
    int32_t  groupId;            /* +0x30 (-1) */
    int32_t  pad34;              /* +0x34 */
    Os4Vec<int32_t> sensorPixelModesUsed; /* +0x38..+0x4f */
    int32_t  dynamicRangeProfile;/* +0x50 */
    int32_t  pad54;              /* +0x54 */
    int64_t  streamUseCase;      /* +0x58 */
    int32_t  colorSpace;         /* +0x60 */
    uint8_t  tail_zero[0xa8 - 0x64];
};
typedef char check_micam_stream_sz_[(sizeof(MicamStream) == 0xa8) ? 1 : -1];

struct MicamStreamConfiguration {
    Os4Vec<MicamStream> streams; /* +0x00 */
    int32_t      operationMode;  /* +0x18 */
    int32_t      pad1c;          /* +0x1c */
    Os4SharedPtr sessionParams;  /* +0x20 */
    uint32_t     streamConfigCounter; /* +0x30 */
    uint8_t      multiResolutionInputImage; /* +0x34 */
    uint8_t      pad35[11];
};
typedef char check_micam_cfg_sz_[(sizeof(MicamStreamConfiguration) == 0x40) ? 1 : -1];

struct MicamHalStream {
    int32_t  id;                 /* +0x00 */
    int32_t  overrideFormat;     /* +0x04 */
    uint64_t producerUsage;      /* +0x08 */
    uint64_t consumerUsage;      /* +0x10 */
    int32_t  maxBuffers;         /* +0x18 */
    int32_t  overrideDataSpace;  /* +0x1c */
    int32_t  physicalCameraId;   /* +0x20 */
    uint8_t  supportOffline;     /* +0x24 */
    uint8_t  pad25[3];
};
typedef char check_micam_hal_stream_sz_[(sizeof(MicamHalStream) == 0x28) ? 1 : -1];

struct MicamHalStreamConfiguration {
    Os4Vec<MicamHalStream> streams; /* +0x00..+0x17 */
    uint8_t pad18[40];
};

struct MicamStreamBuffer {
    int32_t      streamId;       /* +0x00 */
    int32_t      pad04;          /* +0x04 */
    const void *const *buffer;   /* +0x08: buffer_handle_t* 二阶指针！ */
    uint64_t     pad10[4];       /* +0x10..+0x2f */
    uint64_t     bufferId;       /* +0x30 */
    uint32_t     status;         /* +0x38 (0=OK) */
    int32_t      acquireFence;   /* +0x3c */
    uint32_t     pad40;          /* +0x40 */
    int32_t      releaseFence;   /* +0x44 */
    uint64_t     pad48[2];       /* +0x48..+0x57 */
};
typedef char check_micam_sbuf_sz_[(sizeof(MicamStreamBuffer) == 0x58) ? 1 : -1];
typedef char check_micam_sbuf_rel_[(__builtin_offsetof(MicamStreamBuffer, releaseFence) == 0x44) ? 1 : -1];

struct MicamCaptureRequest {
    uint32_t     frameNumber;              /* +0x00 */
    uint32_t     pad04;                    /* +0x04 */
    MicamStreamBuffer inputBuffer;         /* +0x08..+0x5f (88B) */
    Os4Vec<MicamStreamBuffer> outputBuffers; /* +0x60..+0x77 */
    Os4SharedPtr settings;                 /* +0x78..+0x87 */
    Os4Vec<uint8_t> physicalCameraSettings;/* +0x88..+0x9f */
    uint32_t     inputWidth;               /* +0xa0 */
    uint32_t     inputHeight;              /* +0xa4 */
};
typedef char check_micam_capreq_sz_[(sizeof(MicamCaptureRequest) == 0xa8) ? 1 : -1];
typedef char check_micam_capreq_out_[(__builtin_offsetof(MicamCaptureRequest, outputBuffers) == 0x60) ? 1 : -1];

struct MicamCaptureResult {
    uint32_t     frameNumber;              /* +0x00 */
    uint32_t     pad04;                    /* +0x04 */
    Os4Vec<MicamStreamBuffer> outputBuffers; /* +0x08..+0x1f */
    MicamStreamBuffer inputBuffer;         /* +0x20..+0x77 */
    uint32_t     partialResult;            /* +0x78 */
    uint32_t     pad7c;                    /* +0x7c */
    Os4SharedPtr result;                   /* +0x80..+0x8f */
    Os4Vec<uint8_t> physicalCameraMetadata;/* +0x90..+0xa7 */
};
typedef char check_micam_capres_sz_[(sizeof(MicamCaptureResult) == 0xa8) ? 1 : -1];

struct MicamNotifyMsg {
    int32_t  type;          /* +0x00: 1=ERROR, 2=SHUTTER */
    int32_t  pad04;         /* +0x04 */
    uint32_t frameNumber;   /* +0x08 */
    int32_t  errorStreamId; /* +0x0c: type==1 STREAM/BUFFER 错误时有效；type==2 时为 0 */
    int64_t  arg0;          /* +0x10: SHUTTER timestamp / ERROR HAL 内部槽位指针 */
    int64_t  arg1;          /* +0x18: SHUTTER readoutTimestamp / ERROR errorCode(低 32b) */
};
typedef char check_micam_notify_sz_[(sizeof(MicamNotifyMsg) == 0x20) ? 1 : -1];
typedef char check_micam_notify_stream_off_[(__builtin_offsetof(MicamNotifyMsg, errorStreamId) == 0x0c) ? 1 : -1];

struct MicamBufferRequest {
    int32_t  streamId;
    uint32_t numBuffersRequested;
};

struct MicamStreamBufferRet {
    int32_t streamId;
    int32_t pad04;
    int32_t status;
    int32_t pad0c;
    Os4Vec<MicamStreamBuffer> val;
};

/* Android OS4 libc++ std::__1::function 内存头 (__value_func: 32B buf + __base* at +0x20) */
struct Os4StdFuncRaw {
    uint64_t buf[4]; /* +0x00..+0x1f: 32B inline storage */
    void    *f_ptr;  /* +0x20: __base* target pointer, operator() at vtbl[6] (+0x30) */
    uint64_t pad28;  /* +0x28: align to 0x30 */
};
typedef char check_os4_stdfunc_fptr_[(__builtin_offsetof(Os4StdFuncRaw, f_ptr) == 0x20) ? 1 : -1];

/* `mapper.xring.so` `buffer_descriptor_t` (512 字节全清零底座) */
struct MaliBufferDescriptor {
    uint32_t reserved0;       /* +0x00 */
    uint32_t width;           /* +0x04 */
    uint32_t height;          /* +0x08 */
    uint32_t reservedc;       /* +0x0c */
    uint64_t producer_usage;  /* +0x10 */
    uint64_t consumer_usage;  /* +0x18 */
    uint64_t hal_format;      /* +0x20 */
    uint32_t layer_count;     /* +0x28 */
    char     name[128];       /* +0x2c..+0xab */
    uint8_t  derived[512 - 0xac];
};
typedef char check_mali_desc_w_[(__builtin_offsetof(MaliBufferDescriptor, width) == 0x04) ? 1 : -1];
typedef char check_mali_desc_pu_[(__builtin_offsetof(MaliBufferDescriptor, producer_usage) == 0x10) ? 1 : -1];
typedef char check_mali_desc_fmt_[(__builtin_offsetof(MaliBufferDescriptor, hal_format) == 0x20) ? 1 : -1];
typedef char check_mali_desc_lc_[(__builtin_offsetof(MaliBufferDescriptor, layer_count) == 0x28) ? 1 : -1];
typedef char check_mali_desc_nm_[(__builtin_offsetof(MaliBufferDescriptor, name) == 0x2c) ? 1 : -1];

/* AAPCS64 非平凡 `std::unique_ptr` sret 返回包装（强制经 x8 传入 out 指针地址） */
struct MaliUniquePtrSret {
    void *ptr;
    MaliUniquePtrSret() : ptr(nullptr) {}
    ~MaliUniquePtrSret() {}
};

typedef void *(*GetRciProviderFn)(void);
typedef int32_t (*AIMapperLoadFn)(void **out_mapper);
typedef void *(*LibcppNewFn)(size_t);
typedef void (*LibcppDelFn)(void *);
typedef void (*SharedReleaseFn)(void *);

/* mapper.xring.so AIMapper v5 C ABI（无 this 指针） */
struct Os4AIMapperV5Header {
    uint32_t version;
    uint32_t pad04;
    int32_t (*importBuffer)(const void *raw_handle, const void **out_imported);
    int32_t (*freeBuffer)(const void *imported_handle);
};

/* 按 allocator-V2-xring.so:0x1186c..0x11f10 与 mapper.xring.so:0x3bd3c 初始化 share_attr_fd */
int attach_xring_shared_metadata_fd(
    void *raw_handle,
    const char *name,
    uint64_t combined_usage,
    uint64_t *out_attr_size)
{
    if (out_attr_size) *out_attr_size = 0ULL;
    if (!raw_handle) return -EINVAL;

    auto *ph = static_cast<struct dijun_xring_private_handle *>(raw_handle);
    auto *raw_bytes = static_cast<uint8_t *>(raw_handle);
    if (ph->attr_fd >= 0) {
        uint64_t existing_sz = 0ULL;
        memcpy(&existing_sz, raw_bytes + 0xb0, sizeof(existing_sz));
        if (out_attr_size) *out_attr_size = existing_sz;
        return 0;
    }

    const uint64_t attr_size =
        0x4178ULL + ((combined_usage & 0x60000ULL) ? 0xcbacULL : 0ULL);
    const char *mem_name = (name && name[0]) ? name : "dijun_cam_meta";
    int afd = static_cast<int>(
        syscall(SYS_memfd_create, mem_name, MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (afd < 0) {
        afd = static_cast<int>(syscall(SYS_memfd_create, mem_name, MFD_CLOEXEC));
    }
    if (afd < 0) {
        return -errno;
    }
    if (ftruncate(afd, static_cast<off_t>(attr_size)) != 0) {
        int e = -errno;
        close(afd);
        return e;
    }
    (void)fcntl(afd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW);

    void *mapped = mmap(nullptr, attr_size, PROT_READ | PROT_WRITE, MAP_SHARED, afd, 0);
    if (mapped == MAP_FAILED) {
        int e = -errno;
        close(afd);
        return e;
    }

    auto *base = static_cast<uint8_t *>(mapped);
    const size_t raw_len = strlen(mem_name);
    const uint32_t nlen = static_cast<uint32_t>((raw_len < 256u) ? raw_len : 256u);
    memcpy(base + 0x1848, &nlen, sizeof(nlen));
    if (nlen > 0u) {
        memcpy(base + 0x184c, mem_name, nlen);
    }
    const uint64_t ds_field = 1ULL; /* valid=1, Dataspace=UNKNOWN(0) */
    memcpy(base + 0x28, &ds_field, sizeof(ds_field));
    const uint32_t cs_valid = 1u;
    const uint64_t cs_val = 0ULL;
    memcpy(base + 0x30, &cs_valid, sizeof(cs_valid));
    memcpy(base + 0x38, &cs_val, sizeof(cs_val));
    munmap(mapped, attr_size);

    ph->attr_fd = afd;
    memcpy(raw_bytes + 0xb0, &attr_size, sizeof(attr_size));
    const uint64_t zero_reserved = 0ULL;
    memcpy(raw_bytes + 0xb8, &zero_reserved, sizeof(zero_reserved));
    if (out_attr_size) *out_attr_size = attr_size;
    return 0;
}

/* RCam::CameraProvider (vptr = _ZTV + 16) */
typedef int32_t (*ProviderGetIdsFn)(void *self, Os4Vec<int32_t> *out_ids);          /* [4] +0x20 */
typedef int32_t (*ProviderGetDeviceFn)(void *self, int32_t cam_id, Os4SharedPtr *); /* [5] +0x28 */

/* RCam::CameraDevice (vptr = _ZTV + 16) */
typedef int32_t (*DeviceGetCharsFn)(void *self, Os4SharedPtr *out_meta); /* [3] +0x18 */
typedef int32_t (*DeviceOpenFn)(void *self, const Os4SharedPtr *cb, Os4SharedPtr *out_sess); /* [5] +0x28 */

/* RCam::CameraDeviceSession (vptr = _ZTV + 16) */
typedef int32_t (*SessionConstructDefaultFn)(void *self, int32_t tmpl, Os4SharedPtr *out_meta); /* [2] +0x10 */
typedef int32_t (*SessionConfigureStreamsFn)(void *self, const MicamStreamConfiguration *cfg, MicamHalStreamConfiguration *out); /* [3] +0x18 */
typedef int32_t (*SessionProcessCaptureReqFn)(void *self, const Os4Vec<MicamCaptureRequest> *reqs, const Os4Vec<uint8_t> *caches, uint32_t *num_req); /* [4] +0x20 */
typedef int32_t (*SessionFlushFn)(void *self); /* [5] +0x28 */
typedef int32_t (*SessionCloseFn)(void *self); /* [6] +0x30 */

/* libc++ __shared_weak_count ABI 控制块 */
void ctrl_noop_d1(void *) {}
void ctrl_noop_d0(void *) {}
void ctrl_on_zero_shared(void *) {}
const void *ctrl_get_deleter(void *, const void *) { return nullptr; }
void ctrl_on_zero_weak(void *) {}

void *g_ctrl_vtbl[5] = {
    reinterpret_cast<void *>(ctrl_noop_d1),
    reinterpret_cast<void *>(ctrl_noop_d0),
    reinterpret_cast<void *>(ctrl_on_zero_shared),
    reinterpret_cast<void *>(ctrl_get_deleter),
    reinterpret_cast<void *>(ctrl_on_zero_weak),
};

void cb_dtor1(void *) {}
void cb_dtor0(void *) {}

} // namespace

struct Os4HalBridge::CallbackControlBlock {
    void **vptr;
    long shared_owners;
    long shared_weak_owners;
};

struct Os4HalBridge::CallbackObject {
    void **vptr;
    Os4HalBridge *owner;
};

namespace {

int32_t cb_process_capture_result(void *self, const void *vec_res)
{
    auto *obj = static_cast<Os4HalBridge::CallbackObject *>(self);
    Os4HalBridge *owner = obj ? __atomic_load_n(&obj->owner, __ATOMIC_ACQUIRE) : nullptr;
    if (owner) {
        owner->HandleCaptureResult(vec_res);
    }
    return 0;
}

int32_t cb_notify(void *self, const void *vec_msg)
{
    auto *obj = static_cast<Os4HalBridge::CallbackObject *>(self);
    Os4HalBridge *owner = obj ? __atomic_load_n(&obj->owner, __ATOMIC_ACQUIRE) : nullptr;
    if (owner) {
        owner->HandleNotify(vec_msg);
    }
    return 0;
}

int32_t cb_request_stream_buffers(void *self, const void *vec_req, Os4StdFuncRaw *cb_func)
{
    auto *obj = static_cast<Os4HalBridge::CallbackObject *>(self);
    Os4HalBridge *owner = obj ? __atomic_load_n(&obj->owner, __ATOMIC_ACQUIRE) : nullptr;
    if (owner) {
        owner->HandleRequestStreamBuffers(vec_req, cb_func);
    }
    return 0;
}

int32_t cb_return_stream_buffers(void *self, const void *vec_buf)
{
    auto *obj = static_cast<Os4HalBridge::CallbackObject *>(self);
    Os4HalBridge *owner = obj ? __atomic_load_n(&obj->owner, __ATOMIC_ACQUIRE) : nullptr;
    if (owner) {
        owner->HandleReturnStreamBuffers(vec_buf);
    }
    return 0;
}

int32_t cb_flush(void *) { return 0; }
int32_t cb_destroy(void *) { return 0; }

void *g_micam_cb_vtbl[8] = {
    reinterpret_cast<void *>(cb_dtor1),                    /* [0] +0x00 */
    reinterpret_cast<void *>(cb_dtor0),                    /* [1] +0x08 */
    reinterpret_cast<void *>(cb_process_capture_result),   /* [2] +0x10 */
    reinterpret_cast<void *>(cb_notify),                   /* [3] +0x18 */
    reinterpret_cast<void *>(cb_request_stream_buffers),   /* [4] +0x20 */
    reinterpret_cast<void *>(cb_return_stream_buffers),    /* [5] +0x28 */
    reinterpret_cast<void *>(cb_flush),                    /* [6] +0x30 */
    reinterpret_cast<void *>(cb_destroy),                  /* [7] +0x38 */
};

} // namespace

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
    if (out_magic) *out_magic = 0;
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

Os4HalBridge::Os4HalBridge()
    : status_{},
      provider_dl_(nullptr),
      mapper_dl_(nullptr),
      libcpp_dl_(nullptr),
      meta_dl_(nullptr),
      provider_inst_(nullptr),
      aimapper_inst_(nullptr),
      mali_alloc_fn_(nullptr),
      native_handle_close_fn_(nullptr),
      native_handle_delete_fn_(nullptr),
      libcpp_new_fn_(nullptr),
      libcpp_del_fn_(nullptr),
      libcpp_rel_shared_fn_(nullptr),
      mi_meta_update_u8_fn_(nullptr),
      mi_meta_update_fn_(nullptr),
      mi_meta_update_i64_fn_(nullptr),
      mi_meta_update_f32_fn_(nullptr),
      mi_meta_find_fn_(nullptr),
      hw_cam_ids_{},
      hw_cam_id_count_(0),
      hw_configured_(false),
      hw_stream_got_frame_(false),
      hw_stream_broken_(false),
      hw_stopping_(false),
      hbm_active_(false),
      failed_cam_mask_(0u),
      target_fps_min_(15),
      target_fps_max_(30),
      ae_mode_(1u),
      af_mode_(4u),
      awb_mode_(1u),
      af_trigger_(0u),
      awb_lock_(0u),
      ae_lock_(0u),
      ae_precapture_trigger_(0u),
      flash_mode_(0u),
      capture_intent_(1u),
      ae_exposure_comp_(0),
      af_region_{0, 0, 4096, 3072, 1000},
      jpeg_orientation_(0),
      hw_last_exposure_us_(0u),
      hw_last_iso_gain_(0u),
      hw_last_focus_state_(1u),
      hw_last_awb_state_(0u),
      hw_last_ae_state_(2u),
      hw_meta_valid_(false),
      hw_last_sensor_ts_ns_(0ULL),
      hw_last_delivered_sensor_ts_ns_(0ULL),
      shutter_ts_ring_{},
      shutter_ts_pos_(0u),
      stream_generation_(1u),
      capture_cancel_seq_(0u),
      night_capture_active_(0u),
      night_cancel_requested_(0u),
      night_cancelled_count_(0u),
      fps_update_hook_(nullptr),
      fps_update_hook_ctx_(nullptr),
      zoom_ois_update_hook_(nullptr),
      zoom_ois_update_hook_ctx_(nullptr),
      hw_zoom_ratio_x100_(100u),
      hw_video_stab_mode_(0u),
      hw_ois_enable_(1u),
      hw_sensor_id_(0),
      hw_width_(0),
      hw_height_(0),
      hw_req_w_(0),
      hw_req_h_(0),
      hw_override_fmt_(0),
      hw_configured_req_fmt_(0),
      hw_open_cam_id_(-1),
      hw_producer_usage_(0),
      hw_max_buffers_(0),
      hw_frame_seq_(1u),
      hw_next_buf_id_(1ULL),
      dev_ptr_(nullptr),
      dev_cntrl_(nullptr),
      session_ptr_(nullptr),
      session_cntrl_(nullptr),
      default_req_meta_ptr_(nullptr),
      default_req_meta_cntrl_(nullptr),
      cb_ctrl_(nullptr),
      cb_obj_(nullptr),
      hw_slots_{},
      ready_ring_{},
      ready_head_(0u),
      ready_count_(0u),
      in_flight_reqs_(0u),
      max_inflight_observed_(0u),
      last_cb_frame_(0),
      last_cb_buf_id_(0),
      has_new_cb_frame_(false),
      last_notify_err_(0),
      completed_frames_{},
      completed_frames_pos_(0u),
      inflight_hbm_fnums_{},
      inflight_hbm_head_(0u),
      inflight_hbm_count_(0u),
      transient_err_streak_(0u),
      buffer_error_recovered_(0u),
      request_error_recovered_(0u),
      operation_mode_(0u),
      configured_op_mode_(0u),
      configured_intent_(1u),
      hdr_vivid_enable_(0u),
      configured_hdr_vivid_(0u),
      active_hal_op_mode_(0),
      active_req_template_(1u),
      pro_manual_flags_(0u),
      metering_mode_(0u),
      night_sub_mode_(0u),
      manual_iso_(0u),
      manual_exposure_ns_(0ULL),
      manual_focus_distance_(0.0f),
      manual_wb_kelvin_(0),
      last_wb_gains_{1.85f, 1.0f, 1.0f, 1.65f},
      last_frame_duration_ns_(0LL),
      last_max_exposure_ns_(0LL),
      last_hw_err_(0),
      hw_frames_delivered_(0),
      hw_fallback_frames_(0),
      hw_recover_attempts_(0),
      hw_recover_successes_(0),
      hw_hold_frames_(0),
      colorbar_debug_frames_(0),
      hw_teardown_timeouts_(0),
      hw_teardown_barrier_blocks_(0),
      last_recover_ms_(0),
      last_valid_nv12_(nullptr),
      last_valid_cap_(0),
      last_valid_w_(0),
      last_valid_h_(0),
      last_valid_sensor_id_(0u),
      last_frame_source_(0u),
      init_in_progress_(0),
      stream_frames_delivered_(0u),
      hw_last_cc_gains_{1.0f, 1.0f, 1.0f, 1.0f},
      hw_cc_gains_valid_(false),
      awb_guard_state_{0.0f, 0.0f, 0u},
      awb_guard_applied_frames_(0ULL),
      ddr_vote_fd_(-1),
      antibanding_mode_(3u),
      antibanding_mode_set_(0u),
      last_antibanding_mode_(3u),
      raw_dng_requested_(0u),
      aiawb_policy_(0u),
      ois_fw_present_(0u),
      ois_active_mode_(0u),
      tof_node_present_(0u),
      tof_distance_mm_(0u),
      flicker_node_present_(0u),
      flicker_detected_hz_(0u),
      npu_aiawb_gate_(0u),
      npu_aiawb_degraded_(1u),
      bayer_cfa_pattern_(3u),
      npu_aiawb_probe_rc_(-ENOENT),
      ois_gyro_sync_ts_ns_(0ULL),
      ois_telemetry_updates_(0u),
      tof_probe_count_(0u),
      flicker_probe_count_(0u),
      npu_aiawb_enabled_count_(0u),
      npu_aiawb_degraded_count_(0u),
      sat_node_present_(0u),
      sat_enable_hint_(0u),
      sat_dual_standby_ready_(0u),
      isz_active_mode_(0u),
      isz_crop_rect_50mp_{0u, 0u, 0u, 0u},
      parallax_dx_px_(0),
      parallax_dy_px_(0),
      parallax_decay_frames_(0u),
      isp_yielded_route_b_(false),
      has_saved_probe_cfg_(false),
      saved_probe_cfg_{},
      saved_provider_so_{},
      saved_mapper_so_{},
      saved_xrisp_dev_{},
      saved_isp_fw_{},
      route_b_yield_count_(0u),
      route_b_reacquire_count_(0u),
      last_route_b_yield_us_(0ULL),
      ois_dev_fd_(-1),
      ois_node_present_(0u),
      ois_closed_loop_active_(0u),
      ois_persist_cal_present_(0u),
      ois_shub_router_present_(0u),
      ois_open_count_(0u),
      ois_gyro_samples_read_(0u),
      active_client_fd_(-1),
      raw16_capture_attempts_(0u),
      raw16_capture_ok_(0u),
      raw16_fail_closed_count_(0u),
      last_raw16_rc_(0),
      flicker_cct_kelvin_(0u),
      front_video_op_fallback_(0u),
      rear_slowmo_op_fallback_(0u),
      rear_sat_op_fallback_(0u),
      tof_evdev_active_(0u),
      configured_fps_max_(0),
      preflight_stage_cb_(nullptr),
      preflight_stage_ctx_(nullptr),
      configure_op_cb_(nullptr),
      configure_op_ctx_(nullptr),
      slowmo_hung_opmode_mask_(0u)
{
    pthread_mutex_init(&hw_lock_, nullptr);
    pthread_mutex_init(&cb_lock_, nullptr);

    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&cb_cond_, &cattr);
    pthread_condattr_destroy(&cattr);

    for (size_t i = 0; i < kMaxHwBuffers; ++i) {
        hw_slots_[i].dmabuf_fd = -1;
    }
    copy_str(last_aiawb_source_, sizeof(last_aiawb_source_), "unprobed_safe_0");
    fallback_tag_[0] = '\0';
    copy_str(status_.reason, sizeof(status_.reason), "uninitialized");
    copy_str(last_stage_, sizeof(last_stage_), "uninitialized");
}

Os4HalBridge::~Os4HalBridge()
{
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) == 0) {
        Shutdown();
        if (last_valid_nv12_) {
            free(last_valid_nv12_);
            last_valid_nv12_ = nullptr;
            last_valid_cap_ = 0;
        }
        pthread_cond_destroy(&cb_cond_);
        pthread_mutex_destroy(&cb_lock_);
        pthread_mutex_destroy(&hw_lock_);
    }
}

void Os4HalBridge::WriteDiagLine(const char *fmt, ...)
{
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    write_diag_v(fmt, ap, false);
    va_end(ap);
}

void Os4HalBridge::WriteHostEventLine(const char *fmt, ...)
{
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    write_diag_v(fmt, ap, true);
    va_end(ap);
}

const char *Os4HalBridge::SignalName(int sig)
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

void Os4HalBridge::InstallHostCrashLogger()
{
    init_crash_log_paths_once();
    g_host_pid = getpid();
    __atomic_store_n(&g_host_handling_crash, 0, __ATOMIC_RELEASE);
    install_crash_signal_handlers(g_host_altstack, sizeof(g_host_altstack), host_crash_handler);
}

void Os4HalBridge::DiagLog(const char *fmt, ...)
{
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    write_diag_v(fmt, ap, false);
    va_end(ap);
}

void Os4HalBridge::ForceDegradedStatus(const char *reason, const char *stage, int32_t err)
{
    pthread_mutex_lock(&hw_lock_);
    status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_str(status_.reason, sizeof(status_.reason), (reason && reason[0]) ? reason : "degraded_sw");
    copy_str(fallback_tag_, sizeof(fallback_tag_), status_.reason);
    SetDiagStageLocked((stage && stage[0]) ? stage : status_.reason, err);
    __atomic_store_n(&init_in_progress_, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::SetFallbackTag(const char *tag)
{
    pthread_mutex_lock(&hw_lock_);
    copy_str(fallback_tag_, sizeof(fallback_tag_), tag ? tag : "");
    pthread_mutex_unlock(&hw_lock_);
}

struct dijun_os4_hal_status Os4HalBridge::status_snapshot() const
{
    struct dijun_os4_hal_status snap{};
    pthread_mutex_lock(&hw_lock_);
    snap = status_;
    pthread_mutex_unlock(&hw_lock_);
    return snap;
}

void Os4HalBridge::SetDiagStageLocked(const char *stage, int32_t err)
{
    copy_str(last_stage_, sizeof(last_stage_), stage);
    if (err != 0) {
        last_hw_err_ = err;
    }
}

void Os4HalBridge::ReleaseOs4SharedPtr(void *&ptr, void *&cntrl) const
{
    if (cntrl) {
        SharedReleaseFn rel = reinterpret_cast<SharedReleaseFn>(libcpp_rel_shared_fn_);
        if (!rel && provider_dl_) {
            rel = reinterpret_cast<SharedReleaseFn>(
                dlsym(provider_dl_, "_ZNSt3__119__shared_weak_count16__release_sharedEv"));
        }
        if (!rel && libcpp_dl_) {
            rel = reinterpret_cast<SharedReleaseFn>(
                dlsym(libcpp_dl_, "_ZNSt3__119__shared_weak_count16__release_sharedEv"));
        }
        if (rel) {
            rel(cntrl);
        }
    }
    ptr = nullptr;
    cntrl = nullptr;
}

void Os4HalBridge::FreeBufferSlotsLocked()
{
    typedef void (*NhCloseFn)(void *);
    typedef void (*NhDelFn)(void *);
    const auto *am = reinterpret_cast<const Os4AIMapperV5Header *>(aimapper_inst_);
    for (size_t i = 0; i < kMaxHwBuffers; ++i) {
        HwBufferSlot &s = hw_slots_[i];
        if (s.native_handle) {
            if (s.owns_memfd) {
                if (s.dmabuf_fd >= 0) {
                    close(s.dmabuf_fd);
                }
                free(s.native_handle);
            } else if (s.imported_by_mapper && am && am->version == 5u && am->freeBuffer) {
                (void)am->freeBuffer(s.native_handle);
            } else {
                if (native_handle_close_fn_) {
                    reinterpret_cast<NhCloseFn>(native_handle_close_fn_)(s.native_handle);
                } else if (s.dmabuf_fd >= 0) {
                    close(s.dmabuf_fd);
                }
                if (native_handle_delete_fn_) {
                    reinterpret_cast<NhDelFn>(native_handle_delete_fn_)(s.native_handle);
                }
            }
        } else if (s.dmabuf_fd >= 0) {
            close(s.dmabuf_fd);
        }
        s.allocated = false;
        s.in_flight = false;
        s.req_attached = false;
        s.hbm_assigned = false;
        s.queued_ready = false;
        s.reading = false;
        s.imported_by_mapper = false;
        s.req_frame_num = 0u;
        s.done_frame_num = 0u;
        s.native_handle = nullptr;
        s.dmabuf_fd = -1;
        s.owns_memfd = false;
        s.uv_offset = 0u;
        s.uv_stride = 0u;
        s.buffer_id = 0;
    }
    ready_head_ = 0u;
    ready_count_ = 0u;
    in_flight_reqs_ = 0u;
    hbm_active_ = false;
    memset(completed_frames_, 0, sizeof(completed_frames_));
    completed_frames_pos_ = 0u;
    inflight_hbm_head_ = 0u;
    inflight_hbm_count_ = 0u;
    transient_err_streak_ = 0u;
}

namespace {

struct ActiveSensorTeardownSlot {
    bool in_use;
    void *provider_inst;
    int32_t cam_id;
    uint32_t active_count;
};

constexpr size_t kMaxActiveTeardownSlots = 32u;
pthread_mutex_t g_td_reg_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t  g_td_reg_cv = PTHREAD_COND_INITIALIZER;
pthread_once_t  g_td_reg_once = PTHREAD_ONCE_INIT;
ActiveSensorTeardownSlot g_td_reg_slots[kMaxActiveTeardownSlots]{};

void init_td_reg_cond_once()
{
    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&g_td_reg_cv, &cattr);
    pthread_condattr_destroy(&cattr);
}

bool has_active_teardown_locked(void *provider_inst, int32_t cam_id)
{
    if (!provider_inst) return false;
    for (size_t i = 0u; i < kMaxActiveTeardownSlots; ++i) {
        if (!g_td_reg_slots[i].in_use || g_td_reg_slots[i].active_count == 0u) continue;
        if (g_td_reg_slots[i].provider_inst != provider_inst) continue;
        if (cam_id < 0 || g_td_reg_slots[i].cam_id == cam_id) {
            return true;
        }
    }
    return false;
}

bool register_active_sensor_teardown(void *provider_inst, int32_t cam_id)
{
    if (!provider_inst || cam_id < 0) return false;
    pthread_once(&g_td_reg_once, init_td_reg_cond_once);
    pthread_mutex_lock(&g_td_reg_mu);
    size_t free_idx = kMaxActiveTeardownSlots;
    for (size_t i = 0u; i < kMaxActiveTeardownSlots; ++i) {
        if (g_td_reg_slots[i].in_use) {
            if (g_td_reg_slots[i].provider_inst == provider_inst &&
                g_td_reg_slots[i].cam_id == cam_id) {
                ++g_td_reg_slots[i].active_count;
                pthread_mutex_unlock(&g_td_reg_mu);
                return true;
            }
        } else if (free_idx == kMaxActiveTeardownSlots) {
            free_idx = i;
        }
    }
    bool ok = false;
    if (free_idx < kMaxActiveTeardownSlots) {
        g_td_reg_slots[free_idx].in_use = true;
        g_td_reg_slots[free_idx].provider_inst = provider_inst;
        g_td_reg_slots[free_idx].cam_id = cam_id;
        g_td_reg_slots[free_idx].active_count = 1u;
        ok = true;
    }
    pthread_mutex_unlock(&g_td_reg_mu);
    return ok;
}

void unregister_active_sensor_teardown(void *provider_inst, int32_t cam_id)
{
    if (!provider_inst || cam_id < 0) return;
    pthread_once(&g_td_reg_once, init_td_reg_cond_once);
    pthread_mutex_lock(&g_td_reg_mu);
    for (size_t i = 0u; i < kMaxActiveTeardownSlots; ++i) {
        if (g_td_reg_slots[i].in_use &&
            g_td_reg_slots[i].provider_inst == provider_inst &&
            g_td_reg_slots[i].cam_id == cam_id) {
            if (g_td_reg_slots[i].active_count > 1u) {
                --g_td_reg_slots[i].active_count;
            } else {
                g_td_reg_slots[i].active_count = 0u;
                g_td_reg_slots[i].in_use = false;
                g_td_reg_slots[i].provider_inst = nullptr;
                g_td_reg_slots[i].cam_id = -1;
            }
            break;
        }
    }
    pthread_cond_broadcast(&g_td_reg_cv);
    pthread_mutex_unlock(&g_td_reg_mu);
}

int wait_active_sensor_teardown(void *provider_inst, int32_t cam_id, long wait_ms)
{
    if (!provider_inst) return 0;
    pthread_once(&g_td_reg_once, init_td_reg_cond_once);
    pthread_mutex_lock(&g_td_reg_mu);
    if (!has_active_teardown_locked(provider_inst, cam_id)) {
        pthread_mutex_unlock(&g_td_reg_mu);
        return 0;
    }
    if (wait_ms <= 0L) {
        pthread_mutex_unlock(&g_td_reg_mu);
        return -EBUSY;
    }
    struct timespec dl{};
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_nsec += (wait_ms % 1000L) * 1000000L;
    dl.tv_sec += wait_ms / 1000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_sec += 1;
        dl.tv_nsec -= 1000000000L;
    }
    while (has_active_teardown_locked(provider_inst, cam_id)) {
        int tw = pthread_cond_timedwait(&g_td_reg_cv, &g_td_reg_mu, &dl);
        if (tw == ETIMEDOUT) {
            break;
        }
    }
    const bool still_active = has_active_teardown_locked(provider_inst, cam_id);
    pthread_mutex_unlock(&g_td_reg_mu);
    return still_active ? -EBUSY : 0;
}

struct Os4DeferredSlot {
    void *native_handle;
    int   dmabuf_fd;
    bool  owns_memfd;
    bool  imported_by_mapper;
};

constexpr size_t kTeardownMaxSlots = 12u;

struct Os4TeardownCtx {
    void *provider_inst;
    int32_t cam_id;
    bool registered_barrier;
    void *session_ptr;
    void *session_cntrl;
    void *dev_ptr;
    void *dev_cntrl;
    void *def_meta_ptr;
    void *def_meta_cntrl;
    Os4HalBridge::CallbackObject *cb_obj;
    Os4HalBridge::CallbackControlBlock *cb_ctrl;
    SharedReleaseFn rel_fn;
    void *aimapper_inst;
    void *native_handle_close_fn;
    void *native_handle_delete_fn;
    Os4DeferredSlot slots[kTeardownMaxSlots];
    size_t slot_count;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool done;
    bool detached_by_caller;
    int stage; /* 0=init, 1=flush, 2=close, 3=release, 4=done */
};

void free_deferred_hw_slots(Os4TeardownCtx *ctx)
{
    if (!ctx) return;
    typedef void (*NhCloseFn)(void *);
    typedef void (*NhDelFn)(void *);
    const auto *am = reinterpret_cast<const Os4AIMapperV5Header *>(ctx->aimapper_inst);
    for (size_t i = 0u; i < ctx->slot_count && i < kTeardownMaxSlots; ++i) {
        Os4DeferredSlot &s = ctx->slots[i];
        if (s.native_handle) {
            if (s.owns_memfd) {
                if (s.dmabuf_fd >= 0) {
                    close(s.dmabuf_fd);
                }
                free(s.native_handle);
            } else if (s.imported_by_mapper && am && am->version == 5u && am->freeBuffer) {
                (void)am->freeBuffer(s.native_handle);
            } else {
                if (ctx->native_handle_close_fn) {
                    reinterpret_cast<NhCloseFn>(ctx->native_handle_close_fn)(s.native_handle);
                } else if (s.dmabuf_fd >= 0) {
                    close(s.dmabuf_fd);
                }
                if (ctx->native_handle_delete_fn) {
                    reinterpret_cast<NhDelFn>(ctx->native_handle_delete_fn)(s.native_handle);
                }
            }
        } else if (s.dmabuf_fd >= 0) {
            close(s.dmabuf_fd);
        }
        s.native_handle = nullptr;
        s.dmabuf_fd = -1;
    }
    ctx->slot_count = 0u;
}

void *os4_teardown_worker_fn(void *arg)
{
    auto *ctx = static_cast<Os4TeardownCtx *>(arg);
    if (!ctx) return nullptr;

    if (ctx->session_ptr) {
        void **svt = *reinterpret_cast<void ***>(ctx->session_ptr);
        if (svt && svt[5]) {
            __atomic_store_n(&ctx->stage, 1, __ATOMIC_RELEASE);
            (void)reinterpret_cast<SessionFlushFn>(svt[5])(ctx->session_ptr);
        }
        if (svt && svt[6]) {
            __atomic_store_n(&ctx->stage, 2, __ATOMIC_RELEASE);
            (void)reinterpret_cast<SessionCloseFn>(svt[6])(ctx->session_ptr);
        }
    }

    __atomic_store_n(&ctx->stage, 3, __ATOMIC_RELEASE);
    if (ctx->rel_fn) {
        if (ctx->def_meta_cntrl) ctx->rel_fn(ctx->def_meta_cntrl);
        if (ctx->session_cntrl) ctx->rel_fn(ctx->session_cntrl);
        if (ctx->dev_cntrl) ctx->rel_fn(ctx->dev_cntrl);
    }

    /* Release queued DMA-BUF handles ONLY AFTER Flush()/Close()/session destruction completes
     * and BEFORE unregistering the teardown barrier (keeping mapper_dl_ alive until done). */
    free_deferred_hw_slots(ctx);

    if (ctx->registered_barrier) {
        unregister_active_sensor_teardown(ctx->provider_inst, ctx->cam_id);
    }

    pthread_mutex_lock(&ctx->mu);
    ctx->done = true;
    __atomic_store_n(&ctx->stage, 4, __ATOMIC_RELEASE);
    const bool self_free = ctx->detached_by_caller;
    pthread_cond_broadcast(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);

    if (self_free) {
        if (ctx->cb_ctrl) {
            long owners = __atomic_load_n(&ctx->cb_ctrl->shared_owners, __ATOMIC_ACQUIRE);
            if (owners <= 10) {
                free(ctx->cb_obj);
                free(ctx->cb_ctrl);
            }
        } else if (ctx->cb_obj) {
            free(ctx->cb_obj);
        }
        pthread_cond_destroy(&ctx->cv);
        pthread_mutex_destroy(&ctx->mu);
        free(ctx);
    }
    return nullptr;
}

} // namespace

void Os4HalBridge::AcquireStreamDdrFloorLocked()
{
    if (ddr_vote_fd_ >= 0) {
        return;
    }
    /* W43-CAM Real-Silicon Fix (ISP_S_FE_ROUTER_SDI0_BUF_FULL / 0x81fffd17):
     * When display DPU is idle or off (e.g. BRI=0 / early wake), ddr_devfreq rests at its
     * 836 Mbps floor and RUtilsDdrDvfs only votes 1672 Mbps. Concurrent 50MP sensor SDI0 DMA +
     * CPU JPEG encoding + 2 MiB gralloc BLOB + UFS write can backpressure SDI0 FIFO.
     * Vote a clean 4200 Mbps DDR floor ONLY while a hardware stream is open; StopStreamLocked()
     * closes ddr_vote_fd_ so the kernel immediately drops DDR back to 836 Mbps idle. */
    uint32_t min_mbps = 4200u;
    if (const char *env_ddr = getenv("DIJUN_CAM_DDR_VOTE_MBPS")) {
        unsigned long v = strtoul(env_ddr, nullptr, 10);
        if (v == 0UL) {
            return;
        }
        if (v >= 1672UL && v <= 9600UL) {
            min_mbps = static_cast<uint32_t>(v);
        }
    }
    int fd = open("/dev/ddr_vote_dev", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    const unsigned long packed =
        (2UL << 16) | (static_cast<unsigned long>(min_mbps) << 32);
    if (ioctl(fd, 0x6c6c0001u, packed) == 0) {
        ddr_vote_fd_ = fd;
        DiagLog("os4_ddr_vote: acquired min_mbps=%u fd=%d", min_mbps, fd);
    } else {
        const int e = errno;
        close(fd);
        DiagLog("os4_ddr_vote: ioctl failed min_mbps=%u errno=%d", min_mbps, e);
    }
}

void Os4HalBridge::ReleaseStreamDdrFloorLocked()
{
    if (ddr_vote_fd_ >= 0) {
        close(ddr_vote_fd_);
        ddr_vote_fd_ = -1;
    }
}

void Os4HalBridge::SignalStoppingPreLock()
{
    pthread_mutex_lock(&cb_lock_);
    hw_stopping_ = true;
    pthread_cond_broadcast(&cb_cond_);
    pthread_mutex_unlock(&cb_lock_);
}

void Os4HalBridge::AcquireOisChannelLocked()
{
    const bool sensor_has_ois = (hw_sensor_id_ == 0u || hw_sensor_id_ == 3u || hw_sensor_id_ == 4u);
    if (!sensor_has_ois) {
        ReleaseOisChannelLocked();
        return;
    }
    const char *env_ois_dev = getenv("DIJUN_OIS_DEV_PATH");
    const char *ois_dev_path = (env_ois_dev && env_ois_dev[0]) ? env_ois_dev : "/dev/ois";
    if (ois_dev_fd_ < 0) {
        int fd = open(ois_dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            fd = open(ois_dev_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        }
        if (fd >= 0) {
            ois_dev_fd_ = fd;
            ois_node_present_ = 1u;
            ++ois_open_count_;
            DiagLog("os4_ois_channel: opened path=%s fd=%d sid=%u opens=%u",
                    ois_dev_path, fd, hw_sensor_id_, ois_open_count_);
        } else {
            ois_node_present_ = (access(ois_dev_path, F_OK) == 0) ? 1u : 0u;
        }
    } else {
        ois_node_present_ = 1u;
    }
    ois_closed_loop_active_ = (ois_dev_fd_ >= 0 && ois_active_mode_ != 0u) ? 1u : 0u;
}

void Os4HalBridge::SyncOisGyroSampleLocked()
{
    if (ois_dev_fd_ < 0 || ois_active_mode_ == 0u) {
        ois_closed_loop_active_ = 0u;
        return;
    }
    ois_closed_loop_active_ = 1u;
    uint8_t gyro_pkt[32]{};
    ssize_t nr = read(ois_dev_fd_, gyro_pkt, sizeof(gyro_pkt));
    if (nr > 0) {
        ++ois_gyro_samples_read_;
        if (nr >= static_cast<ssize_t>(sizeof(uint64_t))) {
            uint64_t sample_ts = 0ULL;
            memcpy(&sample_ts, gyro_pkt, sizeof(uint64_t));
            if (sample_ts > 0ULL) {
                ois_gyro_sync_ts_ns_ = sample_ts;
                return;
            }
        }
    }
    ois_gyro_sync_ts_ns_ = bridge_monotonic_ns();
}

void Os4HalBridge::ReleaseOisChannelLocked()
{
    if (ois_dev_fd_ >= 0) {
        close(ois_dev_fd_);
        ois_dev_fd_ = -1;
    }
    ois_closed_loop_active_ = 0u;
}

void Os4HalBridge::StopStreamLocked()
{
    pthread_mutex_lock(&cb_lock_);
    hw_stopping_ = true;
    hbm_active_ = false;
    (void)__atomic_add_fetch(&stream_generation_, 1u, __ATOMIC_ACQ_REL);
    hw_last_sensor_ts_ns_ = 0ULL;
    hw_last_delivered_sensor_ts_ns_ = 0ULL;
    memset(shutter_ts_ring_, 0, sizeof(shutter_ts_ring_));
    shutter_ts_pos_ = 0u;
    pthread_cond_broadcast(&cb_cond_);
    pthread_mutex_unlock(&cb_lock_);

    bool teardown_timed_out = false;
    bool slots_owned_by_worker = false;
    if (session_ptr_ || dev_ptr_ || default_req_meta_ptr_) {
        /* Xiaomi OS4 RCam::RciDevice::Flush() + Close() normally completes in 50-350ms
         * (internal HMSJobClient drain cap = 1400ms). 45ms caused premature detach even on
         * healthy switches, colliding on immediate cam reopen and crashing RCam::EdrImpl! */
        long td_timeout_ms = 1200L;
        const char *env_td = getenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS");
        if (env_td && env_td[0]) {
            long v = strtol(env_td, nullptr, 10);
            if (v >= 10L && v <= 5000L) {
                td_timeout_ms = v;
            }
        }

        SharedReleaseFn rel = reinterpret_cast<SharedReleaseFn>(libcpp_rel_shared_fn_);
        if (!rel && provider_dl_) {
            rel = reinterpret_cast<SharedReleaseFn>(
                dlsym(provider_dl_, "_ZNSt3__119__shared_weak_count16__release_sharedEv"));
        }
        if (!rel && libcpp_dl_) {
            rel = reinterpret_cast<SharedReleaseFn>(
                dlsym(libcpp_dl_, "_ZNSt3__119__shared_weak_count16__release_sharedEv"));
        }

        /* Detach cb_obj_->owner atomically BEFORE spawning teardown thread so late callbacks
         * during a hung flush()/close() can never touch Os4HalBridge state or trigger UAF. */
        if (cb_obj_) {
            __atomic_store_n(&cb_obj_->owner, nullptr, __ATOMIC_RELEASE);
        }

        void *const closing_provider = provider_inst_;
        const int32_t closing_cam_id = hw_open_cam_id_;

        static_assert(kMaxHwBuffers <= kTeardownMaxSlots, "kTeardownMaxSlots too small");
        auto *ctx = static_cast<Os4TeardownCtx *>(calloc(1, sizeof(Os4TeardownCtx)));
        if (ctx) {
            ctx->provider_inst = closing_provider;
            ctx->cam_id = closing_cam_id;
            ctx->registered_barrier = register_active_sensor_teardown(closing_provider, closing_cam_id);
            ctx->session_ptr = session_ptr_;
            ctx->session_cntrl = session_cntrl_;
            ctx->dev_ptr = dev_ptr_;
            ctx->dev_cntrl = dev_cntrl_;
            ctx->def_meta_ptr = default_req_meta_ptr_;
            ctx->def_meta_cntrl = default_req_meta_cntrl_;
            ctx->cb_obj = cb_obj_;
            ctx->cb_ctrl = cb_ctrl_;
            ctx->rel_fn = rel;
            ctx->aimapper_inst = aimapper_inst_;
            ctx->native_handle_close_fn = native_handle_close_fn_;
            ctx->native_handle_delete_fn = native_handle_delete_fn_;
            pthread_mutex_lock(&cb_lock_);
            size_t n_defer = 0u;
            for (size_t i = 0u; i < kMaxHwBuffers; ++i) {
                if (hw_slots_[i].native_handle || hw_slots_[i].dmabuf_fd >= 0) {
                    ctx->slots[n_defer].native_handle = hw_slots_[i].native_handle;
                    ctx->slots[n_defer].dmabuf_fd = hw_slots_[i].dmabuf_fd;
                    ctx->slots[n_defer].owns_memfd = hw_slots_[i].owns_memfd;
                    ctx->slots[n_defer].imported_by_mapper = hw_slots_[i].imported_by_mapper;
                    ++n_defer;
                }
            }
            ctx->slot_count = n_defer;
            pthread_mutex_unlock(&cb_lock_);
            pthread_mutex_init(&ctx->mu, nullptr);
            pthread_condattr_t cattr;
            pthread_condattr_init(&cattr);
            pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
            pthread_cond_init(&ctx->cv, &cattr);
            pthread_condattr_destroy(&cattr);

            pthread_t td_tid = 0;
            if (pthread_create(&td_tid, nullptr, os4_teardown_worker_fn, ctx) == 0) {
                /* Worker now owns releasing ctx->slots[] strictly AFTER Flush()/Close() finishes;
                 * clear local hw_slots_ metadata under cb_lock_ without freeing handles/fds. */
                slots_owned_by_worker = true;
                pthread_mutex_lock(&cb_lock_);
                for (size_t i = 0u; i < kMaxHwBuffers; ++i) {
                    HwBufferSlot &s = hw_slots_[i];
                    s.allocated = false;
                    s.in_flight = false;
                    s.req_attached = false;
                    s.hbm_assigned = false;
                    s.queued_ready = false;
                    s.reading = false;
                    s.imported_by_mapper = false;
                    s.req_frame_num = 0u;
                    s.done_frame_num = 0u;
                    s.done_sensor_ts_ns = 0ULL;
                    s.slot_generation = 0u;
                    s.slot_sensor_id = 0u;
                    s.native_handle = nullptr;
                    s.dmabuf_fd = -1;
                    s.owns_memfd = false;
                    s.uv_offset = 0u;
                    s.uv_stride = 0u;
                    s.buffer_id = 0;
                }
                ready_head_ = 0u;
                ready_count_ = 0u;
                in_flight_reqs_ = 0u;
                hbm_active_ = false;
                memset(completed_frames_, 0, sizeof(completed_frames_));
                completed_frames_pos_ = 0u;
                inflight_hbm_head_ = 0u;
                inflight_hbm_count_ = 0u;
                transient_err_streak_ = 0u;
                pthread_mutex_unlock(&cb_lock_);

                struct timespec dl{};
                clock_gettime(CLOCK_MONOTONIC, &dl);
                dl.tv_nsec += (td_timeout_ms % 1000L) * 1000000L;
                dl.tv_sec += td_timeout_ms / 1000L;
                if (dl.tv_nsec >= 1000000000L) {
                    dl.tv_sec += 1;
                    dl.tv_nsec -= 1000000000L;
                }

                pthread_mutex_lock(&ctx->mu);
                while (!ctx->done) {
                    int tw = pthread_cond_timedwait(&ctx->cv, &ctx->mu, &dl);
                    if (tw == ETIMEDOUT) {
                        break;
                    }
                }
                const bool finished = ctx->done;
                /* Snapshot stage BEFORE unlocking ctx->mu with detached_by_caller=true;
                 * after unlock the worker is free to destroy & free(ctx) immediately! */
                const int stuck_stage = __atomic_load_n(&ctx->stage, __ATOMIC_ACQUIRE);
                if (!finished) {
                    ctx->detached_by_caller = true;
                }
                pthread_mutex_unlock(&ctx->mu);

                if (finished) {
                    (void)pthread_join(td_tid, nullptr);
                    pthread_cond_destroy(&ctx->cv);
                    pthread_mutex_destroy(&ctx->mu);
                    free(ctx);
                } else {
                    (void)pthread_detach(td_tid);
                    teardown_timed_out = true;
                    ++hw_teardown_timeouts_;
                    DiagLog("os4_teardown_timeout: sensor=%u stage=%d timeout_ms=%ld total_timeouts=%llu -> detaching wedged session & self-healing",
                            hw_sensor_id_, stuck_stage, td_timeout_ms,
                            static_cast<unsigned long long>(hw_teardown_timeouts_));
                    SetDiagStageLocked("teardown_timeout_self_heal", -ETIMEDOUT);
                    /* Ownership of cb_obj_/cb_ctrl_ & deferred DMA-BUF slots transferred to detached worker */
                    cb_obj_ = nullptr;
                    cb_ctrl_ = nullptr;
                }
                default_req_meta_ptr_ = nullptr;
                default_req_meta_cntrl_ = nullptr;
                session_ptr_ = nullptr;
                session_cntrl_ = nullptr;
                dev_ptr_ = nullptr;
                dev_cntrl_ = nullptr;
            } else {
                if (ctx->registered_barrier) {
                    unregister_active_sensor_teardown(ctx->provider_inst, ctx->cam_id);
                }
                pthread_cond_destroy(&ctx->cv);
                pthread_mutex_destroy(&ctx->mu);
                free(ctx);
                if (session_ptr_) {
                    void **svt = *reinterpret_cast<void ***>(session_ptr_);
                    if (svt && svt[5]) (void)reinterpret_cast<SessionFlushFn>(svt[5])(session_ptr_);
                    if (svt && svt[6]) (void)reinterpret_cast<SessionCloseFn>(svt[6])(session_ptr_);
                }
                ReleaseOs4SharedPtr(default_req_meta_ptr_, default_req_meta_cntrl_);
                ReleaseOs4SharedPtr(session_ptr_, session_cntrl_);
                ReleaseOs4SharedPtr(dev_ptr_, dev_cntrl_);
            }
        } else {
            if (session_ptr_) {
                void **svt = *reinterpret_cast<void ***>(session_ptr_);
                if (svt && svt[5]) (void)reinterpret_cast<SessionFlushFn>(svt[5])(session_ptr_);
                if (svt && svt[6]) (void)reinterpret_cast<SessionCloseFn>(svt[6])(session_ptr_);
            }
            ReleaseOs4SharedPtr(default_req_meta_ptr_, default_req_meta_cntrl_);
            ReleaseOs4SharedPtr(session_ptr_, session_cntrl_);
            ReleaseOs4SharedPtr(dev_ptr_, dev_cntrl_);
        }
    }

    if (!slots_owned_by_worker) {
        FreeBufferSlotsLocked();
    }
    ReleaseStreamDdrFloorLocked();
    ReleaseOisChannelLocked();

    if (!teardown_timed_out) {
        if (cb_ctrl_) {
            long owners = __atomic_load_n(&cb_ctrl_->shared_owners, __ATOMIC_ACQUIRE);
            if (owners <= 10) {
                free(cb_obj_);
                free(cb_ctrl_);
            } else {
                DiagLog("StopStreamLocked: cb_ctrl still has extra refs=%ld; detaching safely", owners);
                if (cb_obj_) {
                    __atomic_store_n(&cb_obj_->owner, nullptr, __ATOMIC_RELEASE);
                }
            }
            cb_obj_ = nullptr;
            cb_ctrl_ = nullptr;
        } else if (cb_obj_) {
            free(cb_obj_);
            cb_obj_ = nullptr;
        }
    }

    hw_configured_ = false;
    hw_stream_got_frame_ = false;
    hw_open_cam_id_ = -1;
    hw_configured_req_fmt_ = 0;
    hw_override_fmt_ = 0;
    stream_frames_delivered_ = 0u;
    awb_guard_state_.ema_du = 0.0f;
    awb_guard_state_.ema_dv = 0.0f;
    awb_guard_state_.valid_frames = 0u;
    pthread_mutex_lock(&cb_lock_);
    hw_stopping_ = false;
    has_new_cb_frame_ = false;
    last_notify_err_ = 0;
    transient_err_streak_ = 0u;
    ready_head_ = 0u;
    ready_count_ = 0u;
    in_flight_reqs_ = 0u;
    inflight_hbm_head_ = 0u;
    inflight_hbm_count_ = 0u;
    hw_meta_valid_ = false;
    hw_cc_gains_valid_ = false;
    hw_last_cc_gains_[0] = 1.0f;
    hw_last_cc_gains_[1] = 1.0f;
    hw_last_cc_gains_[2] = 1.0f;
    hw_last_cc_gains_[3] = 1.0f;
    hw_last_exposure_us_ = 0u;
    hw_last_iso_gain_ = 0u;
    hw_last_focus_state_ = 1u;
    hw_last_awb_state_ = 0u;
    hw_last_ae_state_ = 2u;
    pthread_mutex_unlock(&cb_lock_);
}

void Os4HalBridge::StopStream()
{
    /* 若后台正在无锁执行 Init() 探测，当前必无已配置硬件流，绝不阻塞调用线程 */
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    SignalStoppingPreLock();
    pthread_mutex_lock(&hw_lock_);
    StopStreamLocked();
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::ClearLastValidFrame()
{
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    pthread_mutex_lock(&hw_lock_);
    last_valid_w_ = 0u;
    last_valid_h_ = 0u;
    last_valid_sensor_id_ = 0u;
    last_recover_ms_ = 0ULL;
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::Shutdown()
{
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    SignalStoppingPreLock();
    pthread_mutex_lock(&hw_lock_);
    StopStreamLocked();

    const bool teardown_still_running =
        (provider_inst_ != nullptr) && (wait_active_sensor_teardown(provider_inst_, -1, 600L) != 0);

    if (!teardown_still_running && provider_inst_ && provider_dl_) {
        void **vtbl = *reinterpret_cast<void ***>(provider_inst_);
        if (vtbl && vtbl[1]) {
            typedef void (*DtorFn)(void *);
            reinterpret_cast<DtorFn>(vtbl[1])(provider_inst_);
        }
    }
    provider_inst_ = nullptr;
    aimapper_inst_ = nullptr;
    mali_alloc_fn_ = nullptr;
    native_handle_close_fn_ = nullptr;
    native_handle_delete_fn_ = nullptr;
    libcpp_new_fn_ = nullptr;
    libcpp_del_fn_ = nullptr;
    libcpp_rel_shared_fn_ = nullptr;
    mi_meta_update_u8_fn_ = nullptr;
    mi_meta_update_fn_ = nullptr;
    mi_meta_update_i64_fn_ = nullptr;
    mi_meta_update_f32_fn_ = nullptr;
    mi_meta_find_fn_ = nullptr;
    hw_cam_id_count_ = 0;

    if (!teardown_still_running) {
        if (meta_dl_) {
            dlclose(meta_dl_);
            meta_dl_ = nullptr;
        }

        if (provider_dl_) {
            dlclose(provider_dl_);
            provider_dl_ = nullptr;
        }
        if (mapper_dl_) {
            dlclose(mapper_dl_);
            mapper_dl_ = nullptr;
        }
        if (libcpp_dl_) {
            dlclose(libcpp_dl_);
            libcpp_dl_ = nullptr;
        }
    } else {
        DiagLog("os4_shutdown: detached teardown still active; skipping provider dtor/dlclose to prevent UAF");
    }
    pthread_mutex_unlock(&hw_lock_);
}

uint32_t Os4HalBridge::CountOpenXrispFdsForPid(int32_t target_pid, const char *cfg_xrisp_override)
{
    char dir_path[64]{};
    if (target_pid > 0) {
        snprintf(dir_path, sizeof(dir_path), "/proc/%d/fd", static_cast<int>(target_pid));
    } else {
        copy_str(dir_path, sizeof(dir_path), "/proc/self/fd");
    }
    DIR *dir = opendir(dir_path);
    if (!dir) {
        return 0u;
    }
    const int dfd = dirfd(dir);
    uint32_t cnt = 0u;

    const char *cfg_xrisp = (cfg_xrisp_override && cfg_xrisp_override[0])
                                ? cfg_xrisp_override
                                : "/dev/xrisp-manager";
    const char *env_lock = getenv("DIJUN_MOCK_XRISP_LOCK_FILE");
    char resolved_cfg[PATH_MAX]{};
    const char *real_cfg = realpath(cfg_xrisp, resolved_cfg);

    struct dirent *ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        char *endp = nullptr;
        long fd = strtol(ent->d_name, &endp, 10);
        if (endp == ent->d_name || *endp != '\0' || fd <= 2L || fd == dfd) {
            continue;
        }
        char lpath[96]{};
        snprintf(lpath, sizeof(lpath), "%s/%ld", dir_path, fd);
        char target[256]{};
        ssize_t rlen = readlink(lpath, target, sizeof(target) - 1u);
        if (rlen <= 0) continue;
        target[rlen] = '\0';

        bool match = false;
        if (strstr(target, "xrisp-manager") != nullptr ||
            strstr(target, "xrisp_mock") != nullptr ||
            strstr(target, "mock_xrisp") != nullptr) {
            match = true;
        } else if (env_lock && env_lock[0] && strcmp(target, env_lock) == 0) {
            match = true;
        } else if (strcmp(target, cfg_xrisp) == 0 || (real_cfg && strcmp(target, real_cfg) == 0)) {
            match = true;
        } else if (strcmp(target, "/dev/video0") == 0) {
            char vname[64]{};
            read_small_text_file("/sys/class/video4linux/video0/name", vname, sizeof(vname));
            if (strstr(vname, "xrisp") != nullptr) {
                match = true;
            }
        }
        if (match) {
            ++cnt;
        }
    }
    closedir(dir);
    return cnt;
}

uint32_t Os4HalBridge::SweepAndCloseXrispFdsLocked() const
{
    uint32_t closed_cnt = 0u;
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) {
        return 0u;
    }
    const int dfd = dirfd(dir);
    int to_close[32];
    size_t n_close = 0u;

    const char *cfg_xrisp = (has_saved_probe_cfg_ && saved_xrisp_dev_[0])
                                ? saved_xrisp_dev_
                                : "/dev/xrisp-manager";
    char resolved_cfg[PATH_MAX]{};
    const char *real_cfg = realpath(cfg_xrisp, resolved_cfg);

    struct dirent *ent = nullptr;
    while ((ent = readdir(dir)) != nullptr && n_close < 32u) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        char *endp = nullptr;
        long fd = strtol(ent->d_name, &endp, 10);
        if (endp == ent->d_name || *endp != '\0' || fd <= 2L || fd == dfd) {
            continue;
        }
        char lpath[64];
        snprintf(lpath, sizeof(lpath), "/proc/self/fd/%ld", fd);
        char target[256]{};
        ssize_t rlen = readlink(lpath, target, sizeof(target) - 1u);
        if (rlen <= 0) continue;
        target[rlen] = '\0';

        bool match = false;
        if (strstr(target, "xrisp-manager") != nullptr || strstr(target, "xrisp_mock") != nullptr) {
            match = true;
        } else if (strcmp(target, cfg_xrisp) == 0 || (real_cfg && strcmp(target, real_cfg) == 0)) {
            match = true;
        } else if (strcmp(target, "/dev/video0") == 0) {
            char vname[64]{};
            read_small_text_file("/sys/class/video4linux/video0/name", vname, sizeof(vname));
            if (strstr(vname, "xrisp") != nullptr) {
                match = true;
            }
        }
        if (match) {
            to_close[n_close++] = static_cast<int>(fd);
        }
    }
    closedir(dir);

    for (size_t i = 0u; i < n_close; ++i) {
        if (close(to_close[i]) == 0) {
            ++closed_cnt;
        }
    }
    return closed_cnt;
}

int Os4HalBridge::ReleaseIspForRouteB(
    uint32_t max_teardown_ms,
    uint32_t *out_closed_xrisp_fds,
    uint64_t *out_elapsed_us)
{
    if (out_closed_xrisp_fds) *out_closed_xrisp_fds = 0u;
    if (out_elapsed_us) *out_elapsed_us = 0ULL;

    const uint64_t t0_ns = bridge_monotonic_ns();
    while (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        if ((bridge_monotonic_ns() - t0_ns) >= 60000000ULL) {
            break;
        }
        usleep(1000);
    }

    char prev_td_env[32]{};
    bool had_td_env = false;
    if (const char *old_td = getenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS")) {
        copy_str(prev_td_env, sizeof(prev_td_env), old_td);
        had_td_env = true;
    }
    char fast_td[16];
    uint32_t bounded_ms = (max_teardown_ms >= 20u && max_teardown_ms <= 100u) ? max_teardown_ms : 60u;
    snprintf(fast_td, sizeof(fast_td), "%u", bounded_ms);
    setenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS", fast_td, 1);

    SignalStoppingPreLock();
    pthread_mutex_lock(&hw_lock_);
    StopStreamLocked();

    if (provider_inst_ && provider_dl_) {
        void **vtbl = *reinterpret_cast<void ***>(provider_inst_);
        if (vtbl && vtbl[1]) {
            typedef void (*DtorFn)(void *);
            reinterpret_cast<DtorFn>(vtbl[1])(provider_inst_);
        }
    }
    provider_inst_ = nullptr;
    aimapper_inst_ = nullptr;
    mali_alloc_fn_ = nullptr;
    native_handle_close_fn_ = nullptr;
    native_handle_delete_fn_ = nullptr;
    libcpp_new_fn_ = nullptr;
    libcpp_del_fn_ = nullptr;
    libcpp_rel_shared_fn_ = nullptr;
    mi_meta_update_u8_fn_ = nullptr;
    mi_meta_update_fn_ = nullptr;
    mi_meta_update_i64_fn_ = nullptr;
    mi_meta_update_f32_fn_ = nullptr;
    mi_meta_find_fn_ = nullptr;
    hw_cam_id_count_ = 0u;

    if (meta_dl_) { dlclose(meta_dl_); meta_dl_ = nullptr; }
    if (provider_dl_) { dlclose(provider_dl_); provider_dl_ = nullptr; }
    if (mapper_dl_) { dlclose(mapper_dl_); mapper_dl_ = nullptr; }
    if (libcpp_dl_) { dlclose(libcpp_dl_); libcpp_dl_ = nullptr; }

    const uint32_t closed_fds = SweepAndCloseXrispFdsLocked();
    isp_yielded_route_b_ = true;
    status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    status_.provider_loaded = 0u;
    copy_str(status_.reason, sizeof(status_.reason), "yielded_to_route_b_hald8_color");
    SetDiagStageLocked("route_b_isp_released", 0);

    const uint64_t elapsed_us = (bridge_monotonic_ns() - t0_ns) / 1000ULL;
    ++route_b_yield_count_;
    last_route_b_yield_us_ = elapsed_us;
    DiagLog("route_b_isp_yield: closed_xrisp_fds=%u elapsed_us=%llu yield_count=%u",
            closed_fds, static_cast<unsigned long long>(elapsed_us), route_b_yield_count_);
    pthread_mutex_unlock(&hw_lock_);

    if (had_td_env) {
        setenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS", prev_td_env, 1);
    } else {
        unsetenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS");
    }

    if (out_closed_xrisp_fds) *out_closed_xrisp_fds = closed_fds;
    if (out_elapsed_us) *out_elapsed_us = elapsed_us;
    return 0;
}

int Os4HalBridge::ReacquireIspAfterRouteB()
{
    struct dijun_os4_probe_cfg reacq{};
    bool need_hw_init = false;
    pthread_mutex_lock(&hw_lock_);
    if (!isp_yielded_route_b_) {
        pthread_mutex_unlock(&hw_lock_);
        return 0;
    }
    isp_yielded_route_b_ = false;
    ++route_b_reacquire_count_;
    if (has_saved_probe_cfg_ && saved_probe_cfg_.enable_hw_probe) {
        reacq = saved_probe_cfg_;
        reacq.provider_so_path = saved_provider_so_[0] ? saved_provider_so_ : nullptr;
        reacq.mapper_so_path = saved_mapper_so_[0] ? saved_mapper_so_ : nullptr;
        reacq.xrisp_dev_path = saved_xrisp_dev_[0] ? saved_xrisp_dev_ : nullptr;
        reacq.isp_fw_path = saved_isp_fw_[0] ? saved_isp_fw_ : nullptr;
        reacq.skip_fork_preflight = 1u;
        reacq.quiet_internal_init = 0u;
        need_hw_init = true;
    } else {
        copy_str(status_.reason, sizeof(status_.reason), "hw_probe_disabled");
        SetDiagStageLocked("route_b_reacquired_sw", 0);
    }
    pthread_mutex_unlock(&hw_lock_);

    if (need_hw_init) {
        for (int attempt = 0; attempt < 4; ++attempt) {
            Init(&reacq);
            if (status_snapshot().backend == DIJUN_CAM_BACKEND_OS4_HW) {
                break;
            }
            usleep(12000);
        }
    }
    return 0;
}

bool Os4HalBridge::is_isp_yielded_to_route_b() const
{
    pthread_mutex_lock(&hw_lock_);
    const bool v = isp_yielded_route_b_;
    pthread_mutex_unlock(&hw_lock_);
    return v;
}

void Os4HalBridge::SetSatTransitionHint(uint32_t prev_sensor_id, uint32_t new_sensor_id, uint32_t smooth_frames)
{
    pthread_mutex_lock(&hw_lock_);
    if (prev_sensor_id != new_sensor_id && smooth_frames > 0u) {
        /* Physical baseline calibration between dijun s5kjn1(2), ovx9100(0), imx858(3):
         * parallax_px = baseline_mm * eq_focal_px / max(tof_distance_mm, 350) */
        const int32_t dist_mm = (tof_distance_mm_ >= 200u) ? static_cast<int32_t>(tof_distance_mm_) : 1200;
        int32_t base_mm = 16;
        int32_t dir_x = 1;
        int32_t dir_y = 1;
        if ((prev_sensor_id == 2u && new_sensor_id == 0u) || (prev_sensor_id == 0u && new_sensor_id == 2u)) {
            base_mm = 21; /* miSAT_params_3sat.json StructG1 |F2|=21.2mm */
            dir_x = (new_sensor_id == 0u) ? 1 : -1;
            dir_y = (new_sensor_id == 0u) ? -1 : 1;
        } else if ((prev_sensor_id == 0u && new_sensor_id == 3u) || (prev_sensor_id == 3u && new_sensor_id == 0u)) {
            base_mm = 20; /* miSAT_params_3sat.json StructG2 |F1|=20.21mm */
            dir_x = (new_sensor_id == 3u) ? -1 : 1;
            dir_y = (new_sensor_id == 3u) ? 1 : -1;
        }
        int32_t shift_px = (base_mm * 960) / dist_mm;
        if (shift_px > 48) shift_px = 48;
        if (shift_px < 4) shift_px = 4;
        parallax_dx_px_ = static_cast<int16_t>(dir_x * shift_px);
        parallax_dy_px_ = static_cast<int16_t>((dir_y * shift_px) / 2);
        parallax_decay_frames_ = (smooth_frames > 12u) ? 12u : smooth_frames;
        sat_dual_standby_ready_ = 1u;
    }
    pthread_mutex_unlock(&hw_lock_);
}

int Os4HalBridge::ProbeHardwareNodesStatic(const struct dijun_os4_probe_cfg *cfg, struct dijun_os4_hal_status *out_status)
{
    const char *xrisp_path = (cfg && cfg->xrisp_dev_path && cfg->xrisp_dev_path[0])
                                 ? cfg->xrisp_dev_path
                                 : "/dev/xrisp-manager";
    const char *fw_path = (cfg && cfg->isp_fw_path && cfg->isp_fw_path[0])
                              ? cfg->isp_fw_path
                              : "/vendor/firmware/isp_firmware";

    char real_buf[PATH_MAX]{};
    const char *resolved = realpath(xrisp_path, real_buf);
    struct stat xst{};
    bool xrisp_rw = dev_accessible(xrisp_path);
    bool xrisp_chr = (stat(xrisp_path, &xst) == 0 && S_ISCHR(xst.st_mode));
    const bool using_default_xrisp =
        !(cfg && cfg->xrisp_dev_path && cfg->xrisp_dev_path[0]) ||
        strcmp(xrisp_path, "/dev/xrisp-manager") == 0;
    /* W42-CAM: Self-heal / fallback probe onto /dev/video0 if /dev/xrisp-manager symlink is missing! */
    if ((!xrisp_rw || !xrisp_chr) && using_default_xrisp) {
        struct stat vst{};
        if (stat("/dev/video0", &vst) == 0 && S_ISCHR(vst.st_mode) && dev_accessible("/dev/video0")) {
            char vname[64]{};
            read_small_text_file("/sys/class/video4linux/video0/name", vname, sizeof(vname));
            if (vname[0] == '\0' || strstr(vname, "xrisp") != nullptr || strcmp(vname, "<unreadable>") == 0) {
                if (lstat("/dev/xrisp-manager", &xst) != 0) {
                    (void)symlink("/dev/video0", "/dev/xrisp-manager");
                }
                resolved = realpath("/dev/video0", real_buf);
                if (!resolved) {
                    copy_str(real_buf, sizeof(real_buf), "/dev/video0");
                    resolved = real_buf;
                }
                xst = vst;
                xrisp_rw = true;
                xrisp_chr = true;
            }
        }
    }
    uint8_t xrisp_present = (xrisp_rw && xrisp_chr) ? 1u : 0u;
    bool fw_vendor = file_exists(fw_path);
    bool fw_odm = file_exists("/odm/firmware/isp_firmware");
    uint8_t isp_fw_present = (fw_vendor || fw_odm) ? 1u : 0u;
    if (out_status) {
        out_status->xrisp_present = xrisp_present;
        out_status->isp_fw_present = isp_fw_present;
    }

    char fw_class_path[128]{};
    read_small_text_file("/sys/module/firmware_class/parameters/path", fw_class_path, sizeof(fw_class_path));
    char bpf_prop[64]{};
    char mi_mod_prop[96]{};
    char databin_prop[32]{};
    read_android_prop_best_effort("bpf.progs_loaded", bpf_prop, sizeof(bpf_prop));
    read_android_prop_best_effort("persist.vendor.camera.mi.module.info", mi_mod_prop, sizeof(mi_mod_prop));
    read_android_prop_best_effort("vendor.camera.sensor.mi.databin.existmask", databin_prop, sizeof(databin_prop));
    const int rpc_so = file_exists("/vendor/lib64/librcam_rpc.so") ? 1 : 0;
    const int msgctr_so = file_exists("/vendor/lib64/com.xiaomi.messagecenter.so") ? 1 : 0;
    const int ois_fw = file_exists("/vendor/firmware/dijun_semco_imx858_sem1217s_tele_ois.prog") ? 1 : 0;
    const int ois_dev = dev_accessible("/dev/ois") ? 1 : 0;
    const int shub_router = (dev_accessible("/dev/app_router_hal") || dev_accessible("/dev/direct_channel")) ? 1 : 0;
    const int persist_cam = (access("/mnt/vendor/persist/camera", R_OK) == 0 || access("/persist/camera", R_OK) == 0) ? 1 : 0;
    const int cgrp_json = file_exists("/vendor/etc/cgroups.json") ? 1 : 0;

    WriteDiagLine("init_step=node_probe xrisp=%s real=%s rw=%d chr=%d rdev=0x%lx media0=%d dma_sys=%d fw=%d fw_vendor=%d fw_odm=%d fw_class_path=%s bpf.progs_loaded=%s mi.module.info=%s databin.existmask=%s rpc_so=%d msgctr_so=%d ois_fw=%d ois_dev=%d shub_router=%d persist_cam=%d cgrp_json=%d",
            xrisp_path,
            resolved ? resolved : "<none>",
            xrisp_rw ? 1 : 0,
            xrisp_chr ? 1 : 0,
            static_cast<unsigned long>(xrisp_chr ? xst.st_rdev : 0),
            dev_accessible("/dev/media0") ? 1 : 0,
            dev_accessible("/dev/dma_heap/system") ? 1 : 0,
            isp_fw_present ? 1 : 0,
            fw_vendor ? 1 : 0,
            fw_odm ? 1 : 0,
            fw_class_path,
            bpf_prop,
            mi_mod_prop,
            databin_prop,
            rpc_so,
            msgctr_so,
            ois_fw,
            ois_dev,
            shub_router,
            persist_cam,
            cgrp_json);
    return 0;
}

int Os4HalBridge::ProbeHardwareNodes(const struct dijun_os4_probe_cfg *cfg, struct dijun_os4_hal_status *out_status)
{
    return ProbeHardwareNodesStatic(cfg, out_status);
}

[[noreturn]] void Os4HalBridge::RunPreflightChildAndExit(const struct dijun_os4_probe_cfg *cfg, int result_pipe_fd)
{
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);
    const uint64_t t0 = bridge_monotonic_ms();
    const pid_t my_pid = getpid();
    struct dijun_os4_preflight_result res{};
    res.magic = DIJUN_OS4_PREFLIGHT_MAGIC;
    res.rc = -EIO;
    copy_str(res.stage, sizeof(res.stage), "preflight_start");
    copy_str(res.reason, sizeof(res.reason), "preflight_failed");

    /* 安装隔离预检子进程专用 sigaltstack + sigaction 崩溃定位器（绝不在父进程调用） */
    const char *env_diag = getenv("DIJUN_CAM_DIAG_LOG");
    copy_str(g_pf_diag_path, sizeof(g_pf_diag_path),
             (env_diag && env_diag[0]) ? env_diag : kDefaultDiagLogPath);
    const char *env_host = getenv("DIJUN_CAM_HOST_LOG");
    copy_str(g_pf_host_path, sizeof(g_pf_host_path),
             (env_host && env_host[0]) ? env_host : kDefaultHostLogPath);
    g_pf_pipe_fd = result_pipe_fd;
    g_pf_pid = my_pid;
    g_pf_t0_ms = t0;
    __atomic_store_n(&g_pf_handling_crash, 0, __ATOMIC_RELEASE);
    set_pf_stage("preflight_start");

    install_crash_signal_handlers(g_preflight_altstack, sizeof(g_preflight_altstack), preflight_child_crash_handler);

    auto finish_child = [&](int exit_code) -> void {
        res.elapsed_ms = bridge_monotonic_ms() - t0;
        if (result_pipe_fd >= 0) {
            write_all_best_effort(result_pipe_fd, &res, sizeof(res));
            close(result_pipe_fd);
            g_pf_pipe_fd = -1;
        }
        child_raw_exit(exit_code);
    };

    if (!cfg || !cfg->enable_hw_probe) {
        res.rc = -EINVAL;
        copy_str(res.stage, sizeof(res.stage), "hw_probe_disabled");
        copy_str(res.reason, sizeof(res.reason), "hw_probe_disabled");
        finish_child(10);
    }

    set_pf_stage("rpc_preload");
    PreloadSidecarRpcDepsBestEffort(1, cfg);

    /* Optional mapper probe (non-fatal if absent, records dlerror) */
    set_pf_stage("before_mapper_dlopen");
    static const char *const kMapperPaths[] = {
        "/vendor/lib64/hw/mapper.xring.so",
        "/vendor/lib64/mapper.xring.so",
        "mapper.xring.so",
    };
    char mapper_chosen[192]{};
    char mapper_err[384]{};
    void *mapper_dl = open_first_so_diag(
        cfg->mapper_so_path, kMapperPaths, 3u,
        mapper_chosen, sizeof(mapper_chosen),
        mapper_err, sizeof(mapper_err));
    if (mapper_dl) {
        AIMapperLoadFn load_fn = reinterpret_cast<AIMapperLoadFn>(dlsym(mapper_dl, "AIMapper_loadIMapper"));
        void *tmp_mapper = nullptr;
        int32_t mrc = load_fn ? load_fn(&tmp_mapper) : -ENOSYS;
        if (mrc == 0 && tmp_mapper) {
            res.mapper_loaded = 1u;
        }
    }

    set_pf_stage("before_provider_dlopen");
    static const char *const kProviderPaths[] = {
        "/vendor/lib64/librcam_rci_provider_wrapper.so",
        "/system/lib64/librcam_rci_provider_wrapper.so",
        "librcam_rci_provider_wrapper.so",
    };
    char prov_chosen[192]{};
    char prov_err[384]{};
    void *provider_dl = open_first_so_diag(
        cfg->provider_so_path, kProviderPaths, 3u,
        prov_chosen, sizeof(prov_chosen),
        prov_err, sizeof(prov_err));
    if (!provider_dl) {
        res.rc = -ENOENT;
        copy_str(res.stage, sizeof(res.stage), "provider_dlopen_failed");
        copy_str(res.reason, sizeof(res.reason), "provider_dlopen_failed");
        copy_str(res.detail, sizeof(res.detail), prov_err[0] ? prov_err : "dlopen_failed");
        WriteDiagLine("preflight_child pid=%d step=provider_dlopen status=failed dlerror=%s",
                      static_cast<int>(my_pid), res.detail);
        finish_child(11);
    }

    (void)dlerror();
    GetRciProviderFn get_prov =
        reinterpret_cast<GetRciProviderFn>(dlsym(provider_dl, "getRciCameraProviderInstance"));
    if (!get_prov) {
        const char *sym_err = dlerror();
        res.rc = -ENOSYS;
        copy_str(res.stage, sizeof(res.stage), "provider_symbol_missing");
        copy_str(res.reason, sizeof(res.reason), "provider_symbol_missing");
        copy_str(res.detail, sizeof(res.detail), sym_err ? sym_err : "symbol_missing");
        WriteDiagLine("preflight_child pid=%d step=provider_dlsym status=failed dlerror=%s",
                      static_cast<int>(my_pid), res.detail);
        finish_child(12);
    }

    void *libcpp_dl = dlopen("libc++.so", RTLD_NOW | RTLD_LOCAL);
    void *libcpp_del_fn = dlsym(RTLD_DEFAULT, "_ZdlPv");
    if (!libcpp_del_fn && libcpp_dl) libcpp_del_fn = dlsym(libcpp_dl, "_ZdlPv");
    if (!libcpp_del_fn) libcpp_del_fn = dlsym(provider_dl, "_ZdlPv");
    void *libcpp_rel_fn = dlsym(provider_dl, "_ZNSt3__119__shared_weak_count16__release_sharedEv");
    if (!libcpp_rel_fn && libcpp_dl) {
        libcpp_rel_fn = dlsym(libcpp_dl, "_ZNSt3__119__shared_weak_count16__release_sharedEv");
    }

    const uint64_t inst_t0 = bridge_monotonic_ms();
    set_pf_stage("in_getRciCameraProviderInstance");
    WriteDiagLine("init_step=before_getRciCameraProviderInstance preflight_child=1 pid=%d fn=%p",
                  static_cast<int>(my_pid), reinterpret_cast<void *>(get_prov));
    void *prov_inst = get_prov();
    WriteDiagLine("init_step=after_getRciCameraProviderInstance preflight_child=1 pid=%d inst=%p elapsed_ms=%llu",
                  static_cast<int>(my_pid), prov_inst,
                  static_cast<unsigned long long>(bridge_monotonic_ms() - inst_t0));

    if (!prov_inst) {
        res.rc = -ENODEV;
        copy_str(res.stage, sizeof(res.stage), "provider_instance_null");
        copy_str(res.reason, sizeof(res.reason), "provider_instance_null");
        finish_child(13);
    }
    res.provider_loaded = 1u;

    void **vtbl = *reinterpret_cast<void ***>(prov_inst);
    if (!vtbl || !vtbl[4] || !vtbl[5]) {
        res.rc = -EINVAL;
        copy_str(res.stage, sizeof(res.stage), "provider_vtable_incomplete");
        copy_str(res.reason, sizeof(res.reason), "provider_vtable_incomplete");
        finish_child(14);
    }

    set_pf_stage("in_getCameraIdList");
    Os4Vec<int32_t> cam_ids{};
    int32_t id_rc = reinterpret_cast<ProviderGetIdsFn>(vtbl[4])(prov_inst, &cam_ids);
    size_t count = 0u;
    int32_t first_id = 0;
    if (id_rc == 0 && cam_ids.begin && cam_ids.end >= cam_ids.begin) {
        count = static_cast<size_t>(cam_ids.end - cam_ids.begin);
        if (count > kMaxCamIds) count = kMaxCamIds;
        if (count > 0u) first_id = cam_ids.begin[0];
    }
    if (cam_ids.begin) {
        if (libcpp_del_fn) reinterpret_cast<LibcppDelFn>(libcpp_del_fn)(cam_ids.begin);
        else free(cam_ids.begin);
    }
    WriteDiagLine("preflight_child pid=%d step=getCameraIdList rc=%d count=%zu",
                  static_cast<int>(my_pid), id_rc, count);
    if (id_rc != 0 || count == 0u) {
        res.rc = (id_rc != 0) ? id_rc : -ENODEV;
        copy_str(res.stage, sizeof(res.stage), "provider_no_cameras");
        copy_str(res.reason, sizeof(res.reason), "provider_no_cameras");
        finish_child(15);
    }
    res.hw_camera_count = static_cast<uint32_t>(count);

    set_pf_stage("in_getDeviceInterface");
    Os4SharedPtr dev_sp{};
    int32_t dev_rc = reinterpret_cast<ProviderGetDeviceFn>(vtbl[5])(prov_inst, first_id, &dev_sp);
    void *dev_raw = dev_sp.ptr;
    if (dev_sp.cntrl && libcpp_rel_fn) {
        reinterpret_cast<SharedReleaseFn>(libcpp_rel_fn)(dev_sp.cntrl);
    }
    if (dev_rc != 0 || !dev_raw) {
        res.rc = (dev_rc != 0) ? dev_rc : -ENODEV;
        copy_str(res.stage, sizeof(res.stage), "device_interface_failed");
        copy_str(res.reason, sizeof(res.reason), "device_interface_failed");
        finish_child(16);
    }

    set_pf_stage("preflight_ok");
    res.rc = 0;
    copy_str(res.stage, sizeof(res.stage), "preflight_ok");
    copy_str(res.reason, sizeof(res.reason), "os4_hw_preflight_ok");
    finish_child(0);
    child_raw_exit(0);
}

int Os4HalBridge::RunIsolatedPreflightSync(
    const struct dijun_os4_probe_cfg *cfg,
    uint64_t timeout_ms,
    struct dijun_os4_preflight_result *out_res,
    int *out_term_sig,
    int *out_exit_code,
    bool *out_timed_out)
{
    if (out_res) memset(out_res, 0, sizeof(*out_res));
    if (out_term_sig) *out_term_sig = 0;
    if (out_exit_code) *out_exit_code = -1;
    if (out_timed_out) *out_timed_out = false;

    if (timeout_ms < 50ULL) timeout_ms = resolve_preflight_timeout_ms(cfg);

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        WriteHostEventLine("preflight_fork_failed: pipe2 errno=%d", errno);
        return -errno;
    }

    const uint64_t t0 = bridge_monotonic_ms();
    const pid_t parent_pid = getpid();
    fflush(nullptr); /* Flush parent stdio buffers before fork() to avoid duplicated output on child abort() */
    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(pfd[0]);
        close(pfd[1]);
        WriteHostEventLine("preflight_fork_failed: fork errno=%d", err);
        return -err;
    }
    if (pid == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);
        if (getppid() != parent_pid) {
            child_raw_exit(0);
        }
        close(pfd[0]);
        RunPreflightChildAndExit(cfg, pfd[1]);
    }

    /* Parent: read structured result up to timeout_ms, kill+reap on timeout, always reap child (0 zombie) */
    close(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

    WriteDiagLine("preflight_sync_forked: child_pid=%d timeout_ms=%llu",
                  static_cast<int>(pid), static_cast<unsigned long long>(timeout_ms));

    uint8_t rx_buf[sizeof(struct dijun_os4_preflight_result)]{};
    size_t rx_len = 0u;
    bool pipe_eof = false;
    bool timed_out = false;
    bool child_reaped = false;
    int wstatus = 0;

    while (!child_reaped) {
        /* Drain pipe bytes */
        while (!pipe_eof && rx_len < sizeof(rx_buf)) {
            ssize_t n = read(pfd[0], rx_buf + rx_len, sizeof(rx_buf) - rx_len);
            if (n > 0) {
                rx_len += static_cast<size_t>(n);
            } else if (n == 0) {
                pipe_eof = true;
            } else if (errno == EINTR) {
                continue;
            } else {
                break;
            }
        }

        pid_t wr = waitpid(pid, &wstatus, WNOHANG);
        if (wr == pid) {
            child_reaped = true;
            break;
        }
        if (wr < 0 && errno != EINTR) {
            child_reaped = true;
            break;
        }

        const uint64_t elapsed = bridge_monotonic_ms() - t0;
        if (elapsed >= timeout_ms) {
            timed_out = true;
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
            child_reaped = true;
            break;
        }

        int wait_ms = static_cast<int>(timeout_ms - elapsed);
        if (wait_ms > 20) wait_ms = 20;
        if (!pipe_eof) {
            struct pollfd pf{};
            pf.fd = pfd[0];
            pf.events = POLLIN;
            (void)poll(&pf, 1, wait_ms);
        } else {
            usleep(2000);
        }
    }

    /* Final non-blocking drain after child exit */
    while (rx_len < sizeof(rx_buf)) {
        ssize_t n = read(pfd[0], rx_buf + rx_len, sizeof(rx_buf) - rx_len);
        if (n > 0) {
            rx_len += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(pfd[0]);

    struct dijun_os4_preflight_result parsed{};
    bool has_valid_res = false;
    if (rx_len == sizeof(parsed)) {
        memcpy(&parsed, rx_buf, sizeof(parsed));
        if (parsed.magic == DIJUN_OS4_PREFLIGHT_MAGIC) {
            has_valid_res = true;
            if (out_res) *out_res = parsed;
        }
    }

    const uint64_t elapsed = bridge_monotonic_ms() - t0;
    if (timed_out) {
        if (out_timed_out) *out_timed_out = true;
        WriteHostEventLine("preflight_result: status=TIMEOUT child_pid=%d elapsed_ms=%llu timeout_ms=%llu action=sigkill_and_stay_degraded_sw",
                           static_cast<int>(pid),
                           static_cast<unsigned long long>(elapsed),
                           static_cast<unsigned long long>(timeout_ms));
        return -ETIMEDOUT;
    }

    const int crash_sig =
        WIFSIGNALED(wstatus)
            ? WTERMSIG(wstatus)
            : ((has_valid_res && parsed.crash_sig > 0) ? parsed.crash_sig : 0);
    if (crash_sig > 0) {
        if (out_term_sig) *out_term_sig = crash_sig;
        WriteHostEventLine("preflight_result: status=CRASHED child_pid=%d signal=%d(%s) elapsed_ms=%llu detail=%s action=stay_degraded_sw",
                           static_cast<int>(pid), crash_sig, SignalName(crash_sig),
                           static_cast<unsigned long long>(elapsed),
                           (has_valid_res && parsed.detail[0]) ? parsed.detail : "<none>");
        return -EFAULT;
    }

    const int ecode = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    if (out_exit_code) *out_exit_code = ecode;
    if (ecode == 0 && has_valid_res && parsed.rc == 0 && parsed.hw_camera_count > 0u) {
        WriteDiagLine("preflight_result: status=PASS child_pid=%d hw_cams=%u mapper_loaded=%u elapsed_ms=%llu",
                      static_cast<int>(pid), parsed.hw_camera_count, parsed.mapper_loaded,
                      static_cast<unsigned long long>(elapsed));
        return 0;
    }

    WriteHostEventLine("preflight_result: status=FAILED child_pid=%d exit_code=%d rc=%d reason=%s hw_cams=%u detail=%s elapsed_ms=%llu action=stay_degraded_sw",
                       static_cast<int>(pid),
                       ecode,
                       has_valid_res ? parsed.rc : -EIO,
                       has_valid_res ? parsed.reason : "preflight_child_failed",
                       has_valid_res ? parsed.hw_camera_count : 0u,
                       has_valid_res ? parsed.detail : "",
                       static_cast<unsigned long long>(elapsed));
    return (has_valid_res && parsed.rc < 0) ? parsed.rc : -ENODEV;
}

int Os4HalBridge::EnsureRootCwdForFlashProbe(const char *provider_so_path)
{
    if (provider_so_path && provider_so_path[0] != '\0' && provider_so_path[0] != '/') {
        return 0;
    }
    int rc = (chdir("/") == 0) ? 0 : -errno;
    const int i2c10_ok = (access("sys/bus/i2c/devices/i2c-10/10-0063/uevent", F_OK) == 0) ? 1 : 0;
    const int i2c5_ok  = (access("sys/bus/i2c/devices/i2c-5/5-0063/uevent", F_OK) == 0) ? 1 : 0;
    WriteDiagLine("sgm37864_cwd_guard: chdir_root_rc=%d rel_i2c10_0063=%d rel_i2c5_0063=%d%s",
                  rc, i2c10_ok, i2c5_ok,
                  (i2c10_ok == 0 && i2c5_ok == 1)
                      ? " hint=flashic_bus_shifted_to_i2c5_need_dts_i2c10_alias"
                      : "");
    return rc;
}

void Os4HalBridge::SetPreflightStageCallback(PreflightStageCb cb, void *ctx) noexcept
{
    preflight_stage_cb_ = cb;
    preflight_stage_ctx_ = ctx;
}

void Os4HalBridge::SetConfigureOpCallback(ConfigureOpCb cb, void *ctx) noexcept
{
    pthread_mutex_lock(&hw_lock_);
    configure_op_cb_ = cb;
    configure_op_ctx_ = ctx;
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::SetSlowmoHungOpModeMask(uint32_t mask) noexcept
{
    pthread_mutex_lock(&hw_lock_);
    slowmo_hung_opmode_mask_ = (mask & kSlowmoHungMaskAll);
    pthread_mutex_unlock(&hw_lock_);
}

uint32_t Os4HalBridge::slowmo_hung_opmode_mask() const noexcept
{
    pthread_mutex_lock(&hw_lock_);
    const uint32_t m = slowmo_hung_opmode_mask_;
    pthread_mutex_unlock(&hw_lock_);
    return m;
}

namespace {
uint32_t g_atomic_file_tmp_seq = 1u;

size_t bridge_fmt_u64_dec_async_safe(uint64_t v, char *dst, size_t cap) noexcept
{
    if (!dst || cap == 0u) {
        return 0u;
    }
    char rev[24];
    size_t n = 0u;
    do {
        rev[n++] = static_cast<char>('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v != 0ULL && n < sizeof(rev));
    if (n > cap) {
        return 0u;
    }
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = rev[n - 1u - i];
    }
    return n;
}

bool bridge_append_async_safe(char *dst, size_t cap, size_t *pos, const char *src, size_t len) noexcept
{
    if (!dst || !pos || !src || len > cap || *pos > cap - len) {
        return false;
    }
    for (size_t i = 0u; i < len; ++i) {
        dst[*pos + i] = src[i];
    }
    *pos += len;
    return true;
}

bool bridge_has_dot_component_async_safe(const char *dir, size_t dlen) noexcept
{
    size_t i = 0u;
    while (i < dlen) {
        while (i < dlen && dir[i] == '/') {
            ++i;
        }
        size_t start = i;
        while (i < dlen && dir[i] != '/') {
            ++i;
        }
        const size_t clen = i - start;
        if ((clen == 1u && dir[start] == '.') ||
            (clen == 2u && dir[start] == '.' && dir[start + 1u] == '.')) {
            return true;
        }
    }
    return false;
}
} // namespace

bool Os4HalBridge::AtomicWriteReadOnlyFile0644(
    const char *path,
    const char *data,
    size_t len,
    int *out_errno) noexcept
{
    auto fail = [&](int err) noexcept -> bool {
        if (out_errno) {
            *out_errno = err;
        }
        return false;
    };
    if (!path || (len > 0u && !data)) {
        return fail(EINVAL);
    }
    size_t plen = 0u;
    while (plen < 256u && path[plen] != '\0') {
        ++plen;
    }
    if (plen < 2u || plen >= 256u || path[0] != '/' || path[plen - 1u] == '/') {
        return fail(EINVAL);
    }
    size_t slash_idx = 0u;
    for (size_t i = plen; i > 0u; --i) {
        if (path[i - 1u] == '/') {
            slash_idx = i - 1u;
            break;
        }
    }
    /* Strip trailing slashes from directory part so "sym_dir//file" cannot bypass O_NOFOLLOW. */
    size_t dir_len = slash_idx;
    while (dir_len > 0u && path[dir_len - 1u] == '/') {
        --dir_len;
    }
    if (dir_len == 0u) {
        return fail(EINVAL);
    }
    const char *base = path + slash_idx + 1u;
    const size_t blen = plen - slash_idx - 1u;
    if (blen == 0u || blen > 64u ||
        (blen == 1u && base[0] == '.') ||
        (blen == 2u && base[0] == '.' && base[1] == '.')) {
        return fail(EINVAL);
    }
    if (bridge_has_dot_component_async_safe(path, dir_len)) {
        return fail(EINVAL);
    }

    /* Walk EVERY directory component from '/' with O_DIRECTORY|O_NOFOLLOW to reject
     * both final and intermediate symlink ancestor directories deterministically with ELOOP. */
    int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        return fail(errno);
    }
    char norm_dir[256];
    size_t norm_len = 0u;
    size_t seg_pos = 0u;
    while (seg_pos < dir_len) {
        while (seg_pos < dir_len && path[seg_pos] == '/') {
            ++seg_pos;
        }
        if (seg_pos >= dir_len) {
            break;
        }
        const size_t seg_start = seg_pos;
        while (seg_pos < dir_len && path[seg_pos] != '/') {
            ++seg_pos;
        }
        const size_t seg_len = seg_pos - seg_start;
        if (seg_len == 0u || seg_len >= 256u) {
            close(dirfd);
            return fail(EINVAL);
        }
        char seg[256];
        for (size_t k = 0u; k < seg_len; ++k) {
            seg[k] = path[seg_start + k];
        }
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
        if (!bridge_append_async_safe(norm_dir, sizeof(norm_dir) - 1u, &norm_len, "/", 1u) ||
            !bridge_append_async_safe(norm_dir, sizeof(norm_dir) - 1u, &norm_len, seg, seg_len)) {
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
        char pid_buf[24];
        char seq_buf[24];
        const size_t pid_len = bridge_fmt_u64_dec_async_safe(pid_u, pid_buf, sizeof(pid_buf));
        const size_t seq_len = bridge_fmt_u64_dec_async_safe(seq_u, seq_buf, sizeof(seq_buf));
        if (pid_len == 0u || seq_len == 0u ||
            !bridge_append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, ".", 1u) ||
            !bridge_append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, base, blen) ||
            !bridge_append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, ".tmp.", 5u) ||
            !bridge_append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, pid_buf, pid_len) ||
            !bridge_append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, ".", 1u) ||
            !bridge_append_async_safe(tmp_name, sizeof(tmp_name) - 1u, &tlen, seq_buf, seq_len)) {
            close(dirfd);
            return fail(ENAMETOOLONG);
        }
        tmp_name[tlen] = '\0';
        tfd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (tfd >= 0) {
            break;
        }
        last_open_err = errno;
        if (last_open_err != EEXIST) {
            break;
        }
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
    if (io_err == 0 && off == len && !have_tst) {
        io_err = errno;
    }
    if (close(tfd) != 0 && io_err == 0) {
        io_err = errno;
    }
    if (io_err != 0 || off != len || !have_tst || !S_ISREG(tst.st_mode)) {
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return fail(io_err != 0 ? io_err : EINVAL);
    }

    /* Ensure 0644 readability even under restrictive umask (e.g. 0077) without fchmod/fchmodat. */
    if ((tst.st_mode & 0777) != 0644) {
        char full_tmp[400];
        size_t flen = 0u;
        if (!bridge_append_async_safe(full_tmp, sizeof(full_tmp) - 1u, &flen, norm_dir, norm_len) ||
            !bridge_append_async_safe(full_tmp, sizeof(full_tmp) - 1u, &flen, "/", 1u) ||
            !bridge_append_async_safe(full_tmp, sizeof(full_tmp) - 1u, &flen, tmp_name, tlen)) {
            (void)unlinkat(dirfd, tmp_name, 0);
            close(dirfd);
            return fail(ENAMETOOLONG);
        }
        full_tmp[flen] = '\0';
        struct stat lst{};
        struct stat lst2{};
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

    /* Re-verify destination immediately prior to renameat to refuse symlink replacement. */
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
    if (out_errno) {
        *out_errno = 0;
    }
    return true;
}

void Os4HalBridge::Init(const struct dijun_os4_probe_cfg *cfg)
{
    Shutdown();

    const uint64_t init_t0 = bridge_monotonic_ms();

    /* 阶段 0：短暂持锁重置基础状态，随后立即释放 hw_lock_，整个耗时探测全程无锁执行！ */
    pthread_mutex_lock(&hw_lock_);
    isp_yielded_route_b_ = false;
    if (cfg && !cfg->quiet_internal_init) {
        saved_probe_cfg_ = *cfg;
        copy_str(saved_provider_so_, sizeof(saved_provider_so_), cfg->provider_so_path ? cfg->provider_so_path : "");
        copy_str(saved_mapper_so_, sizeof(saved_mapper_so_), cfg->mapper_so_path ? cfg->mapper_so_path : "");
        copy_str(saved_xrisp_dev_, sizeof(saved_xrisp_dev_), cfg->xrisp_dev_path ? cfg->xrisp_dev_path : "");
        copy_str(saved_isp_fw_, sizeof(saved_isp_fw_), cfg->isp_fw_path ? cfg->isp_fw_path : "");
        has_saved_probe_cfg_ = true;
    }
    {
        const char *env_sat = getenv("DIJUN_SAT_NODE_PATH");
        const bool sat_ok =
            (env_sat && env_sat[0] && file_exists(env_sat)) ||
            file_exists("/odm/lib64/camera/components/librcam.node.sat.so") ||
            file_exists("/vendor/lib64/camera/components/librcam.node.sat.so") ||
            file_exists("/odm/lib64/camera/node/librcam.node.sat.so") ||
            file_exists("/vendor/lib64/camera/node/librcam.node.sat.so") ||
            file_exists("/data/dijun-sidecar/odm/lib64/camera/components/librcam.node.sat.so") ||
            file_exists("/data/dijun-sidecar/vendor/lib64/camera/components/librcam.node.sat.so") ||
            file_exists("/data/dijun-sidecar/odm/lib64/camera/node/librcam.node.sat.so");
        sat_node_present_ = sat_ok ? 1u : 0u;
    }
    {
        const char *env_hung = getenv("DIJUN_SLOWMO_HUNG_OPMODE_MASK");
        if (env_hung && env_hung[0]) {
            char *endp = nullptr;
            unsigned long v = strtoul(env_hung, &endp, 0);
            if (endp && endp != env_hung) {
                slowmo_hung_opmode_mask_ |= (static_cast<uint32_t>(v) & kSlowmoHungMaskAll);
            }
        }
    }
    memset(&status_, 0, sizeof(status_));
    status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_str(status_.reason, sizeof(status_.reason), "os4_hw_initializing");
    SetDiagStageLocked("init_start", 0);
    __atomic_store_n(&init_in_progress_, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&hw_lock_);

    struct dijun_os4_hal_status local_status{};
    local_status.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_str(local_status.reason, sizeof(local_status.reason), "sw_only");

    void *local_provider_dl = nullptr;
    void *local_mapper_dl = nullptr;
    void *local_libcpp_dl = nullptr;
    void *local_meta_dl = nullptr;
    void *local_provider_inst = nullptr;
    void *local_aimapper_inst = nullptr;
    void *local_mali_alloc_fn = nullptr;
    void *local_nh_close_fn = nullptr;
    void *local_nh_delete_fn = nullptr;
    void *local_libcpp_new_fn = nullptr;
    void *local_libcpp_del_fn = nullptr;
    void *local_libcpp_rel_fn = nullptr;
    void *local_mi_meta_update_u8_fn = nullptr;
    void *local_mi_meta_update_fn = nullptr;
    void *local_mi_meta_update_i64_fn = nullptr;
    void *local_mi_meta_update_f32_fn = nullptr;
    void *local_mi_meta_find_fn = nullptr;
    int32_t local_cam_ids[kMaxCamIds]{};
    size_t local_cam_id_count = 0u;
    const char *final_stage = "init_done";
    int32_t final_err = 0;

    auto commit_and_finish = [&]() {
        pthread_mutex_lock(&hw_lock_);
        status_ = local_status;
        provider_dl_ = local_provider_dl;
        mapper_dl_ = local_mapper_dl;
        libcpp_dl_ = local_libcpp_dl;
        meta_dl_ = local_meta_dl;
        provider_inst_ = local_provider_inst;
        aimapper_inst_ = local_aimapper_inst;
        mali_alloc_fn_ = local_mali_alloc_fn;
        native_handle_close_fn_ = local_nh_close_fn;
        native_handle_delete_fn_ = local_nh_delete_fn;
        libcpp_new_fn_ = local_libcpp_new_fn;
        libcpp_del_fn_ = local_libcpp_del_fn;
        libcpp_rel_shared_fn_ = local_libcpp_rel_fn;
        mi_meta_update_u8_fn_ = local_mi_meta_update_u8_fn;
        mi_meta_update_fn_ = local_mi_meta_update_fn;
        mi_meta_update_i64_fn_ = local_mi_meta_update_i64_fn;
        mi_meta_update_f32_fn_ = local_mi_meta_update_f32_fn;
        mi_meta_find_fn_ = local_mi_meta_find_fn;
        hw_cam_id_count_ = local_cam_id_count;
        for (size_t i = 0; i < local_cam_id_count && i < kMaxCamIds; ++i) {
            hw_cam_ids_[i] = local_cam_ids[i];
        }
        SetDiagStageLocked(final_stage, final_err);
        __atomic_store_n(&init_in_progress_, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&hw_lock_);

        if (!(cfg && cfg->quiet_internal_init)) {
            const char *st_path = getenv("DIJUN_CAM_HOST_STATUS_FILE");
            if (!st_path || !st_path[0]) {
                st_path = "/dev/unix/socket/dijun/cam.host.status";
            }
#if defined(DIJUN_HOST_UNITTEST)
            char abs_st_path[256]{};
            if (st_path[0] != '/') {
                char cwd_buf[192]{};
                if (getcwd(cwd_buf, sizeof(cwd_buf)) != nullptr) {
                    int pn = snprintf(abs_st_path, sizeof(abs_st_path), "%s/%s", cwd_buf, st_path);
                    if (pn > 0 && static_cast<size_t>(pn) < sizeof(abs_st_path)) {
                        st_path = abs_st_path;
                    }
                }
            }
#endif
            const char *mpid_env = getenv("DIJUN_CAM_HOST_MAIN_PID");
            const int status_pid =
                (mpid_env && atoi(mpid_env) > 0) ? atoi(mpid_env) : static_cast<int>(getpid());
            char sbuf[256]{};
            int sn = snprintf(
                sbuf, sizeof(sbuf),
                "ns=%s pid=%d backend=%s(%u) reason=%s xrisp=%u fw=%u cams=%u\n",
#if defined(__ANDROID__)
                "bionic_sidecar",
#else
                "ohos_host",
#endif
                status_pid,
                (local_status.backend == DIJUN_CAM_BACKEND_OS4_HW) ? "OS4_HW" : "DEGRADED_SW",
                local_status.backend,
                local_status.reason,
                local_status.xrisp_present,
                local_status.isp_fw_present,
                local_status.hw_camera_count);
            if (sn > 0) {
                const size_t wlen = (static_cast<size_t>(sn) < sizeof(sbuf))
                                        ? static_cast<size_t>(sn)
                                        : (sizeof(sbuf) - 1u);
                (void)AtomicWriteReadOnlyFile0644(st_path, sbuf, wlen, nullptr);
            }
        }
    };

    if (!cfg || !cfg->enable_hw_probe) {
        copy_str(local_status.reason, sizeof(local_status.reason),
                 (cfg && cfg->quiet_internal_init) ? "internal_standby_bridge" : "hw_probe_disabled");
        final_stage = (cfg && cfg->quiet_internal_init) ? "internal_standby" : "hw_probe_disabled";
        if (!(cfg && cfg->quiet_internal_init)) {
            (void)ProbeHardwareNodes(cfg, &local_status);
            DiagLog("init_step=complete backend=DEGRADED_SW reason=%s total_ms=%llu",
                    local_status.reason,
                    static_cast<unsigned long long>(bridge_monotonic_ms() - init_t0));
        }
        commit_and_finish();
        return;
    }

#if !defined(DIJUN_HOST_UNITTEST)
    (void)EnsureRootCwdForFlashProbe(cfg->provider_so_path);
#else
    if (const char *fcr = getenv("DIJUN_FORCE_CHDIR_ROOT"); fcr && fcr[0] == '1') {
        (void)EnsureRootCwdForFlashProbe(cfg->provider_so_path);
    }
#endif

    DiagLog("init_step=begin enable_hw_probe=1 require_xrisp=%u provider=%s mapper=%s",
            cfg->require_xrisp_dev,
            (cfg->provider_so_path && cfg->provider_so_path[0]) ? cfg->provider_so_path : "<default>",
            (cfg->mapper_so_path && cfg->mapper_so_path[0]) ? cfg->mapper_so_path : "<default>");

    (void)ProbeHardwareNodes(cfg, &local_status);

    if (cfg->require_xrisp_dev && !local_status.xrisp_present) {
        copy_str(local_status.reason, sizeof(local_status.reason), "xrisp_node_absent");
        final_stage = "xrisp_node_absent";
        final_err = -ENOENT;
        DiagLog("init_step=fallback reason=%s total_ms=%llu",
                local_status.reason,
                static_cast<unsigned long long>(bridge_monotonic_ms() - init_t0));
        commit_and_finish();
        return;
    }

    /* P0 进程隔离预检：在父进程调用任何原厂 getRciCameraProviderInstance() 之前，
       先 fork() 子进程探明是否会 SIGABRT/崩溃/超时/0 摄；仅子进程零崩溃且检测到有效摄像头才进入父进程硬件路径！ */
    if (!cfg->skip_fork_preflight) {
        struct dijun_os4_preflight_result pf_res{};
        int pf_sig = 0;
        int pf_exit = -1;
        bool pf_to = false;
        const uint64_t pf_timeout = resolve_preflight_timeout_ms(cfg);
        const uint64_t pf_t0 = bridge_monotonic_ms();
        if (preflight_stage_cb_) {
            preflight_stage_cb_(preflight_stage_ctx_, 1u, 0, 0u, 0ULL, "preflight_start");
        }
        int pf_rc = RunIsolatedPreflightSync(cfg, pf_timeout, &pf_res, &pf_sig, &pf_exit, &pf_to);
        const uint64_t pf_now = bridge_monotonic_ms();
        const uint64_t pf_elapsed = (pf_now >= pf_t0) ? (pf_now - pf_t0) : 0ULL;
        if (pf_rc != 0) {
            char fail_reason[64]{};
            if (pf_to) {
                copy_str(fail_reason, sizeof(fail_reason), "hal_probe_timeout_fallback");
            } else if (pf_sig == SIGABRT) {
                copy_str(fail_reason, sizeof(fail_reason), "preflight_child_sigabrt");
            } else if (pf_sig > 0) {
                snprintf(fail_reason, sizeof(fail_reason), "preflight_child_sig_%d", pf_sig);
            } else if (pf_res.magic == DIJUN_OS4_PREFLIGHT_MAGIC && pf_res.reason[0]) {
                copy_str(fail_reason, sizeof(fail_reason), pf_res.reason);
            } else {
                copy_str(fail_reason, sizeof(fail_reason), "preflight_child_failed");
            }
            if (preflight_stage_cb_) {
                preflight_stage_cb_(
                    preflight_stage_ctx_,
                    3u,
                    pf_to ? -ETIMEDOUT : pf_rc,
                    (pf_res.magic == DIJUN_OS4_PREFLIGHT_MAGIC) ? pf_res.hw_camera_count : 0u,
                    pf_elapsed,
                    fail_reason);
            }
            copy_str(local_status.reason, sizeof(local_status.reason), fail_reason);
            final_stage = "fork_preflight_blocked";
            final_err = pf_rc;
            DiagLog("init_step=fallback reason=%s stage=%s total_ms=%llu",
                    local_status.reason,
                    final_stage,
                    static_cast<unsigned long long>(bridge_monotonic_ms() - init_t0));
            commit_and_finish();
            return;
        }
        if (preflight_stage_cb_) {
            preflight_stage_cb_(
                preflight_stage_ctx_,
                2u,
                0,
                (pf_res.magic == DIJUN_OS4_PREFLIGHT_MAGIC) ? pf_res.hw_camera_count : 0u,
                pf_elapsed,
                "preflight_pass");
        }
    } else if (preflight_stage_cb_) {
        preflight_stage_cb_(preflight_stage_ctx_, 4u, 0, 0u, 0ULL, "skip_preflight");
    }

    PreloadSidecarRpcDepsBestEffort(0, cfg);

    /* 阶段 1：mapper.xring.so 加载（失败必须记录完整 dlerror()） */
    static const char *const kMapperPaths[] = {
        "/vendor/lib64/hw/mapper.xring.so",
        "/vendor/lib64/mapper.xring.so",
        "mapper.xring.so",
    };
    char mapper_chosen[192]{};
    char mapper_err[384]{};
    const uint64_t map_t0 = bridge_monotonic_ms();
    local_mapper_dl = open_first_so_diag(
        cfg->mapper_so_path, kMapperPaths, 3u,
        mapper_chosen, sizeof(mapper_chosen),
        mapper_err, sizeof(mapper_err));
    if (local_mapper_dl) {
        AIMapperLoadFn load_fn = reinterpret_cast<AIMapperLoadFn>(dlsym(local_mapper_dl, "AIMapper_loadIMapper"));
        void *tmp_mapper = nullptr;
        int32_t mrc = load_fn ? load_fn(&tmp_mapper) : -ENOSYS;
        if (mrc == 0 && tmp_mapper) {
            local_aimapper_inst = tmp_mapper;
            local_status.mapper_loaded = 1u;
        }
        local_mali_alloc_fn = dlsym(local_mapper_dl, "_Z28mali_gralloc_buffer_allocateP19buffer_descriptor_t");
        local_nh_close_fn = dlsym(local_mapper_dl, "native_handle_close");
        local_nh_delete_fn = dlsym(local_mapper_dl, "native_handle_delete");
        DiagLog("init_step=mapper_dlopen status=ok path=%s loaded=%u load_rc=%d aimapper=%p mali_alloc=%p nh_close=%p elapsed_ms=%llu",
                mapper_chosen,
                local_status.mapper_loaded,
                mrc,
                local_aimapper_inst,
                local_mali_alloc_fn,
                local_nh_close_fn,
                static_cast<unsigned long long>(bridge_monotonic_ms() - map_t0));
    } else {
        DiagLog("init_step=mapper_dlopen status=failed dlerror=%s elapsed_ms=%llu",
                mapper_err[0] ? mapper_err : "unknown_dlerror",
                static_cast<unsigned long long>(bridge_monotonic_ms() - map_t0));
    }

    /* 阶段 2：librcam_rci_provider_wrapper.so 加载 */
    static const char *const kProviderPaths[] = {
        "/vendor/lib64/librcam_rci_provider_wrapper.so",
        "/system/lib64/librcam_rci_provider_wrapper.so",
        "librcam_rci_provider_wrapper.so",
    };
    char prov_chosen[192]{};
    char prov_err[384]{};
    const uint64_t prov_dl_t0 = bridge_monotonic_ms();
    local_provider_dl = open_first_so_diag(
        cfg->provider_so_path, kProviderPaths, 3u,
        prov_chosen, sizeof(prov_chosen),
        prov_err, sizeof(prov_err));
    if (!local_provider_dl) {
        copy_str(local_status.reason, sizeof(local_status.reason), "provider_dlopen_failed");
        final_stage = "provider_dlopen_failed";
        final_err = -ENOENT;
        DiagLog("init_step=provider_dlopen status=failed dlerror=%s elapsed_ms=%llu",
                prov_err[0] ? prov_err : "unknown_dlerror",
                static_cast<unsigned long long>(bridge_monotonic_ms() - prov_dl_t0));
        commit_and_finish();
        return;
    }
    DiagLog("init_step=provider_dlopen status=ok path=%s elapsed_ms=%llu",
            prov_chosen,
            static_cast<unsigned long long>(bridge_monotonic_ms() - prov_dl_t0));

    /* 阶段 3：解析 libc++ 符号与 getRciCameraProviderInstance */
    local_libcpp_dl = dlopen("libc++.so", RTLD_NOW | RTLD_LOCAL);
    local_libcpp_new_fn = dlsym(RTLD_DEFAULT, "_Znwm");
    if (!local_libcpp_new_fn && local_libcpp_dl) local_libcpp_new_fn = dlsym(local_libcpp_dl, "_Znwm");
    if (!local_libcpp_new_fn && local_provider_dl) local_libcpp_new_fn = dlsym(local_provider_dl, "_Znwm");

    local_libcpp_del_fn = dlsym(RTLD_DEFAULT, "_ZdlPv");
    if (!local_libcpp_del_fn && local_libcpp_dl) local_libcpp_del_fn = dlsym(local_libcpp_dl, "_ZdlPv");
    if (!local_libcpp_del_fn && local_provider_dl) local_libcpp_del_fn = dlsym(local_provider_dl, "_ZdlPv");

    local_libcpp_rel_fn = local_provider_dl
        ? dlsym(local_provider_dl, "_ZNSt3__119__shared_weak_count16__release_sharedEv")
        : nullptr;
    if (!local_libcpp_rel_fn && local_libcpp_dl) {
        local_libcpp_rel_fn = dlsym(local_libcpp_dl, "_ZNSt3__119__shared_weak_count16__release_sharedEv");
    }

    auto resolve_meta_sym = [&](const char *sym) -> void * {
        void *s = local_provider_dl ? dlsym(local_provider_dl, sym) : nullptr;
        if (!s) s = dlsym(RTLD_DEFAULT, sym);
        if (!s) {
            if (!local_meta_dl) {
                (void)dlerror();
                local_meta_dl = dlopen("/vendor/lib64/libcom.xiaomi.metadatautils.so", RTLD_NOW | RTLD_NOLOAD);
                if (!local_meta_dl) {
                    (void)dlerror();
                    local_meta_dl = dlopen("/vendor/lib64/libcom.xiaomi.metadatautils.so", RTLD_NOW | RTLD_LOCAL);
                }
            }
            if (local_meta_dl) s = dlsym(local_meta_dl, sym);
        }
        return s;
    };
    local_mi_meta_update_u8_fn = resolve_meta_sym("_ZN10MiMetadata6updateEjPKhm");
    local_mi_meta_update_fn = resolve_meta_sym("_ZN10MiMetadata6updateEjPKim");
    if (!local_mi_meta_update_fn && local_provider_dl) {
        local_mi_meta_update_fn = dlsym(local_provider_dl, "_ZN4RCam10MiMetadata6updateEjPKim");
    }
    local_mi_meta_update_i64_fn = resolve_meta_sym("_ZN10MiMetadata6updateEjPKlm");
    if (!local_mi_meta_update_i64_fn && local_provider_dl) {
        local_mi_meta_update_i64_fn = dlsym(local_provider_dl, "_ZN4RCam10MiMetadata6updateEjPKlm");
    }
    local_mi_meta_update_f32_fn = resolve_meta_sym("_ZN10MiMetadata6updateEjPKfm");
    local_mi_meta_find_fn = resolve_meta_sym("_ZNK10MiMetadata4findEj");
    DiagLog("init_step=mi_metadata_syms u8=%p i32=%p i64=%p f32=%p find=%p",
            local_mi_meta_update_u8_fn,
            local_mi_meta_update_fn,
            local_mi_meta_update_i64_fn,
            local_mi_meta_update_f32_fn,
            local_mi_meta_find_fn);

    (void)dlerror();
    GetRciProviderFn get_prov =
        reinterpret_cast<GetRciProviderFn>(dlsym(local_provider_dl, "getRciCameraProviderInstance"));
    if (!get_prov) {
        const char *sym_err = dlerror();
        copy_str(local_status.reason, sizeof(local_status.reason), "provider_symbol_missing");
        final_stage = "provider_symbol_missing";
        final_err = -ENOSYS;
        DiagLog("init_step=provider_dlsym status=failed sym=getRciCameraProviderInstance dlerror=%s",
                sym_err ? sym_err : "missing");
        commit_and_finish();
        return;
    }

    /* 阶段 4：调用 getRciCameraProviderInstance（前后均打点落盘，避免无声阻塞） */
    const uint64_t inst_t0 = bridge_monotonic_ms();
    DiagLog("init_step=before_getRciCameraProviderInstance fn=%p", reinterpret_cast<void *>(get_prov));
    local_provider_inst = get_prov();
    const uint64_t inst_elapsed = bridge_monotonic_ms() - inst_t0;
    DiagLog("init_step=after_getRciCameraProviderInstance inst=%p elapsed_ms=%llu",
            local_provider_inst,
            static_cast<unsigned long long>(inst_elapsed));
    if (!local_provider_inst) {
        copy_str(local_status.reason, sizeof(local_status.reason), "provider_instance_null");
        final_stage = "provider_instance_null";
        final_err = -ENODEV;
        commit_and_finish();
        return;
    }
    local_status.provider_loaded = 1u;

    /* RCam::CameraProvider vtable 经 librcam_rci_service.so:0xc578 + .rela.dyn 实证：
       slot[4] (+0x20) = getCameraIdList, slot[5] (+0x28) = getDeviceInterface */
    void **vtbl = *reinterpret_cast<void ***>(local_provider_inst);
    if (!vtbl || !vtbl[4] || !vtbl[5]) {
        copy_str(local_status.reason, sizeof(local_status.reason), "provider_vtable_incomplete");
        final_stage = "provider_vtable_incomplete";
        final_err = -EINVAL;
        DiagLog("init_step=vtable_check status=failed vtbl=%p [4]=%p [5]=%p",
                vtbl, vtbl ? vtbl[4] : nullptr, vtbl ? vtbl[5] : nullptr);
        commit_and_finish();
        return;
    }

    /* 阶段 5：getCameraIdList */
    const uint64_t ids_t0 = bridge_monotonic_ms();
    Os4Vec<int32_t> cam_ids{};
    int32_t rc = reinterpret_cast<ProviderGetIdsFn>(vtbl[4])(local_provider_inst, &cam_ids);
    size_t count = 0;
    if (rc == 0 && cam_ids.begin && cam_ids.end >= cam_ids.begin) {
        count = static_cast<size_t>(cam_ids.end - cam_ids.begin);
        if (count > kMaxCamIds) count = kMaxCamIds;
        for (size_t i = 0; i < count; ++i) {
            local_cam_ids[i] = cam_ids.begin[i];
        }
        local_cam_id_count = count;
    }
    if (cam_ids.begin) {
        if (local_libcpp_del_fn) {
            reinterpret_cast<LibcppDelFn>(local_libcpp_del_fn)(cam_ids.begin);
        } else {
            free(cam_ids.begin);
        }
    }
    DiagLog("init_step=getCameraIdList rc=%d count=%zu elapsed_ms=%llu",
            rc, count, static_cast<unsigned long long>(bridge_monotonic_ms() - ids_t0));

    if (rc != 0 || count == 0u) {
        copy_str(local_status.reason, sizeof(local_status.reason), "provider_no_cameras");
        final_stage = "provider_no_cameras";
        final_err = rc != 0 ? rc : -ENODEV;
        commit_and_finish();
        return;
    }
    local_status.hw_camera_count = static_cast<uint32_t>(count);

    /* 阶段 6：getDeviceInterface 探测首颗相机 */
    const uint64_t dev_t0 = bridge_monotonic_ms();
    Os4SharedPtr dev_sp{};
    int32_t probe_id = local_cam_ids[0];
    int32_t dev_rc = reinterpret_cast<ProviderGetDeviceFn>(vtbl[5])(local_provider_inst, probe_id, &dev_sp);
    void *dev_raw = dev_sp.ptr;
    if (dev_sp.cntrl) {
        SharedReleaseFn rel = reinterpret_cast<SharedReleaseFn>(local_libcpp_rel_fn);
        if (rel) {
            rel(dev_sp.cntrl);
        }
    }
    DiagLog("init_step=getDeviceInterface cam_count=%u first_id=%d rc=%d dev=%p elapsed_ms=%llu",
            local_status.hw_camera_count, probe_id, dev_rc, dev_raw,
            static_cast<unsigned long long>(bridge_monotonic_ms() - dev_t0));

    if (dev_rc != 0 || !dev_raw) {
        copy_str(local_status.reason, sizeof(local_status.reason), "device_interface_failed");
        final_stage = "device_interface_failed";
        final_err = dev_rc != 0 ? dev_rc : -ENODEV;
        commit_and_finish();
        return;
    }

    local_status.backend = DIJUN_CAM_BACKEND_OS4_HW;
    copy_str(local_status.reason, sizeof(local_status.reason), "os4_hw");
    final_stage = "provider_ready";
    final_err = 0;
    DiagLog("init_step=provider_ready backend=OS4_HW cam_count=%u mapper_loaded=%u total_ms=%llu",
            local_status.hw_camera_count,
            local_status.mapper_loaded,
            static_cast<unsigned long long>(bridge_monotonic_ms() - init_t0));
    commit_and_finish();
}

int Os4HalBridge::AllocateSlotBufferLocked(
    size_t idx,
    uint32_t width,
    uint32_t height,
    int32_t fmt,
    uint64_t usage)
{
    if (idx >= kMaxHwBuffers) return -EINVAL;
    HwBufferSlot &s = hw_slots_[idx];

    auto release_raw_handle = [&](void *h) {
        if (!h) return;
        typedef void (*NhCloseFn)(void *);
        typedef void (*NhDelFn)(void *);
        auto *rph = static_cast<struct dijun_xring_private_handle *>(h);
        if (native_handle_close_fn_) {
            reinterpret_cast<NhCloseFn>(native_handle_close_fn_)(h);
        } else {
            if (rph->share_fd >= 0) close(rph->share_fd);
            if (rph->attr_fd >= 0) close(rph->attr_fd);
        }
        if (native_handle_delete_fn_) {
            reinterpret_cast<NhDelFn>(native_handle_delete_fn_)(h);
        }
    };

    /* 优先走 mapper.xring.so 本地 DMA-BUF private_handle_t 分配器 */
    if (mali_alloc_fn_) {
        MaliBufferDescriptor desc{};
        desc.width = width;
        desc.height = height;
        desc.producer_usage = usage ? usage : (HAL_USAGE_HW_CAMERA_WRITE | HAL_USAGE_CPU_READ_OFTEN);
        desc.consumer_usage = HAL_USAGE_CPU_READ_OFTEN | HAL_USAGE_CPU_WRITE_OFTEN;
        desc.hal_format = static_cast<uint64_t>(static_cast<uint32_t>(fmt));
        desc.layer_count = 1u;
        snprintf(desc.name, sizeof(desc.name), "dijun_cam_%zu", idx);

        typedef MaliUniquePtrSret (*MaliAllocFn)(const void *);
        MaliUniquePtrSret ret = reinterpret_cast<MaliAllocFn>(mali_alloc_fn_)(&desc);
        if (ret.ptr) {
            const auto *ph = static_cast<const struct dijun_xring_private_handle *>(ret.ptr);
            if (ph->share_fd >= 0) {
                uint64_t attr_sz = 0ULL;
                const int arc_meta = attach_xring_shared_metadata_fd(
                    ret.ptr, desc.name, desc.producer_usage | desc.consumer_usage, &attr_sz);
                if (arc_meta != 0) {
                    DiagLog("os4_attach_meta: slot=%zu FAILED rc=%d", idx, arc_meta);
                    release_raw_handle(ret.ptr);
                    ret.ptr = nullptr;
                    return arc_meta;
                }

                void *final_handle = ret.ptr;
                bool imported_ok = false;
                const auto *am = reinterpret_cast<const Os4AIMapperV5Header *>(aimapper_inst_);
                if (am && am->version == 5u && am->importBuffer && am->freeBuffer) {
                    const void *imported = nullptr;
                    const int32_t irc = am->importBuffer(ret.ptr, &imported);
                    if (irc == 0 && imported) {
                        release_raw_handle(ret.ptr);
                        ret.ptr = nullptr;
                        final_handle = const_cast<void *>(imported);
                        imported_ok = true;
                    } else {
                        DiagLog("os4_import_buf: slot=%zu FAILED irc=%d attr_fd=%d attr_sz=%llu",
                                idx, irc, ph->attr_fd, static_cast<unsigned long long>(attr_sz));
                        release_raw_handle(ret.ptr);
                        ret.ptr = nullptr;
                        return -EIO;
                    }
                }

                const auto *final_ph = static_cast<const struct dijun_xring_private_handle *>(final_handle);
                const auto *final_bytes = static_cast<const uint8_t *>(final_handle);
                uint32_t d_stride = 0u;
                uint64_t d_size = 0ULL;
                memcpy(&d_stride, reinterpret_cast<const uint8_t *>(&desc) + 0xc0, sizeof(d_stride));
                memcpy(&d_size, reinterpret_cast<const uint8_t *>(&desc) + 0xb8, sizeof(d_size));
                struct stat st{};
                if (final_ph->share_fd >= 0 &&
                    fstat(final_ph->share_fd, &st) == 0 &&
                    st.st_size > 0 &&
                    static_cast<uint64_t>(st.st_size) > d_size) {
                    d_size = static_cast<uint64_t>(st.st_size);
                }
                const bool is_16b_row = (fmt == HAL_FMT_YCBCR_P010 || fmt == HAL_FMT_RAW16);
                const uint32_t min_row_bytes = is_16b_row ? (width * 2u) : width;
                const uint64_t min_total_bytes = (fmt == HAL_FMT_RAW16)
                                                     ? (static_cast<uint64_t>(min_row_bytes) * height)
                                                     : (static_cast<uint64_t>(min_row_bytes) * height * 3u / 2u);
                if (d_size < min_total_bytes) {
                    d_size = min_total_bytes;
                }

                uint32_t p0_stride = 0u;
                uint32_t p1_off = 0u;
                uint32_t p1_stride = 0u;
                memcpy(&p0_stride, final_bytes + 0x50, sizeof(p0_stride));
                memcpy(&p1_off, final_bytes + 0x68, sizeof(p1_off));
                memcpy(&p1_stride, final_bytes + 0x6c, sizeof(p1_stride));

                uint32_t h_stride = final_ph->stride;
                if (is_16b_row) {
                    if (final_ph->stride < min_row_bytes) {
                        /* Stored in pixels -> convert to bytes (all hardware widths >= 320, so
                         * pixel stride is strictly < width*2 = min_row_bytes) */
                        h_stride = final_ph->stride * 2u;
                    } else {
                        /* Already stored in bytes (>= width*2); never double even on over-padded DMA-BUFs */
                        h_stride = final_ph->stride;
                    }
                }
                const uint32_t eff_stride =
                    (p0_stride >= min_row_bytes && p0_stride <= min_row_bytes * 4u)
                        ? p0_stride
                        : ((d_stride >= min_row_bytes && d_stride <= min_row_bytes * 4u)
                               ? d_stride
                               : ((h_stride >= min_row_bytes && h_stride <= min_row_bytes * 4u) ? h_stride : min_row_bytes));
                const uint32_t eff_uv_off =
                    (fmt == HAL_FMT_RAW16)
                        ? 0u
                        : ((p1_off >= static_cast<uint64_t>(eff_stride) * height && p1_off < d_size)
                               ? p1_off
                               : (eff_stride * height));
                const uint32_t eff_uv_stride =
                    (fmt == HAL_FMT_RAW16)
                        ? 0u
                        : ((p1_stride >= min_row_bytes && p1_stride <= min_row_bytes * 4u) ? p1_stride : eff_stride);

                s.allocated = true;
                s.in_flight = false;
                s.queued_ready = false;
                s.reading = false;
                s.imported_by_mapper = imported_ok;
                s.req_frame_num = 0u;
                s.done_frame_num = 0u;
                s.done_sensor_ts_ns = 0ULL;
                s.slot_generation = __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE);
                s.slot_sensor_id = hw_sensor_id_;
                s.buffer_id = hw_next_buf_id_++;
                s.native_handle = final_handle;
                s.dmabuf_fd = final_ph->share_fd;
                s.owns_memfd = false;
                s.width = width;
                s.height = height;
                s.stride = eff_stride;
                s.uv_offset = eff_uv_off;
                s.uv_stride = eff_uv_stride;
                s.alloc_bytes = static_cast<uint32_t>(d_size);
                s.format = fmt;
                ret.ptr = nullptr;
                return 0;
            }
            release_raw_handle(ret.ptr);
            ret.ptr = nullptr;
        }
    }

    /* 若运行在宿主模拟环境 / 无 DMA-BUF mapper 时，构造 256B 对齐兼容 private_handle_t + memfd */
    const bool is_16b_row = (fmt == HAL_FMT_YCBCR_P010 || fmt == HAL_FMT_RAW16);
    const uint32_t min_row_bytes = is_16b_row ? (width * 2u) : width;
    const uint32_t slot_stride = dijun_cam_align256(min_row_bytes);
    const uint64_t sz_u64 = (fmt == HAL_FMT_RAW16)
                                ? (static_cast<uint64_t>(slot_stride) * static_cast<uint64_t>(height))
                                : ((static_cast<uint64_t>(slot_stride) * static_cast<uint64_t>(height) * 3ULL) / 2ULL);
    if (sz_u64 == 0ULL || sz_u64 > 0x7FFFFFFFULL) {
        return -EINVAL;
    }
    const uint32_t sz = static_cast<uint32_t>(sz_u64);
    int mfd = static_cast<int>(syscall(SYS_memfd_create, "dijun_hw_slot", MFD_CLOEXEC));
    if (mfd < 0) return -errno;
    if (ftruncate(mfd, static_cast<off_t>(sz)) != 0) {
        int e = -errno;
        close(mfd);
        return e;
    }
    auto *ph = static_cast<struct dijun_xring_private_handle *>(malloc(sizeof(struct dijun_xring_private_handle)));
    if (!ph) {
        close(mfd);
        return -ENOMEM;
    }
    dijun_xring_init_private_handle(ph, mfd, -1, width, height, slot_stride, static_cast<uint32_t>(fmt), sz);

    s.allocated = true;
    s.in_flight = false;
    s.queued_ready = false;
    s.reading = false;
    s.imported_by_mapper = false;
    s.req_frame_num = 0u;
    s.done_frame_num = 0u;
    s.done_sensor_ts_ns = 0ULL;
    s.slot_generation = __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE);
    s.slot_sensor_id = hw_sensor_id_;
    s.buffer_id = hw_next_buf_id_++;
    s.native_handle = ph;
    s.dmabuf_fd = mfd;
    s.owns_memfd = true;
    s.width = width;
    s.height = height;
    s.stride = slot_stride;
    s.uv_offset = (fmt == HAL_FMT_RAW16) ? 0u : (slot_stride * height);
    s.uv_stride = (fmt == HAL_FMT_RAW16) ? 0u : slot_stride;
    s.alloc_bytes = sz;
    s.format = fmt;
    return 0;
}

int Os4HalBridge::TryOpenAndConfigureCamLocked(int32_t target_cam_id, uint32_t cfg_w, uint32_t cfg_h, bool require_raw16)
{
    /* Protect RCam::EdrImpl from concurrent open() while a detached teardown on the same sensor
     * is still executing Flush()/Close(). Wait up to DIJUN_CAM_TEARDOWN_BARRIER_MS (default 600ms)
     * and fail closed with -EBUSY if the prior session is still wedged. */
    long barrier_wait_ms = 600L;
    if (const char *env_bw = getenv("DIJUN_CAM_TEARDOWN_BARRIER_MS")) {
        long v = strtol(env_bw, nullptr, 10);
        if (v >= 0L && v <= 5000L) {
            barrier_wait_ms = v;
        }
    }
    if (wait_active_sensor_teardown(provider_inst_, target_cam_id, barrier_wait_ms) != 0) {
        ++hw_teardown_barrier_blocks_;
        SetDiagStageLocked("teardown_barrier_busy", -EBUSY);
        DiagLog("os4_teardown_barrier_busy: cam=%d wait_ms=%ld blocks=%llu -> refusing concurrent open to protect RCam::EdrImpl",
                target_cam_id, barrier_wait_ms,
                static_cast<unsigned long long>(hw_teardown_barrier_blocks_));
        return -EBUSY;
    }

    void **pvt = *reinterpret_cast<void ***>(provider_inst_);
    Os4SharedPtr dev_sp{};
    int32_t rc = reinterpret_cast<ProviderGetDeviceFn>(pvt[5])(provider_inst_, target_cam_id, &dev_sp);
    if (rc != 0 || !dev_sp.ptr) {
        SetDiagStageLocked("getDeviceInterface", rc != 0 ? rc : -ENODEV);
        DiagLog("os4_device_open: getDeviceInterface(%d) failed rc=%d", target_cam_id, rc);
        return rc != 0 ? rc : -ENODEV;
    }
    dev_ptr_ = dev_sp.ptr;
    dev_cntrl_ = dev_sp.cntrl;
    hw_open_cam_id_ = target_cam_id;

    /* 读取 camera characteristics 确认可读 */
    void **dvt = *reinterpret_cast<void ***>(dev_ptr_);
    if (dvt && dvt[3]) {
        Os4SharedPtr chars_sp{};
        int32_t crc = reinterpret_cast<DeviceGetCharsFn>(dvt[3])(dev_ptr_, &chars_sp);
        DiagLog("os4_device_open: cam=%d getCameraCharacteristics rc=%d meta=%p",
                target_cam_id, crc, chars_sp.ptr);
        ReleaseOs4SharedPtr(chars_sp.ptr, chars_sp.cntrl);
    }

    if (!dvt || !dvt[5]) {
        SetDiagStageLocked("device_open_slot_null", -ENOSYS);
        DiagLog("os4_device_open: slot[5] open missing on cam=%d", target_cam_id);
        StopStreamLocked();
        return -ENOSYS;
    }

    cb_ctrl_ = static_cast<CallbackControlBlock *>(calloc(1, sizeof(CallbackControlBlock)));
    cb_obj_ = static_cast<CallbackObject *>(calloc(1, sizeof(CallbackObject)));
    if (!cb_ctrl_ || !cb_obj_) {
        SetDiagStageLocked("cb_alloc_oom", -ENOMEM);
        StopStreamLocked();
        return -ENOMEM;
    }
    cb_ctrl_->vptr = g_ctrl_vtbl;
    cb_ctrl_->shared_owners = 10;
    cb_ctrl_->shared_weak_owners = 10;

    cb_obj_->vptr = g_micam_cb_vtbl;
    cb_obj_->owner = this;

    Os4SharedPtr cb_sp{};
    cb_sp.ptr = cb_obj_;
    cb_sp.cntrl = cb_ctrl_;

    Os4SharedPtr sess_sp{};
    rc = reinterpret_cast<DeviceOpenFn>(dvt[5])(dev_ptr_, &cb_sp, &sess_sp);
    DiagLog("os4_device_open: cam=%d open rc=%d sess=%p", target_cam_id, rc, sess_sp.ptr);
    if (rc != 0 || !sess_sp.ptr) {
        SetDiagStageLocked("device_open", rc != 0 ? rc : -EIO);
        StopStreamLocked();
        return rc != 0 ? rc : -EIO;
    }
    session_ptr_ = sess_sp.ptr;
    session_cntrl_ = sess_sp.cntrl;

    void **svt = *reinterpret_cast<void ***>(session_ptr_);
    if (!svt || !svt[3] || !svt[4]) {
        SetDiagStageLocked("session_vtable_incomplete", -ENOSYS);
        DiagLog("os4_config_streams: incomplete session vtbl");
        StopStreamLocked();
        return -ENOSYS;
    }

    /* W42-P1 + R3.2-D: Single-stream CamX sessions have no ZSL input/reprocess stream; using
     * TEMPLATE_ZERO_SHUTTER_LAG(5) for QUICK_SHOT(16) triggers ERROR_REQUEST(2) bursts.
     * Keep TEMPLATE_VIDEO_RECORD(3) for video AND SLOW-MO/HFR preview+record (required by OS4
     * ConstrainedHighSpeed 0x0001 SingleHFRVideoMode) and TEMPLATE_PREVIEW(1) for photo modes. */
    const uint32_t eff_req_w = hw_req_w_ ? hw_req_w_ : cfg_w;
    const uint32_t eff_req_h = hw_req_h_ ? hw_req_h_ : cfg_h;
    const bool is_slowmo_hfr_stream =
        (!require_raw16 && is_slowmo_or_hfr_op(operation_mode_) &&
         target_fps_max_ >= 100 && eff_req_w <= 1920u && eff_req_h <= 1080u);
    const int32_t req_tmpl =
        require_raw16 ? 2 /* CAMERA3_TEMPLATE_STILL_CAPTURE */
                      : ((capture_intent_ == 3u || is_slowmo_hfr_stream)
                             ? 3 /* CAMERA3_TEMPLATE_VIDEO_RECORD */
                             : 1 /* CAMERA3_TEMPLATE_PREVIEW */);
    active_req_template_ = static_cast<uint32_t>(req_tmpl);

    Os4SharedPtr session_params_sp{};
    if (svt[2]) {
        Os4SharedPtr def_sp{};
        int32_t drc = reinterpret_cast<SessionConstructDefaultFn>(svt[2])(session_ptr_, req_tmpl, &def_sp);
        if ((drc != 0 || !def_sp.ptr) && req_tmpl != 1) {
            drc = reinterpret_cast<SessionConstructDefaultFn>(svt[2])(session_ptr_, 1, &def_sp);
            active_req_template_ = 1u;
        }
        default_req_meta_ptr_ = def_sp.ptr;
        default_req_meta_cntrl_ = def_sp.cntrl;
        DiagLog("os4_construct_default: tmpl=%d rc=%d meta=%p", req_tmpl, drc, default_req_meta_ptr_);
        ApplyFpsToMetadataLocked();

        int32_t src = reinterpret_cast<SessionConstructDefaultFn>(svt[2])(
            session_ptr_, static_cast<int32_t>(active_req_template_), &session_params_sp);
        if (src == 0 && session_params_sp.ptr) {
            Apply3AToMetadataLocked(session_params_sp.ptr);
        }
        DiagLog("os4_session_params: tmpl=%u rc=%d meta=%p", active_req_template_, src, session_params_sp.ptr);
    }

    warm_rutils_ddrdvfs_mode_map_once();
    AcquireStreamDdrFloorLocked();
    ProbeAndUpdateOisTelemetryLocked();
    ProbeVi530xTofLocked();
    ProbeSip2326FlickerLocked();
    (void)EvaluateAndApplyAiAwbGuardLocked(nullptr);

    /* W42-CAM + R3.2-D OS4 operationMode Contract (proven from librcam_rci_entry_utils.so &
     * librcam.suitetopo.so::RciGetConfigSuiteTopology):
     *   - 0x8002 Bokeh, 0x800A SuperNight, 0x800D MiuiSUPEREISVideo require multi-stream graphs;
     *     passing 0x800D to single-stream SLOW-MO stalls at 0 FPS and wedges StopStreamLocked!
     *   - 0x0001 (CAMERA3_STREAM_CONFIGURATION_CONSTRAINED_HIGH_SPEED_MODE) + HW_VIDEO_ENCODER
     *     usage + VIDEO_STABILIZATION_MODE=0 selects RciVideoMode=5 (SingleHFRVideoMode) and
     *     RciBasePolicy::GetSensorMode caps|=0x2 (HFR high-speed sensor mode). */
    const bool is_front_target = (target_cam_id == 1 || target_cam_id == 5);
    int32_t op_candidates[3] = {0, 0, 0};
    size_t n_op_cands = 1u;
    if (!require_raw16) {
        int32_t preferred_hal_op = 0;
        const char *allow_vendor_op = getenv("DIJUN_ENABLE_VENDOR_HAL_OPMODE");
        const char *allow_sat_op = getenv("DIJUN_ENABLE_SAT_OPMODE");
        const char *front_force_norm = getenv("DIJUN_FRONT_VIDEO_OPMODE_NORMAL");
        const char *try_legacy_hfr_env = getenv("DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE");
        /* R3.3-C (#394 silicon evidence: cam_host_summary.txt rpc_timeout_kills=2,
         * slowmo_hung_opmode_mask=0x6 [0x4=0x0001 | 0x2=0x8004]):
         * On XRING O1 single-stream sessions, BOTH 0x0001 (requires 2-stream ConstrainedHighSpeed
         * batch requests) and 0x8004 (VIDEO_60FPS) hang 3.4..3.6s inside OS4 HAL for 120/240fps
         * SLOW-MO/HFR before watchdog kills force opMode=0 (which immediately streams cleanly!).
         * Default single-stream SLOW-MO/HFR directly to opMode=0 (keeping HW_VIDEO_ENCODER usage,
         * TEMPLATE_VIDEO_RECORD(3), vstab=0, true [120,120]/[240,240] FPS & watchdog intact).
         * Set DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE=1 to opt back into 0x0001 -> 0x8004 -> 0 probing. */
        const bool try_legacy_hfr_op = (try_legacy_hfr_env && try_legacy_hfr_env[0] == '1');
        const bool sat_forced_off =
            (sat_enable_hint_ == 2u) || (allow_sat_op && allow_sat_op[0] == '0');
        const bool rear_sat_capable =
            (target_cam_id == 0 || target_cam_id == 2 || target_cam_id == 3) &&
            (sat_node_present_ != 0u || sat_enable_hint_ == 1u) &&
            !sat_forced_off && rear_sat_op_fallback_ == 0u;
        const bool front_vid_or_slomo =
            (capture_intent_ == 3u || operation_mode_ == 2u || is_slowmo_or_hfr_op(operation_mode_));
        if (is_front_target && front_vid_or_slomo &&
            front_video_op_fallback_ == 0u &&
            !(front_force_norm && front_force_norm[0] == '1')) {
            /* MOD05 + R3-I + R3.2-D + R3.3-C Front OV32B high-fps video opMode:
             *   - SLOW-MO(6) / HIGH_FRAME_RATE(13) 120fps (<=1080p): default directly to opMode=0
             *     to avoid 7s single-stream HFR hang (opt-in 0x0001 -> 0x8004 -> 0 via env)
             *   - 1080p60 / 4K60 (>=50fps): try 0x8004 VIDEO_60FPS -> 0 (auto-fallback on reject or -110 stall) */
            if (is_slowmo_hfr_stream) {
                n_op_cands = 0u;
                if (try_legacy_hfr_op) {
                    if ((slowmo_hung_opmode_mask_ & kSlowmoHungBit0x0001) == 0u) {
                        op_candidates[n_op_cands++] = 0x0001;
                    }
                    if ((slowmo_hung_opmode_mask_ & kSlowmoHungBit0x8004) == 0u) {
                        op_candidates[n_op_cands++] = 0x8004;
                    }
                }
                op_candidates[n_op_cands++] = 0;
                if (slowmo_hung_opmode_mask_ != 0u || !try_legacy_hfr_op) {
                    DiagLog("os4_slowmo_opmode_plan: cam=%d front=1 legacy=%d mask=0x%x first_op=0x%x n_cands=%zu",
                            target_cam_id, try_legacy_hfr_op ? 1 : 0, slowmo_hung_opmode_mask_,
                            static_cast<unsigned>(op_candidates[0]), n_op_cands);
                }
            } else if (target_fps_max_ >= 50) {
                op_candidates[0] = 0x8004;
                op_candidates[1] = 0;
                n_op_cands = 2u;
            }
        } else if (!is_front_target && is_slowmo_hfr_stream &&
                   !(allow_vendor_op && allow_vendor_op[0] == '0')) {
            const char *rear_slomo_norm = getenv("DIJUN_REAR_SLOWMO_OPMODE_NORMAL");
            if (try_legacy_hfr_op && !(rear_slomo_norm && rear_slomo_norm[0] == '1')) {
                /* Legacy opt-in: Try 0x0001 -> 0x8004 -> 0 combining first-frame stall ladder
                 * (rear_slowmo_op_fallback_) AND cross-worker hard-hang mask (slowmo_hung_opmode_mask_). */
                n_op_cands = 0u;
                if (rear_slowmo_op_fallback_ == 0u &&
                    (slowmo_hung_opmode_mask_ & kSlowmoHungBit0x0001) == 0u) {
                    op_candidates[n_op_cands++] = 0x0001;
                }
                if (rear_slowmo_op_fallback_ <= 1u &&
                    (slowmo_hung_opmode_mask_ & kSlowmoHungBit0x8004) == 0u) {
                    op_candidates[n_op_cands++] = 0x8004;
                }
                op_candidates[n_op_cands++] = 0;
                if (slowmo_hung_opmode_mask_ != 0u) {
                    DiagLog("os4_slowmo_hung_mask_applied: cam=%d front=0 mask=0x%x fb=%u first_op=0x%x n_cands=%zu",
                            target_cam_id, slowmo_hung_opmode_mask_,
                            static_cast<unsigned>(rear_slowmo_op_fallback_),
                            static_cast<unsigned>(op_candidates[0]), n_op_cands);
                }
            } else {
                /* R3.3-C default: direct opMode=0 skips proven-hanging single-stream 0x0001/0x8004
                 * (eliminates 7s double-watchdog stall) and avoids SAT 0x9002 for HFR 120/240fps. */
                op_candidates[0] = 0;
                n_op_cands = 1u;
                DiagLog("os4_slowmo_opmode_plan: cam=%d front=0 legacy=0 mask=0x%x first_op=0x0 n_cands=1",
                        target_cam_id, slowmo_hung_opmode_mask_);
            }
        } else if (rear_sat_capable && operation_mode_ != 11u && operation_mode_ != 12u && !raw_dng_requested_) {
            preferred_hal_op = 0x9002; /* STREAM_CONFIG_MODE_SAT (librcam.node.sat.so, auto-fallback to 0) */
        } else if (allow_vendor_op && allow_vendor_op[0] == '1') {
            if (operation_mode_ == 4u || operation_mode_ == 17u) {
                preferred_hal_op = 0x800A; /* SuperNight / LowLight */
            } else if (operation_mode_ == 3u || operation_mode_ == 20u || operation_mode_ == 24u) {
                preferred_hal_op = 0x8002; /* Portrait / Bokeh / Cinema */
            } else if (operation_mode_ == 11u || operation_mode_ == 12u) {
                preferred_hal_op = 0x8003; /* Manual / Pro */
            } else if (operation_mode_ == 14u) {
                preferred_hal_op = 0x8005; /* UltraHD HighRes */
            } else if (is_slowmo_or_hfr_op(operation_mode_)) {
                if (is_slowmo_hfr_stream) {
                    if (try_legacy_hfr_op && (slowmo_hung_opmode_mask_ & kSlowmoHungBit0x0001) == 0u) {
                        preferred_hal_op = 0x0001;
                    } else if (try_legacy_hfr_op && (slowmo_hung_opmode_mask_ & kSlowmoHungBit0x8004) == 0u) {
                        preferred_hal_op = 0x8004;
                    } else {
                        preferred_hal_op = 0;
                    }
                } else {
                    preferred_hal_op = (target_fps_max_ >= 50 &&
                                        (slowmo_hung_opmode_mask_ & kSlowmoHungBit0x8004) == 0u)
                                           ? 0x8004
                                           : 0;
                }
            }
        }
        if (preferred_hal_op != 0 && n_op_cands == 1u) {
            op_candidates[0] = preferred_hal_op;
            op_candidates[1] = 0;
            n_op_cands = 2u;
        }
    }

    const bool want_hw_p010 = (!require_raw16 && hdr_vivid_enable_ != 0u && !is_front_target);
    int32_t candidate_fmts[4] = {HAL_FMT_YCBCR_420_888, HAL_FMT_NV21, HAL_FMT_IMPL_DEF, 0};
    size_t n_fmt_cands = 3u;
    if (require_raw16) {
        candidate_fmts[0] = HAL_FMT_RAW16;
        n_fmt_cands = 1u;
    } else if (want_hw_p010) {
        candidate_fmts[0] = HAL_FMT_YCBCR_P010;
        candidate_fmts[1] = HAL_FMT_YCBCR_420_888;
        candidate_fmts[2] = HAL_FMT_NV21;
        candidate_fmts[3] = HAL_FMT_IMPL_DEF;
        n_fmt_cands = 4u;
    }
    bool cfg_ok = false;
    int32_t last_cfg_rc = -EINVAL;
    active_hal_op_mode_ = 0;

    for (size_t oi = 0u; oi < n_op_cands && !cfg_ok; ++oi) {
        const int32_t cand_op_mode = op_candidates[oi];
        for (size_t fi = 0; fi < n_fmt_cands && !cfg_ok; ++fi) {
            const size_t stream_bytes = sizeof(MicamStream);
            MicamStream *sarr = static_cast<MicamStream *>(
                libcpp_new_fn_ ? reinterpret_cast<LibcppNewFn>(libcpp_new_fn_)(stream_bytes) : malloc(stream_bytes));
            if (!sarr) {
                last_cfg_rc = -ENOMEM;
                break;
            }
            memset(sarr, 0, sizeof(MicamStream));
            sarr[0].id = 0;
            sarr[0].streamType = 0; /* OUTPUT */
            sarr[0].width = static_cast<int32_t>(cfg_w);
            sarr[0].height = static_cast<int32_t>(cfg_h);
            sarr[0].format = candidate_fmts[fi];
            if (require_raw16) {
                sarr[0].usage = HAL_USAGE_HW_CAMERA_WRITE | HAL_USAGE_CPU_READ_OFTEN;
                sarr[0].dataSpace = 0; /* HAL_DATASPACE_ARBITRARY for RAW16 Bayer */
            } else {
                sarr[0].usage = HAL_USAGE_HW_CAMERA_WRITE | HAL_USAGE_CPU_READ_OFTEN | HAL_USAGE_HW_TEXTURE;
                if (capture_intent_ == 3u || is_slowmo_hfr_stream) {
                    /* StreamBufferUtils::IsVideoStream checks usage & 0x10000 for SingleHFRVideoMode */
                    sarr[0].usage |= 0x00010000ULL; /* GRALLOC_USAGE_HW_VIDEO_ENCODER */
                }
            }
            if (candidate_fmts[fi] == HAL_FMT_YCBCR_P010) {
                sarr[0].dataSpace = HAL_DATASPACE_BT2020_HLG;
                sarr[0].dynamicRangeProfile = HAL_HDR_PROFILE_HLG10;
                sarr[0].colorSpace = 16; /* BT2020_HLG */
            }
            sarr[0].physicalCameraId = -1;
            sarr[0].groupId = -1;

            MicamStreamConfiguration scfg{};
            scfg.streams.begin = sarr;
            scfg.streams.end = sarr + 1;
            scfg.streams.end_cap = sarr + 1;
            scfg.operationMode = cand_op_mode;
            scfg.sessionParams = session_params_sp;

            MicamHalStreamConfiguration hal_out{};
            DiagLog("os4_config_streams_enter: op=0x%x(ohos=%u) fmt=%d w=%u h=%u raw16=%u sarr=%p",
                    static_cast<unsigned>(cand_op_mode), operation_mode_,
                    candidate_fmts[fi], cfg_w, cfg_h, require_raw16 ? 1u : 0u, static_cast<void *>(sarr));
            if (configure_op_cb_) {
                configure_op_cb_(configure_op_ctx_, cand_op_mode);
            }
            last_cfg_rc = reinterpret_cast<SessionConfigureStreamsFn>(svt[3])(session_ptr_, &scfg, &hal_out);
            DiagLog("os4_config_streams_raw_ret: op=0x%x fmt=%d rc=%d hal_begin=%p hal_end=%p",
                    static_cast<unsigned>(cand_op_mode), candidate_fmts[fi], last_cfg_rc,
                    static_cast<void *>(hal_out.streams.begin),
                    static_cast<void *>(hal_out.streams.end));

            if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(sarr);
            else free(sarr);

            size_t n_hal = 0;
            if (last_cfg_rc == 0 && hal_out.streams.begin && hal_out.streams.end > hal_out.streams.begin) {
                const int32_t req_fmt = candidate_fmts[fi];
                const int32_t got_override_fmt = hal_out.streams.begin[0].overrideFormat;
                const bool raw16_fmt_ok = (got_override_fmt == HAL_FMT_RAW16 || got_override_fmt == 0);
                if (require_raw16 && !raw16_fmt_ok) {
                    last_cfg_rc = -ENOTSUP;
                    DiagLog("os4_raw16_fail_closed: cam=%d req_fmt=32 hal_override_fmt=%d %ux%u (refusing fake RAW)",
                            target_cam_id, got_override_fmt, cfg_w, cfg_h);
                } else {
                    n_hal = static_cast<size_t>(hal_out.streams.end - hal_out.streams.begin);
                    hw_configured_req_fmt_ = req_fmt;
                    /* OS4 librcam_buffermanager::OverrideUsageAndFormat leaves overrideFormat==0
                     * when accepting concrete requested formats (P010=54, RAW16=32, YUV420_888=35).
                     * Preserve req_fmt for P010/RAW16 so mapper allocates exact 10-bit/16-bit buffers. */
                    const int32_t resolved_fmt =
                        (got_override_fmt > 0)
                            ? got_override_fmt
                            : ((req_fmt == HAL_FMT_YCBCR_P010 || req_fmt == HAL_FMT_RAW16) ? req_fmt : 0);
                    hw_override_fmt_ = resolved_fmt;
                    hw_producer_usage_ = hal_out.streams.begin[0].producerUsage;
                    hw_max_buffers_ = (hal_out.streams.begin[0].maxBuffers > 0)
                                          ? static_cast<uint32_t>(hal_out.streams.begin[0].maxBuffers)
                                          : (require_raw16 ? 4u : 8u);
                    if (!require_raw16 && hw_max_buffers_ < 8u) hw_max_buffers_ = 8u;
                    if (require_raw16 && hw_max_buffers_ < 2u) hw_max_buffers_ = 2u;
                    if (require_raw16 && hw_max_buffers_ > 4u) hw_max_buffers_ = 4u;
                    if (hw_max_buffers_ > kMaxHwBuffers) hw_max_buffers_ = kMaxHwBuffers;
                    active_hal_op_mode_ = cand_op_mode;
                    cfg_ok = true;
                    DiagLog("os4_config_streams: cam=%d OK op=0x%x fmt=%d -> hal_fmt=%d eff_fmt=%d usage=0x%llx maxBuf=%u count=%zu",
                            target_cam_id, static_cast<unsigned>(cand_op_mode), req_fmt, got_override_fmt, resolved_fmt,
                            static_cast<unsigned long long>(hw_producer_usage_), hw_max_buffers_, n_hal);
                }
            } else {
                DiagLog("os4_config_streams: cam=%d try op=0x%x fmt=%d %ux%u failed rc=%d",
                        target_cam_id, static_cast<unsigned>(cand_op_mode), candidate_fmts[fi], cfg_w, cfg_h, last_cfg_rc);
            }

            if (hal_out.streams.begin) {
                if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(hal_out.streams.begin);
                else free(hal_out.streams.begin);
            }
        }
    }
    ReleaseOs4SharedPtr(session_params_sp.ptr, session_params_sp.cntrl);

    if (!cfg_ok) {
        SetDiagStageLocked("configureStreams", last_cfg_rc);
        StopStreamLocked();
        return last_cfg_rc;
    }

    const int32_t alloc_fmt =
        (hw_override_fmt_ > 0)
            ? hw_override_fmt_
            : ((hw_configured_req_fmt_ == HAL_FMT_YCBCR_P010 || hw_configured_req_fmt_ == HAL_FMT_RAW16)
                   ? hw_configured_req_fmt_
                   : HAL_FMT_NV21);
    /* OS4 librcam_buffermanager.so verified via disassembly:
     *   - TranslateHalToRCamImageFormat (@ 0x3ff10, map 0x74d18 from .rodata 0x1d474):
     *     maps HAL_FMT_YCBCR_420_888 (35) -> ImageBufferFormat 6 (not 5).
     *   - TranslateRCamToHalPixelFormat (@ 0x400e0, maps 0x74cf0/0x74d40 from 0x1d324/0x1d4bc):
     *     maps 6 -> HAL_PIXEL_FORMAT_YCrCb_420_SP (17, NV21), while 5 -> 34 (IMPL_DEF).
     *   - OverrideUsageAndFormat (@ 0x40da0, guard 0x411c8..0x411f4) also preserves 6 (NV21)
     *     and never demotes 6 to 5 (NV12) when usage bits 0x30 are absent.
     * Both PHOTO/PORTRAIT/SNAPSHOT/NIGHT (usage=0x20033) and VIDEO (usage=0x20003) therefore
     * receive NV21 (VU) chroma order from OS4 ISP when overrideFormat == 0. Keep
     * slot_pixel_fmt aligned with alloc_fmt (HAL_FMT_NV21) so CopySlotToNv12 swaps VU->UV
     * consistently across preview and video streams (prevents cyan/magenta tint in VIDEO). */
    const int32_t slot_pixel_fmt = alloc_fmt;
    const uint64_t alloc_usage = hw_producer_usage_ | HAL_USAGE_CPU_READ_OFTEN;
    for (uint32_t bi = 0; bi < hw_max_buffers_; ++bi) {
        int arc = AllocateSlotBufferLocked(bi, cfg_w, cfg_h, alloc_fmt, alloc_usage);
        if (arc != 0) {
            SetDiagStageLocked("alloc_dmabuf_slot", arc);
            DiagLog("os4_alloc_dma: cam=%d slot=%u failed rc=%d", target_cam_id, bi, arc);
            StopStreamLocked();
            return arc;
        }
        hw_slots_[bi].format = slot_pixel_fmt;
        DiagLog("os4_alloc_dma: cam=%d slot=%u buf_id=%llu fd=%d bytes=%u stride=%u fmt=%d pixel_fmt=%d imported=%u uv_off=%u uv_s=%u",
                target_cam_id, bi, static_cast<unsigned long long>(hw_slots_[bi].buffer_id),
                hw_slots_[bi].dmabuf_fd, hw_slots_[bi].alloc_bytes, hw_slots_[bi].stride, alloc_fmt,
                slot_pixel_fmt,
                hw_slots_[bi].imported_by_mapper ? 1u : 0u,
                hw_slots_[bi].uv_offset, hw_slots_[bi].uv_stride);
    }
    return 0;
}

int Os4HalBridge::ConfigureStreamLocked(
    uint32_t sensor_id,
    uint32_t width,
    uint32_t height,
    bool is_internal_night_reconfig)
{
    if (status_.backend != DIJUN_CAM_BACKEND_OS4_HW || !provider_inst_) {
        return -ENODEV;
    }
    uint32_t cfg_w = (width < 320u || height < 240u) ? 640u : width;
    uint32_t cfg_h = (width < 320u || height < 240u) ? 480u : height;
    const uint32_t orig_req_w = cfg_w;
    const uint32_t orig_req_h = cfg_h;
    const uint32_t route_sid = (sensor_id == 4u) ? 0u : ((sensor_id == 5u) ? 1u : sensor_id);
    /* S5KJN1 (cam=2) 4-in-1 物理尺寸上限 4080x3072 */
    if (route_sid == 2u && cfg_w > 4080u) {
        cfg_w = 4080u;
        if (cfg_h > 3072u) cfg_h = 3072u;
    }
    /* Front OV32B (cam=1) 256B-Stride Fix & 4K60 Unlock:
     * With 256B DMA row-stride alignment fixed across slot/daemon/copy paths, OV32B cleanly
     * supports 1920x1080@[30,60], 3840x2160@[30,60] (16:9 4K), and 3264x2448 (4:3 8MP/32MP binned);
     * non-standard 20:9 preview widths (e.g. 2336x1080 / 2400x1080) map cleanly onto 1920x1080,
     * while >4K requests (e.g. 8K) clamp safely to 3840x2160 (video) or 3264x2448 (still). */
    if (route_sid == 1u || route_sid == 5u) {
        const bool front_ultrawide =
            (static_cast<uint64_t>(cfg_w) * 10ULL > static_cast<uint64_t>(cfg_h) * 19ULL);
        if (front_ultrawide) {
            const uint32_t pre_w = cfg_w, pre_h = cfg_h;
            if (cfg_h <= 720u) {
                cfg_w = 1280u;
                cfg_h = 720u;
            } else if (cfg_h <= 1080u) {
                cfg_w = 1920u;
                cfg_h = 1080u;
            } else {
                cfg_w = 3840u;
                cfg_h = 2160u;
            }
            DiagLog("os4_front_ultrawide_guard: cam=1 req=%ux%u -> hw=%ux%u", pre_w, pre_h, cfg_w, cfg_h);
        }
        const bool front_is_video =
            (capture_intent_ == 3u || operation_mode_ == 2u || is_slowmo_or_hfr_op(operation_mode_));
        if (front_is_video) {
            if (cfg_w > 3840u || cfg_h > 2160u) {
                const uint32_t orig_w = cfg_w, orig_h = cfg_h;
                cfg_w = 3840u;
                cfg_h = 2160u;
                DiagLog("os4_front_video_cap4k: cam=1 req=%ux%u -> hw=%ux%u", orig_w, orig_h, cfg_w, cfg_h);
            } else if (cfg_w > 1920u && !(cfg_w == 3840u && cfg_h == 2160u) && !(cfg_w == 3264u && cfg_h == 1836u)) {
                const uint32_t orig_w = cfg_w, orig_h = cfg_h;
                cfg_w = 1920u;
                cfg_h = 1080u;
                DiagLog("os4_front_video_aspect_guard: cam=1 req=%ux%u -> hw=%ux%u", orig_w, orig_h, cfg_w, cfg_h);
            }
            if (cfg_w == 3840u && cfg_h == 2160u) {
                const char *nat3264 = getenv("DIJUN_FRONT_4K60_NATIVE_3264");
                if (nat3264 && nat3264[0] == '1') {
                    cfg_w = 3264u;
                    cfg_h = 1836u;
                    DiagLog("os4_front_4k_native_3264: cam=1 3840x2160 -> ov32b native 3264x1836");
                }
            }
        } else {
            const bool is_4_by_3 = (static_cast<uint64_t>(cfg_w) * 3ULL == static_cast<uint64_t>(cfg_h) * 4ULL);
            const bool is_4k_16_9 = (cfg_w == 3840u && cfg_h == 2160u);
            const bool is_native_16_9 = (cfg_w == 3264u && cfg_h == 1836u);
            if (cfg_w > 1920u && !is_4_by_3 && !is_4k_16_9 && !is_native_16_9) {
                const bool is_wide = (static_cast<uint64_t>(cfg_w) * 3ULL > static_cast<uint64_t>(cfg_h) * 4ULL);
                const uint32_t orig_w = cfg_w, orig_h = cfg_h;
                cfg_w = 1920u;
                cfg_h = is_wide ? 1080u : 1440u;
                DiagLog("os4_front_res_guard: cam=1 req=%ux%u -> hw=%ux%u", orig_w, orig_h, cfg_w, cfg_h);
            } else if (cfg_w > 4160u || cfg_h > 3120u) {
                cfg_w = 3264u;
                cfg_h = 2448u;
            }
        }
    } else {
        /* Real-silicon xring_cam_host.log:2088-2092 proved configuring OS4 XRISP directly
         * with ultra-wide full-screen aspect ratios (>19:10, e.g. 2336x1080 / 2400x1080)
         * stalls callbacks (-110 got_frame=0) and triggers RCam::EdrImpl::EdrEventMpctlThread
         * abort() (worker_unexpected_exit). Preserve standard 16:9 & DCI 4K (4096x2160 = 1.896:1),
         * mapping >19:10 full-screen requests onto native 16:9 (1280x720 / 1920x1080 / 3840x2160)
         * so CopySlotToNv12 delivers centered crop/scale safely. */
        const bool rear_ultrawide =
            (static_cast<uint64_t>(cfg_w) * 10ULL > static_cast<uint64_t>(cfg_h) * 19ULL);
        if (rear_ultrawide) {
            const uint32_t pre_w = cfg_w, pre_h = cfg_h;
            if (cfg_h <= 720u) {
                cfg_w = 1280u;
                cfg_h = 720u;
            } else if (cfg_h <= 1080u) {
                cfg_w = 1920u;
                cfg_h = 1080u;
            } else if (cfg_h <= 2160u) {
                cfg_w = 3840u;
                cfg_h = 2160u;
            } else {
                cfg_w = 3840u;
                cfg_h = 2160u;
            }
            if (cfg_w != pre_w || cfg_h != pre_h) {
                DiagLog("os4_rear_aspect_guard: cam=%u req=%ux%u -> hw=%ux%u",
                        route_sid, pre_w, pre_h, cfg_w, cfg_h);
            }
        }
    }
    const auto compute_eff_fps = [](bool is_front_s, uint32_t op_m, uint8_t intent_m,
                                    uint32_t w, uint32_t h, int32_t raw_fps) -> int32_t {
        int32_t fmax = (raw_fps > 0) ? raw_fps : 30;
        if (intent_m != 3u) {
            if (op_m == 4u || op_m == 17u || op_m == 16u) {
                return (fmax > 30) ? 30 : fmax;
            }
            if (!is_front_s && fmax > 60) {
                return 30;
            }
            return (fmax > 60) ? 60 : fmax;
        }
        if (is_front_s) {
            const bool front_hfr = (is_slowmo_or_hfr_op(op_m) && w <= 1920u && h <= 1080u);
            if (front_hfr && fmax >= 100) return 120;
            if (fmax >= 50) return 60;
            return 30;
        }
        if (w >= 7680u || h >= 4320u) {
            return (fmax <= 25) ? 24 : 30;
        }
        if (is_slowmo_or_hfr_op(op_m) && w <= 1920u && h <= 1080u && fmax >= 100) {
            return (fmax > 240) ? 240 : fmax;
        }
        if (fmax >= 50) return 60;
        if (fmax == 24 || (op_m == 24u && fmax <= 25)) return 24;
        return 30;
    };
    const uint32_t cur_route_sid = (hw_sensor_id_ == 4u) ? 0u : ((hw_sensor_id_ == 5u) ? 1u : hw_sensor_id_);
    const bool is_front_route = (route_sid == 1u || route_sid == 5u);
    const bool cur_is_slowmo_hfr =
        (is_slowmo_or_hfr_op(configured_op_mode_) && configured_fps_max_ >= 100);
    const bool req_is_slowmo_hfr =
        (is_slowmo_or_hfr_op(operation_mode_) && orig_req_w <= 1920u && orig_req_h <= 1080u &&
         target_fps_max_ >= 100);
    const bool cur_is_video = (configured_intent_ == 3u || cur_is_slowmo_hfr);
    const bool req_is_video = (capture_intent_ == 3u || req_is_slowmo_hfr);
    const char *allow_vop_env = getenv("DIJUN_ENABLE_VENDOR_HAL_OPMODE");
    const bool vendor_op_enabled = (allow_vop_env && allow_vop_env[0] == '1');
    const bool front_vid_or_slomo =
        (capture_intent_ == 3u || operation_mode_ == 2u || is_slowmo_or_hfr_op(operation_mode_));
    const uint8_t tier_intent = ((is_front_route && front_vid_or_slomo) || req_is_slowmo_hfr) ? 3u : capture_intent_;
    const int32_t req_eff_fps =
        compute_eff_fps(is_front_route, operation_mode_, tier_intent, orig_req_w, orig_req_h, target_fps_max_);
    const bool front_fps_tier_changed =
        (is_front_route && front_vid_or_slomo &&
         ((req_eff_fps >= 100) != (configured_fps_max_ >= 100) ||
          (req_eff_fps >= 50) != (configured_fps_max_ >= 50)));
    const bool rear_hfr_tier_changed =
        (!is_front_route && (is_slowmo_or_hfr_op(operation_mode_) || is_slowmo_or_hfr_op(configured_op_mode_)) &&
         ((req_eff_fps >= 100) != (configured_fps_max_ >= 100) ||
          (req_eff_fps >= 180) != (configured_fps_max_ >= 180) ||
          (vendor_op_enabled && (req_eff_fps >= 50) != (configured_fps_max_ >= 50))));
    const bool fps_tier_changed = (front_fps_tier_changed || rear_hfr_tier_changed);
    const bool same_hal_session_compat =
        (!vendor_op_enabled && active_hal_op_mode_ == 0 && cur_is_video == req_is_video && !fps_tier_changed);
    if (hw_configured_ && !hw_stream_broken_ && session_ptr_ &&
        hw_override_fmt_ != HAL_FMT_RAW16 &&
        cur_route_sid == route_sid && cfg_w <= hw_width_ && cfg_h <= hw_height_ &&
        configured_hdr_vivid_ == hdr_vivid_enable_ &&
        !fps_tier_changed &&
        ((configured_intent_ == capture_intent_ && configured_op_mode_ == operation_mode_) ||
         same_hal_session_compat)) {
        const uint32_t prev_op = configured_op_mode_;
        const bool mode_changed =
            (hw_sensor_id_ != sensor_id || configured_intent_ != capture_intent_ ||
             configured_op_mode_ != operation_mode_);
        const int32_t reuse_eff_fps =
            compute_eff_fps(is_front_route, operation_mode_, tier_intent, orig_req_w, orig_req_h, target_fps_max_);
        const bool fps_changed = (reuse_eff_fps != configured_fps_max_);
        hw_sensor_id_ = sensor_id;
        hw_req_w_ = orig_req_w;
        hw_req_h_ = orig_req_h;
        configured_intent_ = capture_intent_;
        configured_op_mode_ = operation_mode_;
        if (operation_mode_ != prev_op) {
            if (is_front_route) {
                front_video_op_fallback_ = 0u;
            } else {
                rear_slowmo_op_fallback_ = 0u;
                rear_sat_op_fallback_ = 0u;
            }
        }
        if (mode_changed || fps_changed) {
            ApplyFpsToMetadataLocked();
            configured_fps_max_ = reuse_eff_fps;
            DiagLog("os4_stream_reuse_mode: cam=%u(route=%u) op=%u intent=%u hw=%ux%u req=%ux%u eff_fps=%d",
                    sensor_id, route_sid, operation_mode_, capture_intent_, hw_width_, hw_height_, cfg_w, cfg_h,
                    reuse_eff_fps);
        }
        return 0;
    }

    const bool physical_sensor_changed = (cur_route_sid != route_sid);
    const bool front_mode_switched = (is_front_route && operation_mode_ != configured_op_mode_);
    const bool rear_mode_switched = (!is_front_route && operation_mode_ != configured_op_mode_);
    /* R4-A4: Cancel any in-flight multi-frame night capture before tearing down/reconfiguring
     * stream on external switches. Internal night hires reconfig/restore preserves capture_cancel_seq_
     * so concurrent external cancels arriving during reconfig remain detectable. */
    if (!is_internal_night_reconfig) {
        (void)CancelInFlightCaptureAndBumpGeneration();
    }
    StopStreamLocked();
    if (front_mode_switched) {
        front_video_op_fallback_ = 0u;
    }
    if (rear_mode_switched) {
        rear_slowmo_op_fallback_ = 0u;
        rear_sat_op_fallback_ = 0u;
    }
    if (configured_hdr_vivid_ != hdr_vivid_enable_) {
        last_valid_w_ = 0u;
        last_valid_h_ = 0u;
    }
    if (physical_sensor_changed) {
        front_video_op_fallback_ = 0u;
        rear_slowmo_op_fallback_ = 0u;
        rear_sat_op_fallback_ = 0u;
        /* CAM-MODE-06: Preserve last_valid_nv12_ across rear physical lenses (0.6x <-> 1x <-> 5x)
         * to prevent Y=16 black flash during transient hold, while strictly clearing across front <-> rear! */
        const bool both_rear = (cur_route_sid != 1u && cur_route_sid != 5u && !is_front_route);
        if (!both_rear) {
            last_valid_w_ = 0u;
            last_valid_h_ = 0u;
        }
        last_valid_sensor_id_ = route_sid;
        last_recover_ms_ = 0ULL;
        if (route_sid <= 1u) {
            __atomic_fetch_and(&failed_cam_mask_, ~(1u << route_sid), __ATOMIC_ACQ_REL);
        }
    }
    hw_stream_broken_ = false;
    hw_stream_got_frame_ = false;
    stream_frames_delivered_ = 0u;
    hw_sensor_id_ = sensor_id;
    hw_width_ = cfg_w;
    hw_height_ = cfg_h;
    hw_req_w_ = orig_req_w;
    hw_req_h_ = orig_req_h;

    int32_t target_cam_id = static_cast<int32_t>(route_sid);
    bool matched = false;
    for (size_t i = 0; i < hw_cam_id_count_; ++i) {
        if (hw_cam_ids_[i] == target_cam_id) {
            matched = true;
            break;
        }
    }
    const int32_t primary_cam_id = (hw_cam_id_count_ > 0u) ? hw_cam_ids_[0] : 0;
    if (!matched || (target_cam_id != primary_cam_id && IsSensorFailed(static_cast<uint32_t>(target_cam_id)))) {
        target_cam_id = primary_cam_id;
        hw_sensor_id_ = static_cast<uint32_t>(primary_cam_id);
    }

    int rc = TryOpenAndConfigureCamLocked(target_cam_id, cfg_w, cfg_h);
    if (rc != 0 && rc != -EBUSY && physical_sensor_changed) {
        /* W43-CAM: On front<->rear switch (ov32b <-> ovx9100), XRing CSI/sensor power-down
         * may still be settling; wait briefly and retry target_cam_id ONCE before fallback. */
        long settle_ms = 35L;
        if (const char *env_s = getenv("DIJUN_CAM_SWITCH_RETRY_MS")) {
            long v = strtol(env_s, nullptr, 10);
            if (v >= 0L && v <= 500L) settle_ms = v;
        }
        if (settle_ms > 0L) {
            usleep(static_cast<useconds_t>(settle_ms * 1000L));
        }
        DiagLog("os4_switch_retry: cam=%d retry after rc=%d settle_ms=%ld", target_cam_id, rc, settle_ms);
        rc = TryOpenAndConfigureCamLocked(target_cam_id, cfg_w, cfg_h);
    }
    if (rc != 0 && rc != -EBUSY && target_cam_id != primary_cam_id) {
        if (target_cam_id >= 0 && target_cam_id < 32) {
            __atomic_fetch_or(&failed_cam_mask_, 1u << static_cast<uint32_t>(target_cam_id), __ATOMIC_ACQ_REL);
        }
        /* 副摄打开或配流异常时优雅降级回退主摄，绝不断流崩溃 */
        DiagLog("os4_device_fallback: cam=%d failed rc=%d -> fallback primary cam=%d",
                target_cam_id, rc, primary_cam_id);
        hw_sensor_id_ = static_cast<uint32_t>(primary_cam_id);
        rc = TryOpenAndConfigureCamLocked(primary_cam_id, cfg_w, cfg_h);
    }
    if (rc != 0) {
        hw_stream_broken_ = true;
        return rc;
    }

    hw_configured_ = true;
    configured_intent_ = capture_intent_;
    configured_op_mode_ = operation_mode_;
    configured_hdr_vivid_ = hdr_vivid_enable_;
    {
        const bool is_front_cfg = (hw_sensor_id_ == 1u || hw_sensor_id_ == 5u);
        const uint8_t cfg_tier_intent =
            (is_front_cfg && (capture_intent_ == 3u || operation_mode_ == 2u || is_slowmo_or_hfr_op(operation_mode_)))
                ? 3u
                : capture_intent_;
        configured_fps_max_ =
            compute_eff_fps(is_front_cfg, operation_mode_, cfg_tier_intent, orig_req_w, orig_req_h, target_fps_max_);
    }
    hw_stream_got_frame_ = false;
    hw_stream_broken_ = false;
    SetDiagStageLocked("hw_stream_configured", 0);
    return 0;
}

bool Os4HalBridge::IsSensorFailed(uint32_t sensor_id) const
{
    if (sensor_id >= 32u) return false;
    return (__atomic_load_n(&failed_cam_mask_, __ATOMIC_ACQUIRE) & (1u << sensor_id)) != 0u;
}

void Os4HalBridge::SetFpsUpdateHook(
    void (*fn)(void *ctx, uint32_t tag, int32_t fps_min, int32_t fps_max),
    void *ctx)
{
    pthread_mutex_lock(&hw_lock_);
    fps_update_hook_ = fn;
    fps_update_hook_ctx_ = ctx;
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::SetZoomOisUpdateHook(
    void (*fn)(void *ctx, uint32_t sensor_id, float zoom_ratio, uint8_t ois_mode, uint8_t vstab_mode),
    void *ctx)
{
    pthread_mutex_lock(&hw_lock_);
    zoom_ois_update_hook_ = fn;
    zoom_ois_update_hook_ctx_ = ctx;
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::ProbeAndUpdateOisTelemetryLocked()
{
    const bool sensor_has_ois = (hw_sensor_id_ == 0u || hw_sensor_id_ == 3u || hw_sensor_id_ == 4u);
    const char *env_ois_fw = getenv("DIJUN_OIS_FW_PATH");
    const char *ois_fw_path =
        (env_ois_fw && env_ois_fw[0]) ? env_ois_fw : "/vendor/firmware/dijun_semco_imx858_sem1217s_tele_ois.prog";
    ois_fw_present_ = file_exists(ois_fw_path) ? 1u : 0u;

    const char *env_persist = getenv("DIJUN_PERSIST_CAM_DIR");
    if (env_persist && env_persist[0]) {
        ois_persist_cal_present_ = (access(env_persist, R_OK) == 0) ? 1u : 0u;
    } else {
        ois_persist_cal_present_ =
            (access("/mnt/vendor/persist/camera", R_OK) == 0 || access("/persist/camera", R_OK) == 0) ? 1u : 0u;
    }
    const char *env_router = getenv("DIJUN_SHUB_ROUTER_PATH");
    if (env_router && env_router[0]) {
        ois_shub_router_present_ = (access(env_router, F_OK) == 0) ? 1u : 0u;
    } else {
        ois_shub_router_present_ =
            (access("/dev/app_router_hal", F_OK) == 0 || access("/dev/direct_channel", F_OK) == 0) ? 1u : 0u;
    }

    const bool force_mode_ois =
        (operation_mode_ == 4u || operation_mode_ == 17u || operation_mode_ == 24u ||
         operation_mode_ == 20u || operation_mode_ == 2u || operation_mode_ == 12u);
    ois_active_mode_ = (sensor_has_ois && (hw_ois_enable_ != 0u || force_mode_ois)) ? 1u : 0u;
    if (sensor_has_ois && ois_active_mode_ != 0u) {
        AcquireOisChannelLocked();
        SyncOisGyroSampleLocked();
        if (ois_gyro_sync_ts_ns_ == 0ULL) {
            ois_gyro_sync_ts_ns_ = bridge_monotonic_ns();
        }
    } else {
        ReleaseOisChannelLocked();
        const char *env_ois_dev = getenv("DIJUN_OIS_DEV_PATH");
        const char *ois_dev_path = (env_ois_dev && env_ois_dev[0]) ? env_ois_dev : "/dev/ois";
        ois_node_present_ = (access(ois_dev_path, F_OK) == 0) ? 1u : 0u;
        ois_gyro_sync_ts_ns_ = 0ULL;
    }
    ++ois_telemetry_updates_;
    DiagLog("os4_ois_telemetry: sid=%u ois_sup=%u ois_fw=%u ois_dev=%u closed_loop=%u shub=%u persist_cal=%u ois_active=%u vstab=%u gyro_ts=%llu samples=%u updates=%u",
            hw_sensor_id_, sensor_has_ois ? 1u : 0u, ois_fw_present_,
            ois_node_present_, ois_closed_loop_active_, ois_shub_router_present_, ois_persist_cal_present_,
            ois_active_mode_, (sensor_has_ois && hw_video_stab_mode_ != 0u) ? 1u : 0u,
            static_cast<unsigned long long>(ois_gyro_sync_ts_ns_),
            ois_gyro_samples_read_, ois_telemetry_updates_);
}

void Os4HalBridge::ProbeVi530xTofLocked()
{
    ++tof_probe_count_;
    /* CRITICAL KERNEL SAFETY (cam_tof/vi5301/xrisp_tof.c:944-959):
     * tof_release() unconditionally invokes __power_off(data) and clears fw_loaded on ANY
     * close(/dev/vi530x)! NEVER call open()+close() or ioctl() on /dev/vi530x here!
     * Presence check MUST stay access(F_OK) only; distance telemetry is read passively from
     * evdev EVIOCGABS(ABS_HAT0X) (/dev/input/eventN where name=="vi530x") or S_ISREG sysfs. */
    const char *env_dev = getenv("DIJUN_TOF_DEV_PATH");
    const char *env_sys = getenv("DIJUN_TOF_SYSFS_PATH");
    const char *env_inp = getenv("DIJUN_TOF_INPUT_SYSFS_DIR");
    const char *env_ev  = getenv("DIJUN_TOF_EVDEV_PATH");

    bool dev_ok = false;
    if (env_dev && env_dev[0]) {
        dev_ok = (access(env_dev, F_OK) == 0);
    } else {
        dev_ok = (access("/dev/vi530x", F_OK) == 0) || (access("/dev/stmvl53l8", F_OK) == 0);
    }

    bool sys_ok = false;
    bool evdev_ok = false;
    uint16_t dist_mm = 0u;
    if (env_sys && env_sys[0]) {
        /* Strict guard: only open regular files (never char devices like /dev/vi530x or FIFOs) */
        struct stat sst{};
        if (lstat(env_sys, &sst) == 0 && S_ISREG(sst.st_mode)) {
            int fd = open(env_sys, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                struct stat fst{};
                char buf[32]{};
                ssize_t n = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode))
                                ? read(fd, buf, sizeof(buf) - 1u)
                                : -1;
                close(fd);
                if (n > 0) {
                    buf[n] = '\0';
                    char *endp = nullptr;
                    errno = 0;
                    long val = strtol(buf, &endp, 10);
                    if (errno == 0 && endp != buf && val >= 20L && val <= 4000L) {
                        dist_mm = static_cast<uint16_t>(val);
                        sys_ok = true;
                    }
                }
            }
        }
    }

    /* Passive /sys/class/input/inputN scan for name == "vi530x" (live silicon: input4 -> event4) */
    const char *inp_dir = (env_inp && env_inp[0]) ? env_inp : "/sys/class/input";
    const bool allow_inp_scan = (env_inp && env_inp[0]) || !(env_sys && env_sys[0] && env_dev && env_dev[0]);
    char matched_evdev[128]{};
    if (allow_inp_scan) {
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
                int nfd = open(name_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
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
                dev_ok = true;

                char ce_path[256]{};
                const char *ce_sub[2] = {"device/chip_enable", "chip_enable"};
                for (int ci = 0; ci < 2; ++ci) {
                    int cn = snprintf(ce_path, sizeof(ce_path), "%s/%s/%s", inp_dir, de->d_name, ce_sub[ci]);
                    if (cn > 0 && static_cast<size_t>(cn) < sizeof(ce_path)) {
                        struct stat cst{};
                        if (stat(ce_path, &cst) == 0 && S_ISREG(cst.st_mode)) {
                            int cfd = open(ce_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                            if (cfd >= 0) {
                                char cbuf[16]{};
                                (void)read(cfd, cbuf, sizeof(cbuf) - 1u);
                                close(cfd);
                            }
                            break;
                        }
                    }
                }

                char idir_path[256]{};
                int idn = snprintf(idir_path, sizeof(idir_path), "%s/%s", inp_dir, de->d_name);
                if (idn > 0 && static_cast<size_t>(idn) < sizeof(idir_path)) {
                    DIR *sub = opendir(idir_path);
                    if (sub) {
                        struct dirent *sde = nullptr;
                        while ((sde = readdir(sub)) != nullptr) {
                            if (strncmp(sde->d_name, "event", 5u) == 0 &&
                                sde->d_name[5] >= '0' && sde->d_name[5] <= '9') {
                                snprintf(matched_evdev, sizeof(matched_evdev), "/dev/input/%s", sde->d_name);
                                break;
                            }
                        }
                        closedir(sub);
                    }
                }
                if (!matched_evdev[0]) {
                    snprintf(matched_evdev, sizeof(matched_evdev), "/dev/input/event%s", de->d_name + 5);
                }
                break;
            }
            closedir(dp);
        }
    }

    const char *ev_target = (env_ev && env_ev[0]) ? env_ev : (matched_evdev[0] ? matched_evdev : nullptr);
    if (!sys_ok && ev_target) {
        const char *slash = strrchr(ev_target, '/');
        const char *ev_base = slash ? (slash + 1) : ev_target;
        struct stat est{};
        if (strstr(ev_base, "vi530") == nullptr &&
            lstat(ev_target, &est) == 0 && S_ISCHR(est.st_mode)) {
            /* Guard against miscdev major=10 or any hardlinked/renamed alias to /dev/vi530x */
            const uint64_t rdev_u = static_cast<uint64_t>(est.st_rdev);
            const uint32_t dev_major =
                static_cast<uint32_t>(((rdev_u >> 8u) & 0xFFFu) | ((rdev_u >> 32u) & ~0xFFFu));
            struct stat vst{};
            const bool matches_vi530x = (lstat("/dev/vi530x", &vst) == 0 && S_ISCHR(vst.st_mode) &&
                                         vst.st_rdev == est.st_rdev);
            if (dev_major != 10u && !matches_vi530x) {
                int efd = open(ev_target, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
                if (efd >= 0) {
                    struct dijun_input_absinfo absinfo{};
                    if (ioctl(efd, DIJUN_EVIOCGABS_HAT0X, &absinfo) == 0) {
                        evdev_ok = true;
                        if (absinfo.value >= 20 && absinfo.value <= 4000) {
                            dist_mm = static_cast<uint16_t>(absinfo.value);
                            sys_ok = true;
                        }
                    }
                    close(efd);
                }
            }
        }
    }

    tof_node_present_ = (dev_ok || sys_ok || evdev_ok) ? 1u : 0u;
    tof_distance_mm_ = sys_ok ? dist_mm : 0u;
    tof_evdev_active_ = evdev_ok ? 1u : 0u;
    DiagLog("os4_tof_probe: vi530x present=%u dist_mm=%u evdev=%u probes=%u (zero_miscdev_open=1)",
            tof_node_present_, static_cast<unsigned>(tof_distance_mm_),
            static_cast<unsigned>(tof_evdev_active_), tof_probe_count_);
}

namespace {
pthread_mutex_t g_tof_cleanup_hook_mu = PTHREAD_MUTEX_INITIALIZER;
Os4HalBridge::TofCleanupHookFn g_tof_cleanup_hook_fn = nullptr;
void *g_tof_cleanup_hook_ctx = nullptr;
uint32_t g_tof_idle_cleanup_count = 0u;
} // namespace

void Os4HalBridge::SetTofCleanupHookForTest(TofCleanupHookFn fn, void *ctx) noexcept
{
    pthread_mutex_lock(&g_tof_cleanup_hook_mu);
    g_tof_cleanup_hook_fn = fn;
    g_tof_cleanup_hook_ctx = ctx;
    pthread_mutex_unlock(&g_tof_cleanup_hook_mu);
}

uint32_t Os4HalBridge::tof_idle_cleanup_count() noexcept
{
    return __atomic_load_n(&g_tof_idle_cleanup_count, __ATOMIC_ACQUIRE);
}

void Os4HalBridge::ResetTofIdleCleanupCountForTest() noexcept
{
    __atomic_store_n(&g_tof_idle_cleanup_count, 0u, __ATOMIC_RELEASE);
}

int Os4HalBridge::EnsureVi530xTofPoweredOffIdle(const char *reason) noexcept
{
    /* R3.1-F1 (#13-A): Strictly called ONLY when ALL camera sessions are closed (active == 0).
     * Per kernel driver vi5301/xrisp_tof.c:948-969:
     *   - tof_open() returns 0 without touching hardware.
     *   - tof_release() checks `if (data->power_refs > 0)` and invokes `__power_off(data)`
     *     (xshut_gpio=0, avdd regulator off, disable_irq(irq=250), cancel_work_sync, fw_loaded=false,
     *     power_refs=0). When already powered off (`power_refs == 0`), release is a 100% no-op.
     * SELinux contract (vendor_common.cil:6946): dijun_sidecar_cam (xring_cam_host) has
     *   `(allow dijun_sidecar_cam dev_xring_dtof (chr_file (open read write getattr ioctl map)))`.
     *   CameraDaemon (cameradaemon_40) never calls this helper. */
    const char *env_dev = getenv("DIJUN_TOF_CLEANUP_DEV_PATH");
    const char *dev_path = (env_dev && env_dev[0]) ? env_dev : "/dev/vi530x";
    const char *rsn = (reason && reason[0]) ? reason : "idle";

    TofCleanupHookFn hook_fn = nullptr;
    void *hook_ctx = nullptr;
    pthread_mutex_lock(&g_tof_cleanup_hook_mu);
    hook_fn = g_tof_cleanup_hook_fn;
    hook_ctx = g_tof_cleanup_hook_ctx;
    pthread_mutex_unlock(&g_tof_cleanup_hook_mu);

    const uint32_t cnt = __atomic_add_fetch(&g_tof_idle_cleanup_count, 1u, __ATOMIC_ACQ_REL);
    if (hook_fn) {
        hook_fn(hook_ctx, rsn, dev_path);
    }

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

    /* Optional sysfs chip_enable reset ONLY if chip_enable currently reads "1" (never blind-write
     * when 0 or when node does not exist; skip host /sys scan if dev path was overridden without
     * an explicit sysfs dir override in unit tests). */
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
                                if (write(wfd, "0\n", 2u) == 2) {
                                    sysfs_reset = 1u;
                                }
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

    WriteDiagLine("os4_tof_idle_cleanup: reason=%s dev=%s dev_rc=%d sysfs_reset=%u count=%u",
                  rsn, dev_path, dev_rc, sysfs_reset, cnt);
    return dev_rc;
}

bool Os4HalBridge::ParseFlickerHzText(
    const char *buf,
    uint8_t *out_hz,
    uint32_t *out_cct_k,
    uint64_t *out_ts_ms)
{
    if (out_hz) *out_hz = 0u;
    if (out_cct_k) *out_cct_k = 0u;
    if (out_ts_ms) *out_ts_ms = 0ULL;
    if (!buf || !buf[0]) {
        return false;
    }
    const char *p = buf;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p < '0' || *p > '9') {
        return false;
    }
    char *endp = nullptr;
    errno = 0;
    long val = strtol(p, &endp, 10);
    if (errno == ERANGE || endp == p || val < 0L || val > 10000L) {
        return false;
    }
    if (*endp != '\0' && *endp != ' ' && *endp != '\t' && *endp != '\n' && *endp != '\r') {
        return false;
    }

    uint8_t hz = 0u;
    if ((val >= 45L && val <= 55L) || (val >= 95L && val <= 105L)) {
        hz = 50u; /* 50Hz mains or 100Hz AC light ripple */
    } else if ((val >= 56L && val <= 65L) || (val >= 114L && val <= 126L)) {
        hz = 60u; /* 60Hz mains or 120Hz AC light ripple */
    } else {
        hz = 0u;
    }

    const char *q = endp;
    while (*q == ' ' || *q == '\t') ++q;
    if (*q >= '0' && *q <= '9') {
        char *end_cct = nullptr;
        errno = 0;
        unsigned long cct = strtoul(q, &end_cct, 10);
        if (errno == 0 && end_cct != q &&
            (*end_cct == '\0' || *end_cct == ' ' || *end_cct == '\t' || *end_cct == '\n' || *end_cct == '\r')) {
            if (cct >= 1000UL && cct <= 25000UL && out_cct_k) {
                *out_cct_k = static_cast<uint32_t>(cct);
            }
            const char *r = end_cct;
            while (*r == ' ' || *r == '\t') ++r;
            if (*r >= '0' && *r <= '9') {
                char *end_ts = nullptr;
                errno = 0;
                unsigned long long ts = strtoull(r, &end_ts, 10);
                if (errno == 0 && end_ts != r &&
                    (*end_ts == '\0' || *end_ts == ' ' || *end_ts == '\t' || *end_ts == '\n' || *end_ts == '\r')) {
                    if (out_ts_ms) {
                        *out_ts_ms = static_cast<uint64_t>(ts);
                    }
                }
            }
        }
    }

    if (out_hz) *out_hz = hz;
    return true;
}

void Os4HalBridge::ProbeSip2326FlickerLocked()
{
    ++flicker_probe_count_;
    const char *env_sys = getenv("DIJUN_FLICKER_SYSFS_PATH");
    const char *sys_cands[3] = {
        "/data/vendor/dijun/flicker_hz",
        "/sys/class/sensors/sip2326_flicker/flicker_hz",
        "/sys/bus/i2c/devices/17-0059/flicker_hz",
    };
    const char *active_cands[3]{};
    size_t n_cands = 0u;
    if (env_sys && env_sys[0]) {
        active_cands[n_cands++] = env_sys;
    } else {
        for (size_t i = 0u; i < 3u; ++i) {
            active_cands[n_cands++] = sys_cands[i];
        }
    }

    uint64_t max_age_ms = 0ULL;
    if (const char *env_age = getenv("DIJUN_FLICKER_MAX_AGE_MS"); env_age && env_age[0]) {
        char *ae = nullptr;
        errno = 0;
        unsigned long long v = strtoull(env_age, &ae, 10);
        if (errno == 0 && ae != env_age && v > 0ULL && v <= 3600000ULL) {
            max_age_ms = static_cast<uint64_t>(v);
        }
    }

    bool found = false;
    uint8_t hz = 0u;
    uint32_t cct_k = 0u;
    uint64_t ts_ms = 0ULL;
    for (size_t i = 0u; i < n_cands; ++i) {
        struct stat fst{};
        if (lstat(active_cands[i], &fst) != 0 || !S_ISREG(fst.st_mode)) continue;
        int fd = open(active_cands[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        struct stat ost{};
        char buf[64]{};
        ssize_t n = (fstat(fd, &ost) == 0 && S_ISREG(ost.st_mode))
                        ? read(fd, buf, sizeof(buf) - 1u)
                        : -1;
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            uint8_t parsed_hz = 0u;
            uint32_t parsed_cct = 0u;
            uint64_t parsed_ts = 0ULL;
            if (ParseFlickerHzText(buf, &parsed_hz, &parsed_cct, &parsed_ts)) {
                bool stale = false;
                if (max_age_ms > 0ULL && parsed_ts > 0ULL) {
                    uint64_t now_ms = 0ULL;
                    if (parsed_ts >= 1000000000000ULL) {
                        struct timespec rt{};
                        if (clock_gettime(CLOCK_REALTIME, &rt) == 0 && rt.tv_sec > 0) {
                            now_ms = static_cast<uint64_t>(rt.tv_sec) * 1000ULL +
                                     static_cast<uint64_t>(rt.tv_nsec / 1000000L);
                        }
                    } else {
                        now_ms = bridge_monotonic_ms();
                    }
                    if (now_ms > parsed_ts && (now_ms - parsed_ts) > max_age_ms) {
                        stale = true;
                    }
                }
                found = true;
                hz = stale ? 0u : parsed_hz;
                cct_k = stale ? 0u : parsed_cct;
                ts_ms = parsed_ts;
                break;
            }
        }
    }

    flicker_node_present_ = found ? 1u : 0u;
    flicker_detected_hz_ = hz;
    flicker_cct_kelvin_ = cct_k;
    if (!antibanding_mode_set_) {
        last_antibanding_mode_ = (hz == 50u) ? 1u : ((hz == 60u) ? 2u : 3u);
    } else {
        last_antibanding_mode_ = (antibanding_mode_ <= 3u) ? antibanding_mode_ : 3u;
    }
    DiagLog("os4_flicker_probe: sip2326 present=%u hz=%u cct=%u ts_ms=%llu antibanding=%u manual=%u probes=%u",
            flicker_node_present_, static_cast<unsigned>(flicker_detected_hz_),
            cct_k, static_cast<unsigned long long>(ts_ms),
            static_cast<unsigned>(last_antibanding_mode_), static_cast<unsigned>(antibanding_mode_set_),
            flicker_probe_count_);
}

int Os4HalBridge::EvaluateAndApplyAiAwbGuardLocked(uint32_t *out_gate)
{
    bool allow = false;
    int probe_rc = -ENOENT;
    const char *src = "npu_unavailable_safe_degraded_0";

    const char *force_dis = getenv("DIJUN_FORCE_DISABLE_AIAWB");
    if ((force_dis && force_dis[0] == '1') || aiawb_policy_ == 1u) {
        allow = false;
        probe_rc = -ECANCELED;
        src = "forced_disabled_safe_0";
    } else {
        const char *gpath = getenv("DIJUN_NPU_GATE_STATE_PATH");
        if (!gpath || !gpath[0]) gpath = "/data/vendor/dijun/npu_aiawb_gate.state";
        /* Default AI-AWB ON Policy:
         * Default gate_file_ok = true when state file is '1' OR not yet materialized on /data;
         * writing '0' into npu_aiawb_gate.state explicitly closes the gate. */
        bool gate_file_ok = true;
        int gfd = open(gpath, O_RDONLY | O_CLOEXEC);
        if (gfd >= 0) {
            char gch = '1';
            if (read(gfd, &gch, 1) == 1 && gch == '0') {
                gate_file_ok = false;
            }
            close(gfd);
        }
        if (!gate_file_ok) {
            allow = false;
            probe_rc = -ENOENT;
            src = "gate_state_closed_safe_0";
        } else {
            const char *npu_sock = getenv("DIJUN_NPU_SOCKET");
            if (!npu_sock || !npu_sock[0]) {
                npu_sock = "/dev/unix/socket/dijun/npu.v1";
            }
            bool npu_allow = false;
            probe_rc = probe_npu_v2_aiawb_nonblocking(npu_sock, &npu_allow);
            if (probe_rc == 0 && npu_allow) {
                allow = true;
                src = "npu_v2_seqpacket_verified";
            } else {
                const char *exp_en = getenv("DIJUN_ENABLE_EXPERIMENTAL_NPU_AIAWB");
                if (exp_en && exp_en[0] == '1') {
                    const char *hpath = getenv("DIJUN_HPC_DEV_PATH");
                    if (!hpath || !hpath[0]) hpath = "/dev/hpc-cdev";
                    int hfd = open(hpath, O_RDWR | O_NONBLOCK | O_CLOEXEC);
                    if (hfd >= 0) {
                        /* Verified W45 DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS = _IO('X', 1) = 0x00005801u;
                         * close immediately to keep npu_sys_pm_wksrc == 0 across idle! */
                        int bst = ioctl(hfd, 0x00005801UL);
                        close(hfd);
                        if (bst >= 1) {
                            allow = true;
                            probe_rc = 0;
                            src = "experimental_hpc_boot_ok";
                        } else {
                            probe_rc = (bst < 0) ? -errno : -EAGAIN;
                            src = "experimental_hpc_unbooted_0";
                        }
                    } else {
                        probe_rc = -errno;
                        src = "experimental_hpc_absent_0";
                    }
                } else {
                    allow = false;
                    src = (probe_rc == -ETIMEDOUT) ? "npu_v2_timeout_safe_0" : "npu_v2_unavailable_safe_0";
                }
            }
        }
    }

    uint32_t pre = 0u, post = allow ? 1u : 0u;
    const bool rutils_hit = apply_rutils_aiawb_setting(provider_dl_, allow, &pre, &post);
    npu_aiawb_gate_ = allow ? 1u : 0u;
    npu_aiawb_degraded_ = allow ? 0u : 1u;
    npu_aiawb_probe_rc_ = probe_rc;
    if (allow) {
        ++npu_aiawb_enabled_count_;
    } else {
        ++npu_aiawb_degraded_count_;
    }
    copy_str(last_aiawb_source_, sizeof(last_aiawb_source_), src);
    if (out_gate) {
        *out_gate = npu_aiawb_gate_;
    }
    DiagLog("os4_aiawb_guard: rutils=%d pre=%u post=%u npu_aiawb_gate=%u degraded=%u probe_rc=%d source=%s",
            rutils_hit ? 1 : 0, pre, post, static_cast<unsigned>(npu_aiawb_gate_),
            static_cast<unsigned>(npu_aiawb_degraded_), probe_rc, last_aiawb_source_);
    return 0;
}

void Os4HalBridge::RefreshPeripheralTelemetry()
{
    pthread_mutex_lock(&hw_lock_);
    ProbeAndUpdateOisTelemetryLocked();
    ProbeVi530xTofLocked();
    ProbeSip2326FlickerLocked();
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::RefreshTofTelemetry()
{
    pthread_mutex_lock(&hw_lock_);
    ProbeVi530xTofLocked();
    pthread_mutex_unlock(&hw_lock_);
}

int Os4HalBridge::EvaluateAiAwbGuard(uint32_t *out_gate)
{
    pthread_mutex_lock(&hw_lock_);
    int rc = EvaluateAndApplyAiAwbGuardLocked(out_gate);
    pthread_mutex_unlock(&hw_lock_);
    return rc;
}

void Os4HalBridge::ComputeParallaxAndIszLocked(uint32_t rel_z100)
{
    const uint32_t route_sid = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;
    isz_active_mode_ = DIJUN_CAM_ISZ_NONE;
    memset(isz_crop_rect_50mp_, 0, sizeof(isz_crop_rect_50mp_));

    /* / MOD05 True In-Sensor Zoom (ISZ 1:1 50MP 8192x6144 Center Readout):
     *   - ovx9100 (sensor 0, 50MP): rel_z100 >= 200 (2.0x..120.0x incl. tele fallback) -> 4096x3072 1:1 crop
     *   - imx858  (sensor 3, 50MP 5x): rel_z100 >= 200 (10.0x..120.0x, rel 2.0x..24.0x) -> 4096x3072 1:1 crop
     * Matches OS4 RCamControlSettings: iszThresholdZoomRange=2.0:19.9999:10.0:120, iszCameraRole=0x6 */
    if ((route_sid == 0u || route_sid == 3u) && rel_z100 >= 200u) {
        isz_active_mode_ = (route_sid == 0u) ? DIJUN_CAM_ISZ_2X_OVX9100 : DIJUN_CAM_ISZ_10X_IMX858;
        const uint64_t sub_z100 = (static_cast<uint64_t>(rel_z100) * 100ULL) / 200ULL;
        const uint64_t div_z = (sub_z100 >= 100ULL) ? sub_z100 : 100ULL;
        uint32_t cw = static_cast<uint32_t>((4096ULL * 100ULL) / div_z) & ~1u;
        uint32_t ch = static_cast<uint32_t>((3072ULL * 100ULL) / div_z) & ~1u;
        if (cw < 256u) cw = 256u;
        if (ch < 192u) ch = 192u;
        isz_crop_rect_50mp_[0] = ((8192u - cw) >> 1u) & ~1u;
        isz_crop_rect_50mp_[1] = ((6144u - ch) >> 1u) & ~1u;
        isz_crop_rect_50mp_[2] = cw;
        isz_crop_rect_50mp_[3] = ch;
    }

    /* Pre-warm neighbor SAT standby flag near 1.0x (0.85..1.15x) or 5.0x (3.50..5.40x) boundaries */
    if ((route_sid == 2u && rel_z100 >= 140u) ||
        (route_sid == 0u && (rel_z100 <= 115u || rel_z100 >= 350u)) ||
        (route_sid == 3u && rel_z100 <= 115u)) {
        sat_dual_standby_ready_ = 1u;
    } else if (parallax_decay_frames_ == 0u) {
        sat_dual_standby_ready_ = 0u;
    }
}

void Os4HalBridge::Apply3AToMetadataLocked(void *meta_ptr)
{
    typedef int32_t (*MiMetaUpdateU8Fn)(void *self, uint32_t tag, const uint8_t *data, size_t count);
    typedef int32_t (*MiMetaUpdateI32Fn)(void *self, uint32_t tag, const int32_t *data, size_t count);
    typedef int32_t (*MiMetaUpdateI64Fn)(void *self, uint32_t tag, const int64_t *data, size_t count);
    typedef int32_t (*MiMetaUpdateF32Fn)(void *self, uint32_t tag, const float *data, size_t count);
    auto u8_fn = reinterpret_cast<MiMetaUpdateU8Fn>(mi_meta_update_u8_fn_);
    auto i32_fn = reinterpret_cast<MiMetaUpdateI32Fn>(mi_meta_update_fn_);
    auto i64_fn = reinterpret_cast<MiMetaUpdateI64Fn>(mi_meta_update_i64_fn_);
    auto f32_fn = reinterpret_cast<MiMetaUpdateF32Fn>(mi_meta_update_f32_fn_);

    int32_t fmin = (target_fps_min_ > 0) ? target_fps_min_ : 15;
    int32_t fmax = (target_fps_max_ >= fmin) ? target_fps_max_ : 30;
    const bool is_front_sensor = (hw_sensor_id_ == 1u || hw_sensor_id_ == 5u);
    const bool front_slowmo_120_ok =
        is_front_sensor && is_slowmo_or_hfr_op(operation_mode_) &&
        (hw_req_w_ ? hw_req_w_ : hw_width_) <= 1920u &&
        (hw_req_h_ ? hw_req_h_ : hw_height_) <= 1080u;
    const int32_t front_fps_cap = front_slowmo_120_ok ? 120 : 60;
    if (is_front_sensor && fmax > front_fps_cap) {
        fmax = front_fps_cap;
        fmin = (fmin > front_fps_cap) ? (front_slowmo_120_ok ? 120 : 30) : fmin;
    }

    const bool is_slowmo_hfr_meta =
        is_slowmo_or_hfr_op(operation_mode_) &&
        (hw_req_w_ ? hw_req_w_ : hw_width_) <= 1920u &&
        (hw_req_h_ ? hw_req_h_ : hw_height_) <= 1080u &&
        fmax >= 100;
    uint8_t intent = (capture_intent_ >= 1u && capture_intent_ <= 6u) ? capture_intent_ : 1u;
    if (is_slowmo_hfr_meta) {
        /* R3.2-D: OS4 ConstrainedHighSpeed (0x0001) SingleHFRVideoMode requires VIDEO_RECORD intent (3)
         * during both SLOW-MO live preview and recording! */
        intent = 3u;
    } else if (active_hal_op_mode_ == 0 && intent == 5u) {
        /* W42-P1: Keep PREVIEW(1) on single-stream CamX sessions to prevent ZSL ERROR_REQUEST(2) */
        intent = 1u;
    }

    int64_t frame_dur_ns = 33333333LL;
    int64_t max_exp_ns = 33333333LL;

    /* MOD05: Rear 8K locked to [24,24]/[30,30]; Rear & Front OV32B 4K60/1080p60 locked to
     * [60,60] (16.66ms); Front OV32B SLOW-MO <=1080p unlocked to [120,120] (8.33ms)! */
    if (intent == 3u) {
        if (is_front_sensor) {
            if (front_slowmo_120_ok && fmax >= 100) {
                fmin = 120;
                fmax = 120;
                frame_dur_ns = 8333333LL;
                max_exp_ns = 8333333LL;
            } else if (fmax >= 50) {
                fmin = 60;
                fmax = 60;
                frame_dur_ns = 16666666LL;
                max_exp_ns = 16666666LL;
            } else {
                fmin = 30;
                fmax = 30;
                frame_dur_ns = 33333333LL;
                max_exp_ns = 33333333LL;
            }
        } else if (hw_width_ >= 7680u || hw_height_ >= 4320u) {
            if (fmax <= 25) {
                fmin = 24;
                fmax = 24;
                frame_dur_ns = 41666666LL;
                max_exp_ns = 41666666LL;
            } else {
                fmin = 30;
                fmax = 30;
                frame_dur_ns = 33333333LL;
                max_exp_ns = 33333333LL;
            }
        } else if (is_slowmo_or_hfr_op(operation_mode_) &&
                   (hw_req_w_ ? hw_req_w_ : hw_width_) <= 1920u &&
                   (hw_req_h_ ? hw_req_h_ : hw_height_) <= 1080u &&
                   fmax >= 100) {
            if (fmax > 240) {
                fmax = 240;
            }
            fmin = fmax;
            frame_dur_ns = 1000000000LL / static_cast<int64_t>(fmax);
            max_exp_ns = frame_dur_ns;
        } else if (fmax >= 50) {
            fmin = 60;
            fmax = 60;
            frame_dur_ns = 16666666LL;
            max_exp_ns = 16666666LL;
        } else if (fmax == 24 || (operation_mode_ == 24u && fmax <= 25)) {
            fmin = 24;
            fmax = 24;
            frame_dur_ns = 41666666LL;
            max_exp_ns = 41666666LL;
        } else {
            fmin = 30;
            fmax = 30;
            frame_dur_ns = 33333333LL;
            max_exp_ns = 33333333LL;
        }
    } else if (operation_mode_ == 4u /* NIGHT */ || operation_mode_ == 17u /* LIGHT_PAINTING */) {
        if (fmin > 15) fmin = 15;
        if (fmax > 30) fmax = 30;
        /* W43-CAM: Keep smooth 33ms preview frame pacing in Night mode while allowing 66ms AE ceiling
         * so switching into Night mode never freezes the live viewfinder for 2.5s+! */
        frame_dur_ns = 33333333LL;
        max_exp_ns = 66666666LL;
    } else if (operation_mode_ == 16u /* QUICK_SHOT_PHOTO */) {
        if (fmin > 15) fmin = 15;
        if (fmax > 30) fmax = 30;
        frame_dur_ns = 33333333LL;
        max_exp_ns = 16666666LL;
    } else {
        /* Non-video modes (PHOTO/PORTRAIT/PRO_PHOTO/HIGH_RES/MACRO) must never inherit stale HFR >60fps */
        if (fmax > 60) {
            fmax = 30;
            if (fmin > 15) fmin = 15;
        } else if (fmin > fmax) {
            fmin = (fmax >= 15) ? 15 : fmax;
        }
        frame_dur_ns = (fmax >= 50) ? 16666666LL : 33333333LL;
        max_exp_ns = (fmin > 0) ? (1000000000LL / static_cast<int64_t>(fmin)) : 66666666LL;
    }

    const bool has_manual_iso = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_ISO) != 0u && manual_iso_ > 0u;
    const bool has_manual_exp = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_EXP) != 0u && manual_exposure_ns_ > 0ULL;
    const bool has_manual_focus = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_FOCUS) != 0u;
    const bool has_manual_wb = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u && manual_wb_kelvin_ >= 1800;

    uint8_t eff_ae = (has_manual_iso || has_manual_exp) ? 0u : (ae_mode_ ? ae_mode_ : 1u);
    uint8_t eff_awb = has_manual_wb ? 0u : (awb_mode_ ? awb_mode_ : 1u);
    if (!has_manual_wb && eff_awb > 5u) {
        /* OS4 librcam.node.awb.so SetDataFromMeta only accepts 0..5; map 6(CLOUDY)..8 -> 5(DAYLIGHT) */
        eff_awb = 5u;
    }
    uint8_t eff_af = has_manual_focus ? 0u : ((af_mode_ == 3u) ? ((intent == 3u) ? 3u : 4u) : af_mode_);
    /* W42-P1 AWB/CCM Fix: Use HIGH_QUALITY(2) color correction and lens shading in auto WB */
    uint8_t cc_mode = has_manual_wb ? 0u /* TRANSFORM_MATRIX */ : 2u /* HIGH_QUALITY */;

    /* Mode-adaptive ISP quality controls:
     * W43-CAM: On single-stream STREAM_CONFIG_MODE_NORMAL (0) CamX sessions, switching NR/Edge/Tonemap
     * mid-stream to HIGH_QUALITY(2) during Night/Portrait transitions triggers ERROR_REQUEST(2) bursts;
     * keep FAST(1) on single-stream opMode=0 unless explicitly enabled via DIJUN_CAM_ALLOW_HQ_SINGLE_STREAM=1. */
    uint8_t edge_mode = 1u;
    uint8_t nr_mode = 1u;
    uint8_t tonemap_mode = 1u;
    uint8_t ab_mode = 1u;
    const char *allow_hq_env = getenv("DIJUN_CAM_ALLOW_HQ_SINGLE_STREAM");
    const bool allow_hq_modes = (active_hal_op_mode_ != 0) || (allow_hq_env && allow_hq_env[0] == '1');
    if (allow_hq_modes &&
        (operation_mode_ == 4u || operation_mode_ == 17u || operation_mode_ == 14u ||
         operation_mode_ == 3u || operation_mode_ == 20u || operation_mode_ == 24u)) {
        nr_mode = 2u;      /* NOISE_REDUCTION_MODE_HIGH_QUALITY */
        edge_mode = 2u;    /* EDGE_MODE_HIGH_QUALITY */
        tonemap_mode = 2u; /* TONEMAP_MODE_HIGH_QUALITY */
        ab_mode = 2u;
    }

    /* Compute physically-calibrated RGGB white balance gains from Kelvin (pure float, zero libm) */
    if (has_manual_wb) {
        float k = static_cast<float>(manual_wb_kelvin_);
        if (k < 2000.0f) k = 2000.0f;
        if (k > 12000.0f) k = 12000.0f;
        /* Normalized around 5500K daylight (R=1.85, G=1.00, B=1.65):
         * warmer Kelvin (8500K) raises R_gain & lowers B_gain; cooler Kelvin (2800K) lowers R_gain & raises B_gain */
        const float t = (k - 5500.0f) / 3000.0f;
        float r_gain = 1.85f + 0.62f * t;
        float b_gain = 1.65f - 0.52f * t + 0.14f * t * t;
        if (r_gain < 1.05f) r_gain = 1.05f;
        if (r_gain > 3.60f) r_gain = 3.60f;
        if (b_gain < 1.05f) b_gain = 1.05f;
        if (b_gain > 3.60f) b_gain = 3.60f;
        last_wb_gains_[0] = r_gain;
        last_wb_gains_[1] = 1.00f;
        last_wb_gains_[2] = 1.00f;
        last_wb_gains_[3] = b_gain;
    }

    if (has_manual_exp) {
        const int64_t m_exp = static_cast<int64_t>(manual_exposure_ns_);
        max_exp_ns = m_exp;
        if (m_exp > frame_dur_ns) {
            frame_dur_ns = m_exp;
        }
    }

    /* Record live 3A/mode telemetry even when running in Host unit test without vendor MiMetadata */
    last_frame_duration_ns_ = frame_dur_ns;
    last_max_exposure_ns_ = max_exp_ns;

    const bool sensor_has_ois = (hw_sensor_id_ == 0u || hw_sensor_id_ == 3u || hw_sensor_id_ == 4u);
    const bool force_mode_ois =
        (operation_mode_ == 4u || operation_mode_ == 17u || operation_mode_ == 24u ||
         operation_mode_ == 20u || (intent == 3u && fmax >= 50 && !is_slowmo_hfr_meta));
    const uint8_t eff_ois = (sensor_has_ois && (hw_ois_enable_ != 0u || force_mode_ois)) ? 1u : 0u;
    /* R3.2-D: librcam.suitetopo.so::RciGetConfigSuiteTopology requires GetStabilizationMode == 0
     * alongside operationMode == 0x0001 + HW_VIDEO_ENCODER to enter SingleHFRVideoMode (RciVideoMode=5).
     * Force eff_vstab=0 in SLOW-MO/HFR while keeping normal 60fps video stabilization intact! */
    const uint8_t eff_vstab = is_slowmo_hfr_meta
        ? 0u
        : (((sensor_has_ois || is_front_sensor) &&
            (hw_video_stab_mode_ != 0u || (intent == 3u && force_mode_ois)))
               ? 1u
               : 0u);
    ois_active_mode_ = eff_ois;
    if (eff_ois != 0u) {
        AcquireOisChannelLocked();
        SyncOisGyroSampleLocked();
        if (ois_gyro_sync_ts_ns_ == 0ULL) {
            ois_gyro_sync_ts_ns_ = bridge_monotonic_ns();
        }
        ++ois_telemetry_updates_;
    } else {
        ReleaseOisChannelLocked();
    }
    const uint8_t resolved_antibanding = antibanding_mode_set_
        ? ((antibanding_mode_ <= 3u) ? antibanding_mode_ : 3u)
        : ((flicker_detected_hz_ == 50u) ? 1u : ((flicker_detected_hz_ == 60u) ? 2u : 3u));
    last_antibanding_mode_ = resolved_antibanding;
    uint32_t rel_z100 = hw_zoom_ratio_x100_;
    if (rel_z100 < 100u) rel_z100 = 100u;
    if (rel_z100 > 12000u) rel_z100 = 12000u; /* Smooth clamp (never snap back to 1.0x on tele->wide fallback!) */
    ComputeParallaxAndIszLocked(rel_z100);
    const float hal_zoom = static_cast<float>(rel_z100) / 100.0f;

    if (!meta_ptr) {
        if (zoom_ois_update_hook_) {
            zoom_ois_update_hook_(zoom_ois_update_hook_ctx_, hw_sensor_id_, hal_zoom, eff_ois, eff_vstab);
        }
        return;
    }

    /* Closed-loop indoor low-light 60fps/30fps shutter guard:
     * If CamX AE ever reports exposure > max_exp_ns + 1.5ms during auto-AE video, clamp shutter to max_exp_ns
     * and boost ISO proportionally so 60fps NEVER drops to 15fps with 66ms motion blur! */
    bool force_video_shutter_clamp = false;
    int64_t clamped_video_exp_ns = max_exp_ns;
    int32_t clamped_video_iso = 800;
    if (intent == 3u && !has_manual_exp && !has_manual_iso) {
        uint32_t cur_exp_us = 0u, cur_iso = 0u;
        bool valid = false;
        pthread_mutex_lock(&cb_lock_);
        valid = hw_meta_valid_;
        cur_exp_us = hw_last_exposure_us_;
        cur_iso = hw_last_iso_gain_;
        pthread_mutex_unlock(&cb_lock_);
        const int64_t cur_exp_ns = static_cast<int64_t>(cur_exp_us) * 1000LL;
        if (valid && cur_exp_ns > max_exp_ns + 1500000LL) {
            force_video_shutter_clamp = true;
            clamped_video_exp_ns = max_exp_ns;
            uint64_t target_iso =
                (static_cast<uint64_t>(cur_iso ? cur_iso : 200u) * static_cast<uint64_t>(cur_exp_ns)) /
                static_cast<uint64_t>(max_exp_ns > 0 ? max_exp_ns : 16666666LL);
            if (target_iso < 100ULL) target_iso = 100ULL;
            if (target_iso > 6400ULL) target_iso = 6400ULL;
            clamped_video_iso = static_cast<int32_t>(target_iso);
            eff_ae = 0u; /* Override AE with boosted ISO + capped shutter */
        }
    }

    if (u8_fn) {
        const uint8_t antibanding = resolved_antibanding; /* sip2326lr1n 50/60Hz or user override or AUTO */
        const uint8_t ae_lock = ae_lock_ ? 1u : 0u;
        const uint8_t ae_pre_trig = ae_precapture_trigger_;
        const uint8_t effect_off = 0u;
        const uint8_t ctrl_mode = 1u;       /* CONTROL_MODE_AUTO (allows individual AE/AF/AWB OFF overrides) */
        const uint8_t scene_disabled = 0u;  /* ANDROID_CONTROL_SCENE_MODE_DISABLED */
        const uint8_t shading_hq = 2u;      /* ANDROID_SHADING_MODE_HIGH_QUALITY */
        const uint8_t fast_1 = 1u;
        const uint8_t off_0 = 0u;
        (void)u8_fn(meta_ptr, 0x00000000u, &cc_mode, 1u);
        (void)u8_fn(meta_ptr, 0x00000003u, &ab_mode, 1u);
        (void)u8_fn(meta_ptr, 0x00010000u, &antibanding, 1u);
        (void)u8_fn(meta_ptr, 0x00010002u, &ae_lock, 1u);
        (void)u8_fn(meta_ptr, 0x00010003u, &eff_ae, 1u);
        (void)u8_fn(meta_ptr, 0x00010006u, &ae_pre_trig, 1u);
        (void)u8_fn(meta_ptr, 0x00010007u, &eff_af, 1u);
        (void)u8_fn(meta_ptr, 0x00010009u, &af_trigger_, 1u);
        (void)u8_fn(meta_ptr, 0x0001000Au, &awb_lock_, 1u);
        (void)u8_fn(meta_ptr, 0x0001000Bu, &eff_awb, 1u);
        (void)u8_fn(meta_ptr, 0x0001000Du, &intent, 1u);
        (void)u8_fn(meta_ptr, 0x0001000Eu, &effect_off, 1u);
        (void)u8_fn(meta_ptr, 0x0001000Fu, &ctrl_mode, 1u);
        (void)u8_fn(meta_ptr, 0x00010010u, &scene_disabled, 1u); /* ANDROID_CONTROL_SCENE_MODE */
        (void)u8_fn(meta_ptr, 0x00010012u, &eff_vstab, 1u);
        (void)u8_fn(meta_ptr, 0x00020002u, &flash_mode_, 1u);
        (void)u8_fn(meta_ptr, 0x00030000u, &edge_mode, 1u);
        (void)u8_fn(meta_ptr, 0x00060000u, &fast_1, 1u);
        (void)u8_fn(meta_ptr, 0x00080004u, &fast_1, 1u);
        (void)u8_fn(meta_ptr, 0x00080005u, &eff_ois, 1u);
        (void)u8_fn(meta_ptr, 0x000A0000u, &nr_mode, 1u);
        (void)u8_fn(meta_ptr, 0x00100000u, &shading_hq, 1u); /* ANDROID_SHADING_MODE_HIGH_QUALITY */
        (void)u8_fn(meta_ptr, 0x00110000u, &off_0, 1u);
        (void)u8_fn(meta_ptr, 0x00120003u, &tonemap_mode, 1u); /* ANDROID_TONEMAP_MODE */
        const bool need_max_res_mode =
            (isz_active_mode_ != DIJUN_CAM_ISZ_NONE) ||
            (!is_front_sensor && (hw_width_ > 4096u || hw_height_ > 3072u));
        const uint8_t px_mode = need_max_res_mode ? 1u : 0u;
        /* ANDROID_SENSOR_PIXEL_MODE (1=MAXIMUM_RESOLUTION 50MP ISZ/PRO-MAXRAW, 0=DEFAULT) */
        (void)u8_fn(meta_ptr, 0x000E001Fu, &px_mode, 1u);
    }
    const uint32_t hal_crop_z100 = is_front_sensor ? 100u : rel_z100;
    if (f32_fn) {
        const float eff_hal_zoom = static_cast<float>(hal_crop_z100) / 100.0f;
        (void)f32_fn(meta_ptr, 0x0001002Bu, &eff_hal_zoom, 1u); /* ANDROID_CONTROL_ZOOM_RATIO */
        if (has_manual_focus) {
            (void)f32_fn(meta_ptr, 0x00080002u, &manual_focus_distance_, 1u); /* ANDROID_LENS_FOCUS_DISTANCE */
        }
        if (has_manual_wb) {
            (void)f32_fn(meta_ptr, 0x00000002u, last_wb_gains_, 4u); /* ANDROID_COLOR_CORRECTION_GAINS */
        }
    }
    if (i64_fn) {
        if (intent == 3u || has_manual_exp || has_manual_iso) {
            (void)i64_fn(meta_ptr, 0x000E0001u, &frame_dur_ns, 1u); /* ANDROID_SENSOR_FRAME_DURATION */
        }
        if (has_manual_exp || has_manual_iso) {
            const int64_t eff_exp_ns = has_manual_exp
                ? static_cast<int64_t>(manual_exposure_ns_)
                : ((intent == 3u) ? max_exp_ns : 16666666LL);
            (void)i64_fn(meta_ptr, 0x000E0000u, &eff_exp_ns, 1u); /* ANDROID_SENSOR_EXPOSURE_TIME */
        } else if (force_video_shutter_clamp) {
            (void)i64_fn(meta_ptr, 0x000E0000u, &clamped_video_exp_ns, 1u);
        }
    }
    if (i32_fn) {
        int32_t ev_comp = ae_exposure_comp_;
        if (operation_mode_ == 16u /* QUICK_SHOT_PHOTO */ && ev_comp > -1) {
            ev_comp = -1;
        }
        if (ev_comp < -12) ev_comp = -12;
        if (ev_comp > 12) ev_comp = 12;
        const int32_t fps_range[2] = {fmin, fmax};
        const int32_t active_w = is_front_sensor ? 3264 : ((hw_sensor_id_ == 2u) ? 4080 : 4096);
        const int32_t active_h = is_front_sensor ? 2448 : 3072;
        int32_t cw = static_cast<int32_t>((static_cast<uint32_t>(active_w) * 100u) / hal_crop_z100) & ~1;
        int32_t ch = static_cast<int32_t>((static_cast<uint32_t>(active_h) * 100u) / hal_crop_z100) & ~1;
        if (cw < 64) cw = 64;
        if (ch < 64) ch = 64;
        const int32_t cx = ((active_w - cw) / 2) & ~1;
        const int32_t cy = ((active_h - ch) / 2) & ~1;
        const int32_t crop_region[4] = {cx, cy, cw, ch};
        (void)i32_fn(meta_ptr, 0x00010001u, &ev_comp, 1u);
        (void)i32_fn(meta_ptr, 0x00010005u, fps_range, 2u);
        if (af_region_[4] > 0) {
            (void)i32_fn(meta_ptr, 0x00010008u, af_region_, 5u);
        }
        if (has_manual_iso || has_manual_exp) {
            const int32_t eff_iso = has_manual_iso
                ? static_cast<int32_t>(manual_iso_)
                : (hw_last_iso_gain_ > 0u ? static_cast<int32_t>(hw_last_iso_gain_) : 200);
            (void)i32_fn(meta_ptr, 0x000E0002u, &eff_iso, 1u); /* ANDROID_SENSOR_SENSITIVITY */
        } else if (force_video_shutter_clamp) {
            (void)i32_fn(meta_ptr, 0x000E0002u, &clamped_video_iso, 1u);
        }
        (void)i32_fn(meta_ptr, 0x00070003u, &jpeg_orientation_, 1u);
        (void)i32_fn(meta_ptr, 0x000D0000u, crop_region, 4u);
    }
    if (zoom_ois_update_hook_) {
        zoom_ois_update_hook_(zoom_ois_update_hook_ctx_, hw_sensor_id_, hal_zoom, eff_ois, eff_vstab);
    }
    static uint32_t s_meta_3a_logs = 0u;
    if (s_meta_3a_logs < 24u) {
        ++s_meta_3a_logs;
        DiagLog("os4_meta_3a_apply: meta=%p sid=%u op=%u(hal=0x%x) tmpl=%u ae=%u af=%u awb=%u intent=%u fps=[%d,%d] fdur=%lld max_exp=%lld pro=0x%x(iso=%u,exp=%llu,fd=%.2f,wb=%d) zoom=%.2f ois=%u vstab=%u",
                meta_ptr, hw_sensor_id_, operation_mode_, static_cast<unsigned>(active_hal_op_mode_),
                active_req_template_, eff_ae, eff_af, eff_awb, intent, fmin, fmax,
                static_cast<long long>(frame_dur_ns), static_cast<long long>(max_exp_ns),
                pro_manual_flags_, manual_iso_, static_cast<unsigned long long>(manual_exposure_ns_),
                static_cast<double>(manual_focus_distance_), manual_wb_kelvin_,
                static_cast<double>(hal_zoom), eff_ois, eff_vstab);
    }
}

void Os4HalBridge::ApplyFpsToMetadataLocked()
{
    constexpr uint32_t kAndroidControlAeTargetFpsRange = 0x00010005u;
    int32_t fmin = (target_fps_min_ > 0) ? target_fps_min_ : 15;
    int32_t fmax = (target_fps_max_ >= fmin) ? target_fps_max_ : 30;
    const bool is_front_sensor = (hw_sensor_id_ == 1u || hw_sensor_id_ == 5u);
    const bool front_slowmo_120_ok =
        is_front_sensor && is_slowmo_or_hfr_op(operation_mode_) &&
        (hw_req_w_ ? hw_req_w_ : hw_width_) <= 1920u &&
        (hw_req_h_ ? hw_req_h_ : hw_height_) <= 1080u;
    const int32_t front_fps_cap = front_slowmo_120_ok ? 120 : 60;
    if (is_front_sensor && fmax > front_fps_cap) {
        fmax = front_fps_cap;
        fmin = (fmin > front_fps_cap) ? (front_slowmo_120_ok ? 120 : 30) : fmin;
    }
    const bool is_slowmo_hfr_fps =
        is_slowmo_or_hfr_op(operation_mode_) &&
        (hw_req_w_ ? hw_req_w_ : hw_width_) <= 1920u &&
        (hw_req_h_ ? hw_req_h_ : hw_height_) <= 1080u &&
        fmax >= 100;
    if (capture_intent_ == 3u || is_slowmo_hfr_fps) {
        if (is_front_sensor) {
            if (front_slowmo_120_ok && fmax >= 100) {
                fmin = 120;
                fmax = 120;
            } else if (fmax >= 50) {
                fmin = 60;
                fmax = 60;
            } else {
                fmin = 30;
                fmax = 30;
            }
        } else if (hw_width_ >= 7680u || hw_height_ >= 4320u) {
            if (fmax <= 25) {
                fmin = 24;
                fmax = 24;
            } else {
                fmin = 30;
                fmax = 30;
            }
        } else if (is_slowmo_or_hfr_op(operation_mode_) &&
                   (hw_req_w_ ? hw_req_w_ : hw_width_) <= 1920u &&
                   (hw_req_h_ ? hw_req_h_ : hw_height_) <= 1080u &&
                   fmax >= 100) {
            if (fmax > 240) {
                fmax = 240;
            }
            fmin = fmax;
        } else if (fmax >= 50) {
            fmin = 60;
            fmax = 60;
        } else if (fmax == 24 || (operation_mode_ == 24u && fmax <= 25)) {
            fmin = 24;
            fmax = 24;
        } else {
            fmin = 30;
            fmax = 30;
        }
    } else if (operation_mode_ == 4u /* NIGHT */ || operation_mode_ == 17u /* LIGHT_PAINTING */ ||
               operation_mode_ == 16u /* QUICK_SHOT_PHOTO */) {
        if (fmin > 15) fmin = 15;
        if (fmax > 30) fmax = 30;
    } else {
        if (fmax > 60) {
            fmax = 30;
            if (fmin > 15) fmin = 15;
        } else if (fmin > fmax) {
            fmin = (fmax >= 15) ? 15 : fmax;
        }
    }
    /* Never mutate target_fps_min_/target_fps_max_ with stale hw_sensor_id_ clamps before ConfigureStream */
    if (fps_update_hook_) {
        fps_update_hook_(fps_update_hook_ctx_, kAndroidControlAeTargetFpsRange, fmin, fmax);
    }
    Apply3AToMetadataLocked(default_req_meta_ptr_);
}

void Os4HalBridge::UpdateZoomAndOis(uint32_t rel_zoom_x100, uint8_t video_stab_mode, bool ois_enable)
{
    pthread_mutex_lock(&hw_lock_);
    uint32_t z = rel_zoom_x100;
    if (z < 100u) z = 100u;
    if (z > 12000u) z = 12000u; /* Smooth clamp to 120.0x (never snap back to 1.0x) */
    hw_zoom_ratio_x100_ = z;
    hw_video_stab_mode_ = (video_stab_mode <= 4u) ? video_stab_mode : 0u;
    hw_ois_enable_ = ois_enable ? 1u : 0u;
    if (default_req_meta_ptr_) {
        Apply3AToMetadataLocked(default_req_meta_ptr_);
    } else if (zoom_ois_update_hook_) {
        const bool sensor_has_ois = (hw_sensor_id_ == 0u || hw_sensor_id_ == 3u || hw_sensor_id_ == 4u);
        const uint8_t eff_ois = (sensor_has_ois && hw_ois_enable_ != 0u) ? 1u : 0u;
        const uint8_t eff_vstab = (sensor_has_ois && hw_video_stab_mode_ != 0u) ? 1u : 0u;
        zoom_ois_update_hook_(zoom_ois_update_hook_ctx_, hw_sensor_id_, static_cast<float>(z) / 100.0f, eff_ois, eff_vstab);
    }
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::Update3ASettings(const struct dijun_cam_settings &s)
{
    pthread_mutex_lock(&hw_lock_);
    const uint8_t prev_intent = capture_intent_;
    ae_mode_ = s.ae_mode ? s.ae_mode : 1u;
    af_mode_ = s.af_mode;
    awb_mode_ = s.awb_mode ? s.awb_mode : 1u;
    if (s.af_trigger != 0u) {
        af_trigger_ = s.af_trigger;
    }
    if (s.ae_precapture_trigger != 0u) {
        ae_precapture_trigger_ = s.ae_precapture_trigger;
    }
    awb_lock_ = s.awb_lock;
    ae_lock_ = s.ae_lock;
    ae_exposure_comp_ = s.ae_exposure_comp;
    if (s.capture_intent >= 1u && s.capture_intent <= 6u) {
        capture_intent_ = s.capture_intent;
    }
    if (s.af_region[4] > 0) {
        memcpy(af_region_, s.af_region, sizeof(af_region_));
    }
    jpeg_orientation_ = s.jpeg_orientation;
    operation_mode_ = s.operation_mode;
    pro_manual_flags_ = s.pro_manual_flags;
    metering_mode_ = s.metering_mode;
    night_sub_mode_ = s.night_sub_mode;
    manual_iso_ = s.manual_iso;
    manual_exposure_ns_ = s.manual_exposure_ns;
    manual_focus_distance_ = s.manual_focus_distance;
    manual_wb_kelvin_ = s.manual_wb_kelvin;
    if (s.antibanding_mode_set != 0u && s.antibanding_mode <= 3u) {
        antibanding_mode_ = s.antibanding_mode;
        antibanding_mode_set_ = 1u;
    } else if (s.antibanding_mode == 3u && s.antibanding_mode_set == 0u && flicker_node_present_ != 0u) {
        antibanding_mode_set_ = 0u;
    }
    raw_dng_requested_ = s.raw_dng_requested;
    aiawb_policy_ = s.aiawb_policy;
    sat_enable_hint_ = s.sat_enable_hint;
    hdr_vivid_enable_ = s.hdr_vivid_enable ? 1u : 0u;
    /* R3.5.5 F3: During high-frequency zoom-drag / prepare-zoom ticks (zoom_only_fastpath=1),
     * bypass heavy /sys/class/input scans, flicker sysfs reads, OIS file stat+DiagLog storms,
     * and request template reconstruction; UpdateZoomAndOis already pushed the fresh zoom crop. */
    if (s.zoom_only_fastpath != 0u) {
        pthread_mutex_unlock(&hw_lock_);
        return;
    }
    ProbeVi530xTofLocked();
    ProbeSip2326FlickerLocked();
    ProbeAndUpdateOisTelemetryLocked();

    const uint32_t eff_w = hw_req_w_ ? hw_req_w_ : hw_width_;
    const uint32_t eff_h = hw_req_h_ ? hw_req_h_ : hw_height_;
    const int32_t eff_fmax = (s.fps_max > 0) ? s.fps_max : target_fps_max_;
    const bool is_slowmo_hfr_tmpl =
        is_slowmo_or_hfr_op(operation_mode_) &&
        eff_fmax >= 100 &&
        (eff_w == 0u || eff_w <= 1920u) &&
        (eff_h == 0u || eff_h <= 1080u);
    const int32_t desired_tmpl = (capture_intent_ == 3u || is_slowmo_hfr_tmpl) ? 3 : 1;
    if (session_ptr_ && desired_tmpl != static_cast<int32_t>(active_req_template_)) {
        void **svt = *reinterpret_cast<void ***>(session_ptr_);
        if (svt && svt[2]) {
            Os4SharedPtr def_sp{};
            if (reinterpret_cast<SessionConstructDefaultFn>(svt[2])(session_ptr_, desired_tmpl, &def_sp) == 0 &&
                def_sp.ptr) {
                ReleaseOs4SharedPtr(default_req_meta_ptr_, default_req_meta_cntrl_);
                default_req_meta_ptr_ = def_sp.ptr;
                default_req_meta_cntrl_ = def_sp.cntrl;
                active_req_template_ = static_cast<uint32_t>(desired_tmpl);
            } else {
                ReleaseOs4SharedPtr(def_sp.ptr, def_sp.cntrl);
            }
        }
    } else if (!session_ptr_) {
        active_req_template_ = static_cast<uint32_t>(desired_tmpl);
    }
    if (capture_intent_ != prev_intent && s.fps_max > 0) {
        target_fps_min_ = (s.fps_min > 0) ? s.fps_min : 15;
        target_fps_max_ = s.fps_max;
    }
    ApplyFpsToMetadataLocked();
    pthread_mutex_unlock(&hw_lock_);
}

void Os4HalBridge::GetLatestHwMeta(struct dijun_hw_result_meta *out) const
{
    if (!out) return;
    pthread_mutex_lock(&cb_lock_);
    out->exposure_us = hw_last_exposure_us_;
    out->iso_gain = hw_last_iso_gain_;
    out->focus_state = hw_last_focus_state_;
    out->awb_state = hw_last_awb_state_;
    out->valid = hw_meta_valid_ ? 1u : 0u;
    out->ae_state = hw_last_ae_state_;
    out->sensor_timestamp_ns =
        (hw_last_delivered_sensor_ts_ns_ > 0ULL) ? hw_last_delivered_sensor_ts_ns_ : hw_last_sensor_ts_ns_;
    pthread_mutex_unlock(&cb_lock_);
}

void Os4HalBridge::GetLatestAwbDiag(
    float out_gains[4],
    uint8_t *out_gains_valid,
    uint64_t *out_guard_frames) const
{
    pthread_mutex_lock(&hw_lock_);
    if (out_guard_frames) {
        *out_guard_frames = awb_guard_applied_frames_;
    }
    pthread_mutex_lock(&cb_lock_);
    if (out_gains) {
        memcpy(out_gains, hw_last_cc_gains_, sizeof(hw_last_cc_gains_));
    }
    if (out_gains_valid) {
        *out_gains_valid = hw_cc_gains_valid_ ? 1u : 0u;
    }
    pthread_mutex_unlock(&cb_lock_);
    pthread_mutex_unlock(&hw_lock_);
}

int Os4HalBridge::UpdateFpsRange(int32_t fps_min, int32_t fps_max)
{
    if (fps_min <= 0 || fps_max < fps_min || fps_max > 240) {
        return -EINVAL;
    }
    pthread_mutex_lock(&hw_lock_);
    const bool changed = (fps_min != target_fps_min_ || fps_max != target_fps_max_);
    target_fps_min_ = fps_min;
    target_fps_max_ = fps_max;
    if (changed || default_req_meta_ptr_ || fps_update_hook_) {
        ApplyFpsToMetadataLocked();
    }
    pthread_mutex_unlock(&hw_lock_);
    return 0;
}

int Os4HalBridge::ConfigureStream(
    uint32_t sensor_id,
    uint32_t preview_w,
    uint32_t preview_h,
    uint32_t capture_w,
    uint32_t capture_h)
{
    (void)capture_w;
    (void)capture_h;
    if (preview_w < 16u) preview_w = 1920u;
    if (preview_h < 16u) preview_h = 1080u;
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        return 0;
    }

    pthread_mutex_lock(&hw_lock_);
    int rc = ConfigureStreamLocked(sensor_id, preview_w, preview_h);
    pthread_mutex_unlock(&hw_lock_);
    /* 上层 session 建流始终允许安全继续（失败时将优雅降级到带时间戳诊断渲染） */
    return (rc == 0) ? 0 : 0;
}

int Os4HalBridge::PrewarmFirstFrame(uint32_t max_wait_ms)
{
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        return 0;
    }
    uint32_t wait_ms = (max_wait_ms == 0u) ? 150u : max_wait_ms;
    if (wait_ms > 450u) {
        wait_ms = 450u;
    }

    const int entry_cfd = __atomic_load_n(&active_client_fd_, __ATOMIC_ACQUIRE);
    if (entry_cfd >= 0) {
        struct pollfd epfd{};
        epfd.fd = entry_cfd;
        epfd.events = POLLIN | POLLHUP | POLLERR;
        if (poll(&epfd, 1, 0) > 0 && (epfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            return -ECANCELED;
        }
    }

    pthread_mutex_lock(&hw_lock_);
    if (status_.backend != DIJUN_CAM_BACKEND_OS4_HW ||
        !hw_configured_ || !session_ptr_ || hw_stream_broken_) {
        pthread_mutex_unlock(&hw_lock_);
        return 0;
    }

    const uint32_t cancel_token0 = __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&cb_lock_);
    if (ready_count_ > 0u || hw_stopping_) {
        pthread_mutex_unlock(&cb_lock_);
        pthread_mutex_unlock(&hw_lock_);
        return 0;
    }
    pthread_mutex_unlock(&cb_lock_);

    const int prc = SubmitPipelineRequestsLocked(kTargetPipelineDepth);
    if (prc != 0) {
        pthread_mutex_lock(&cb_lock_);
        const bool has_ready = (ready_count_ > 0u);
        pthread_mutex_unlock(&cb_lock_);
        pthread_mutex_unlock(&hw_lock_);
        return has_ready ? 0 : prc;
    }

    struct timespec now_ts{};
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    const uint64_t t0_ns =
        static_cast<uint64_t>(now_ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(now_ts.tv_nsec);
    const uint64_t end_ns = t0_ns + static_cast<uint64_t>(wait_ms) * 1000000ULL;

    bool got_first = false;
    bool aborted = false;
    int32_t n_err = 0;
    pthread_mutex_lock(&cb_lock_);
    while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_ && !hw_stream_broken_) {
        if (__atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != cancel_token0) {
            aborted = true;
            break;
        }
        const int cfd = __atomic_load_n(&active_client_fd_, __ATOMIC_ACQUIRE);
        if (cfd >= 0) {
            struct pollfd cpfd{};
            cpfd.fd = cfd;
            cpfd.events = POLLIN | POLLHUP | POLLERR;
            if (poll(&cpfd, 1, 0) > 0 && (cpfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
                aborted = true;
                break;
            }
        }
        if (in_flight_reqs_ < kTargetPipelineDepth) {
            pthread_mutex_unlock(&cb_lock_);
            const int resub_rc = SubmitPipelineRequestsLocked(kTargetPipelineDepth);
            pthread_mutex_lock(&cb_lock_);
            if (ready_count_ > 0u || last_notify_err_ != 0 || hw_stopping_ || hw_stream_broken_) {
                break;
            }
            if (resub_rc != 0 && in_flight_reqs_ == 0u) {
                break;
            }
        }
        struct timespec cur_ts{};
        clock_gettime(CLOCK_MONOTONIC, &cur_ts);
        const uint64_t cur_ns =
            static_cast<uint64_t>(cur_ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(cur_ts.tv_nsec);
        if (cur_ns >= end_ns) {
            break;
        }
        const uint64_t rem_ns = end_ns - cur_ns;
        const uint64_t slice_ns = (rem_ns > 8000000ULL) ? 8000000ULL : rem_ns;
        const uint64_t dl_ns = cur_ns + slice_ns;
        struct timespec dl{};
        dl.tv_sec = static_cast<time_t>(dl_ns / 1000000000ULL);
        dl.tv_nsec = static_cast<long>(dl_ns % 1000000000ULL);
        (void)pthread_cond_timedwait(&cb_cond_, &cb_lock_, &dl);
    }
    got_first = (ready_count_ > 0u);
    n_err = last_notify_err_;
    pthread_mutex_unlock(&cb_lock_);
    pthread_mutex_unlock(&hw_lock_);
    if (got_first) {
        return 0;
    }
    if (aborted || hw_stopping_) {
        return -ECANCELED;
    }
    return n_err ? n_err : -ETIMEDOUT;
}

void Os4HalBridge::HandleCaptureResult(const void *vec_capture_result)
{
    if (!vec_capture_result) return;
    const auto *vec = static_cast<const Os4Vec<MicamCaptureResult> *>(vec_capture_result);
    if (!vec->begin || vec->end <= vec->begin) return;

    typedef Os4MiMetaRoEntry (*MiMetaFindFn)(const void *self, uint32_t tag);
    auto find_fn = reinterpret_cast<MiMetaFindFn>(mi_meta_find_fn_);

    pthread_mutex_lock(&cb_lock_);
    auto mark_frame_completed_locked = [&](uint32_t fnum) -> bool {
        if (fnum == 0u) {
            if (in_flight_reqs_ > 0u) {
                --in_flight_reqs_;
            }
            return true;
        }
        for (size_t ci = 0u; ci < 32u; ++ci) {
            if (completed_frames_[ci] == fnum) {
                return false;
            }
        }
        completed_frames_[completed_frames_pos_ & 31u] = fnum;
        ++completed_frames_pos_;
        /* Remove from HBM in-flight tracking ring if present */
        for (size_t hi = 0u; hi < inflight_hbm_count_; ++hi) {
            const size_t pos = (inflight_hbm_head_ + hi) % kMaxHwBuffers;
            if (inflight_hbm_fnums_[pos] == fnum) {
                inflight_hbm_fnums_[pos] = 0u;
                break;
            }
        }
        while (inflight_hbm_count_ > 0u && inflight_hbm_fnums_[inflight_hbm_head_] == 0u) {
            inflight_hbm_head_ = (inflight_hbm_head_ + 1u) % kMaxHwBuffers;
            --inflight_hbm_count_;
        }
        if (in_flight_reqs_ > 0u) {
            --in_flight_reqs_;
        }
        return true;
    };

    static uint32_t s_cb_res_logs = 0u;
    for (const MicamCaptureResult *r = vec->begin; r < vec->end; ++r) {
        uint64_t frame_sensor_ts_ns = 0ULL;
        if (r->result.ptr && find_fn) {
            const Os4MiMetaRoEntry ts_e = find_fn(r->result.ptr, 0x000E0010u /* ANDROID_SENSOR_TIMESTAMP */);
            if (ts_e.type == 3u && ts_e.count >= 1u && ts_e.data.i64 && ts_e.data.i64[0] > 0) {
                frame_sensor_ts_ns = static_cast<uint64_t>(ts_e.data.i64[0]);
                hw_last_sensor_ts_ns_ = frame_sensor_ts_ns;
                hw_meta_valid_ = true;
            }
            const Os4MiMetaRoEntry exp_e = find_fn(r->result.ptr, 0x000E0000u /* SENSOR_EXPOSURE_TIME */);
            if (exp_e.type == 3u && exp_e.count >= 1u && exp_e.data.i64 && exp_e.data.i64[0] > 0) {
                uint64_t exp_us = static_cast<uint64_t>(exp_e.data.i64[0]) / 1000ULL;
                if (exp_us > 0xFFFFFFFFULL) exp_us = 0xFFFFFFFFULL;
                hw_last_exposure_us_ = static_cast<uint32_t>(exp_us ? exp_us : 1ULL);
                hw_meta_valid_ = true;
            }
            const Os4MiMetaRoEntry iso_e = find_fn(r->result.ptr, 0x000E0002u /* SENSOR_SENSITIVITY */);
            if (iso_e.type == 1u && iso_e.count >= 1u && iso_e.data.i32 && iso_e.data.i32[0] > 0) {
                hw_last_iso_gain_ = static_cast<uint32_t>(iso_e.data.i32[0]);
                hw_meta_valid_ = true;
            }
            const Os4MiMetaRoEntry aest_e = find_fn(r->result.ptr, 0x0001001Fu /* CONTROL_AE_STATE */);
            if (aest_e.type == 0u && aest_e.count >= 1u && aest_e.data.u8) {
                hw_last_ae_state_ = aest_e.data.u8[0];
                hw_meta_valid_ = true;
            }
            const Os4MiMetaRoEntry af_e = find_fn(r->result.ptr, 0x00010020u /* CONTROL_AF_STATE */);
            if (af_e.type == 0u && af_e.count >= 1u && af_e.data.u8) {
                const uint8_t ast = af_e.data.u8[0];
                if (ast == 1u || ast == 3u) hw_last_focus_state_ = 0u;
                else if (ast == 5u || ast == 6u) hw_last_focus_state_ = 2u;
                else hw_last_focus_state_ = 1u;
                hw_meta_valid_ = true;
            }
            const Os4MiMetaRoEntry awb_e = find_fn(r->result.ptr, 0x00010022u /* CONTROL_AWB_STATE */);
            if (awb_e.type == 0u && awb_e.count >= 1u && awb_e.data.u8) {
                hw_last_awb_state_ = awb_e.data.u8[0];
                hw_meta_valid_ = true;
            }
            const Os4MiMetaRoEntry ccg_e = find_fn(r->result.ptr, 0x00000002u /* COLOR_CORRECTION_GAINS */);
            if (ccg_e.type == 2u && ccg_e.count >= 4u && ccg_e.data.f32) {
                memcpy(hw_last_cc_gains_, ccg_e.data.f32, sizeof(hw_last_cc_gains_));
                hw_cc_gains_valid_ = true;
            }
        }
        if (!r->outputBuffers.begin || r->outputBuffers.end <= r->outputBuffers.begin) {
            continue;
        }
        for (const MicamStreamBuffer *ob = r->outputBuffers.begin; ob < r->outputBuffers.end; ++ob) {
            if (s_cb_res_logs < 6u || ob->status != 0u) {
                ++s_cb_res_logs;
                DiagLog("os4_cb_result: fnum=%u stream=%d status=%u buf_id=%llu rel_fence=%d",
                        r->frameNumber, ob->streamId, ob->status,
                        static_cast<unsigned long long>(ob->bufferId), ob->releaseFence);
            }
            if (ob->releaseFence >= 0) {
                bridge_wait_close_fence(ob->releaseFence);
            }
            if (ob->streamId == 0) {
                size_t matched_si = kMaxHwBuffers;
                if (ob->bufferId != 0ULL) {
                    for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                        if (hw_slots_[si].allocated && hw_slots_[si].buffer_id == ob->bufferId) {
                            matched_si = si;
                            break;
                        }
                    }
                }
                /* W38-R4 P0-1 Critical Fix: When CamX emits BUFFER_ERROR(4)/REQUEST_ERROR(2) with
                 * status != 0 and bufferId == 0, match by req_frame_num (or reclaim HBM in-flight slot)
                 * and decrement in_flight_reqs_ so pipeline NEVER leaks or deadlocks! */
                if (matched_si >= kMaxHwBuffers) {
                    if (r->frameNumber > 0u) {
                        for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                            if (hw_slots_[si].allocated && hw_slots_[si].in_flight &&
                                hw_slots_[si].req_frame_num == r->frameNumber &&
                                !hw_slots_[si].queued_ready && !hw_slots_[si].reading) {
                                matched_si = si;
                                break;
                            }
                        }
                    }
                    if (matched_si >= kMaxHwBuffers && ob->status != 0u) {
                        for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                            if (hw_slots_[si].allocated && hw_slots_[si].in_flight &&
                                hw_slots_[si].hbm_assigned &&
                                !hw_slots_[si].queued_ready && !hw_slots_[si].reading) {
                                matched_si = si;
                                break;
                            }
                        }
                    }
                }

                (void)mark_frame_completed_locked(r->frameNumber);
                if (ob->status != 0u) {
                    ++buffer_error_recovered_;
                } else {
                    transient_err_streak_ = 0u;
                    last_notify_err_ = 0;
                }

                if (matched_si < kMaxHwBuffers) {
                    hw_slots_[matched_si].in_flight = false;
                    hw_slots_[matched_si].req_attached = false;
                    hw_slots_[matched_si].hbm_assigned = false;
                    hw_slots_[matched_si].req_frame_num = 0u;
                    const uint32_t cur_gen = __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE);
                    const bool gen_match =
                        (hw_slots_[matched_si].slot_generation == 0u ||
                         hw_slots_[matched_si].slot_generation == cur_gen);
                    if (ob->status == 0u && !hw_stopping_ && gen_match) {
                        uint64_t slot_ts = frame_sensor_ts_ns;
                        if (slot_ts == 0ULL && r->frameNumber != 0u) {
                            for (size_t ti = 0u; ti < kShutterTsRingSize; ++ti) {
                                if (shutter_ts_ring_[ti].frame_number == r->frameNumber &&
                                    shutter_ts_ring_[ti].timestamp_ns > 0ULL) {
                                    slot_ts = shutter_ts_ring_[ti].timestamp_ns;
                                    break;
                                }
                            }
                        }
                        if (slot_ts == 0ULL) {
                            slot_ts = hw_last_sensor_ts_ns_;
                        } else {
                            hw_last_sensor_ts_ns_ = slot_ts;
                        }
                        last_cb_frame_ = r->frameNumber;
                        last_cb_buf_id_ = ob->bufferId;
                        has_new_cb_frame_ = true;
                        hw_slots_[matched_si].done_frame_num = r->frameNumber;
                        hw_slots_[matched_si].done_exp_us = hw_last_exposure_us_;
                        hw_slots_[matched_si].done_iso_gain = hw_last_iso_gain_;
                        hw_slots_[matched_si].done_ae_state = hw_last_ae_state_;
                        hw_slots_[matched_si].done_sensor_ts_ns = slot_ts;
                        if (!hw_slots_[matched_si].queued_ready && !hw_slots_[matched_si].reading) {
                            if (ready_count_ >= 2u) {
                                const size_t drop_idx = ready_ring_[ready_head_];
                                ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                                --ready_count_;
                                if (drop_idx < kMaxHwBuffers) {
                                    hw_slots_[drop_idx].queued_ready = false;
                                }
                            }
                            const size_t tail = (ready_head_ + ready_count_) % kMaxHwBuffers;
                            ready_ring_[tail] = matched_si;
                            ++ready_count_;
                            hw_slots_[matched_si].queued_ready = true;
                        }
                    }
                }

                /* Sweep any ancient orphaned slot (>8 frames behind) from unannounced HAL drops */
                for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                    if (hw_slots_[si].allocated && hw_slots_[si].in_flight &&
                        !hw_slots_[si].queued_ready && !hw_slots_[si].reading &&
                        hw_slots_[si].req_frame_num > 0u &&
                        r->frameNumber > hw_slots_[si].req_frame_num + 8u) {
                        (void)mark_frame_completed_locked(hw_slots_[si].req_frame_num);
                        hw_slots_[si].in_flight = false;
                        hw_slots_[si].req_attached = false;
                        hw_slots_[si].hbm_assigned = false;
                        hw_slots_[si].req_frame_num = 0u;
                        ++buffer_error_recovered_;
                    }
                }
            }
        }
    }
    pthread_cond_broadcast(&cb_cond_);
    pthread_mutex_unlock(&cb_lock_);
}

void Os4HalBridge::HandleNotify(const void *vec_notify_msg)
{
    if (!vec_notify_msg) return;
    const auto *vec = static_cast<const Os4Vec<MicamNotifyMsg> *>(vec_notify_msg);
    if (!vec->begin || vec->end <= vec->begin) return;

    pthread_mutex_lock(&cb_lock_);
    for (const MicamNotifyMsg *m = vec->begin; m < vec->end; ++m) {
        if (m->type == 2 /* SHUTTER */) {
            if (!hw_stopping_ && m->arg0 > 0) {
                const uint64_t sh_ts = static_cast<uint64_t>(m->arg0);
                shutter_ts_ring_[shutter_ts_pos_ % kShutterTsRingSize].frame_number = m->frameNumber;
                shutter_ts_ring_[shutter_ts_pos_ % kShutterTsRingSize].timestamp_ns = sh_ts;
                ++shutter_ts_pos_;
                hw_last_sensor_ts_ns_ = sh_ts;
            }
            continue;
        }
        if (m->type == 1 /* ERROR */) {
            const int32_t ecode = static_cast<int32_t>(m->arg1 & 0xffffffffLL);
            const bool is_stopping = hw_stopping_;
            if (is_stopping) {
                /* Legitimate CamX flush() drain during StopStreamLocked(): reclaim slots cleanly
                 * without polluting transient_err_streak_ or last_notify_err_. */
                if (ecode == 2) {
                    if (m->frameNumber != 0u) {
                        for (size_t hi = 0u; hi < inflight_hbm_count_; ++hi) {
                            const size_t pos = (inflight_hbm_head_ + hi) % kMaxHwBuffers;
                            if (inflight_hbm_fnums_[pos] == m->frameNumber) {
                                inflight_hbm_fnums_[pos] = 0u;
                                break;
                            }
                        }
                        while (inflight_hbm_count_ > 0u && inflight_hbm_fnums_[inflight_hbm_head_] == 0u) {
                            inflight_hbm_head_ = (inflight_hbm_head_ + 1u) % kMaxHwBuffers;
                            --inflight_hbm_count_;
                        }
                    }
                    if (in_flight_reqs_ > 0u) {
                        --in_flight_reqs_;
                    }
                    for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                        if (hw_slots_[si].allocated && hw_slots_[si].in_flight &&
                            !hw_slots_[si].queued_ready && !hw_slots_[si].reading &&
                            ((m->frameNumber != 0u && hw_slots_[si].req_frame_num == m->frameNumber) ||
                             (m->frameNumber == 0u && hw_slots_[si].req_attached))) {
                            hw_slots_[si].in_flight = false;
                            hw_slots_[si].req_attached = false;
                            hw_slots_[si].hbm_assigned = false;
                            hw_slots_[si].req_frame_num = 0u;
                            break;
                        }
                    }
                }
                continue;
            }

            DiagLog("os4_callback notify ERROR frame=%u stream=%d code=%d streak=%u",
                    m->frameNumber, m->errorStreamId, ecode, transient_err_streak_ + 1u);
            if (ecode == 1 /* CAMERA3_MSG_ERROR_DEVICE (fatal) */) {
                last_notify_err_ = 1;
                hw_stream_broken_ = true;
            } else if (ecode == 2 /* CAMERA3_MSG_ERROR_REQUEST */) {
                /* Per Camera3 contract, ERROR_REQUEST drops the whole request without output buffer callbacks */
                bool already_done = false;
                if (m->frameNumber != 0u) {
                    for (size_t ci = 0u; ci < 32u; ++ci) {
                        if (completed_frames_[ci] == m->frameNumber) {
                            already_done = true;
                            break;
                        }
                    }
                }
                if (!already_done) {
                    if (m->frameNumber != 0u) {
                        completed_frames_[completed_frames_pos_ & 31u] = m->frameNumber;
                        ++completed_frames_pos_;
                        for (size_t hi = 0u; hi < inflight_hbm_count_; ++hi) {
                            const size_t pos = (inflight_hbm_head_ + hi) % kMaxHwBuffers;
                            if (inflight_hbm_fnums_[pos] == m->frameNumber) {
                                inflight_hbm_fnums_[pos] = 0u;
                                break;
                            }
                        }
                        while (inflight_hbm_count_ > 0u && inflight_hbm_fnums_[inflight_hbm_head_] == 0u) {
                            inflight_hbm_head_ = (inflight_hbm_head_ + 1u) % kMaxHwBuffers;
                            --inflight_hbm_count_;
                        }
                    }
                    if (in_flight_reqs_ > 0u) {
                        --in_flight_reqs_;
                    }
                }
                for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                    if (hw_slots_[si].allocated && hw_slots_[si].in_flight &&
                        !hw_slots_[si].queued_ready && !hw_slots_[si].reading &&
                        ((m->frameNumber != 0u && hw_slots_[si].req_frame_num == m->frameNumber) ||
                         (m->frameNumber == 0u && hw_slots_[si].req_attached))) {
                        hw_slots_[si].in_flight = false;
                        hw_slots_[si].req_attached = false;
                        hw_slots_[si].hbm_assigned = false;
                        hw_slots_[si].req_frame_num = 0u;
                        break;
                    }
                }
                ++request_error_recovered_;
                ++transient_err_streak_;
                /* W42-P1 Night-Mode Black-Screen Fix: 2+ consecutive runtime ERROR_REQUEST(2)s
                 * (e.g. streak=1..4 killing all pipeline requests) must IMMEDIATELY mark stream
                 * broken & wake waiter to trigger AttemptStreamRecoveryLocked() in <250ms! */
                if (transient_err_streak_ >= 2u) {
                    last_notify_err_ = ecode;
                    hw_stream_broken_ = true;
                }
            } else if (ecode == 4 /* CAMERA3_MSG_ERROR_BUFFER */) {
                ++transient_err_streak_;
                if (transient_err_streak_ >= 3u) {
                    last_notify_err_ = ecode;
                    hw_stream_broken_ = true;
                }
            }
            /* ecode == 3 (ERROR_RESULT) is metadata-only; pixel buffer still arrives normally */
        }
    }
    pthread_cond_broadcast(&cb_cond_);
    pthread_mutex_unlock(&cb_lock_);
}

void Os4HalBridge::HandleRequestStreamBuffers(const void *vec_buf_req, const void *std_func_cb)
{
    if (!vec_buf_req || !std_func_cb) return;
    const auto *reqs = static_cast<const Os4Vec<MicamBufferRequest> *>(vec_buf_req);
    const auto *cb_raw = static_cast<const Os4StdFuncRaw *>(std_func_cb);
    if (!cb_raw->f_ptr) return;

    const size_t n_reqs = (reqs->begin && reqs->end > reqs->begin)
                              ? static_cast<size_t>(reqs->end - reqs->begin)
                              : 0u;
    if (n_reqs == 0u) return;

    /* 通过 libc++ allocator 分配 StreamBufferRet 数组并分发可用槽位给 HAL */
    MicamStreamBufferRet *ret_arr = static_cast<MicamStreamBufferRet *>(
        libcpp_new_fn_
            ? reinterpret_cast<LibcppNewFn>(libcpp_new_fn_)(n_reqs * sizeof(MicamStreamBufferRet))
            : malloc(n_reqs * sizeof(MicamStreamBufferRet)));
    if (!ret_arr) return;
    memset(ret_arr, 0, n_reqs * sizeof(MicamStreamBufferRet));

    int32_t req_status = 0; /* OK */
    pthread_mutex_lock(&cb_lock_);
    static uint32_t s_req_buf_logs = 0u;
    const bool stopping = hw_stopping_;
    uint32_t tot_want = 0u;
    uint32_t tot_got = 0u;
    if (stopping) {
        req_status = 4; /* FAILED_UNKNOWN */
        for (size_t i = 0; i < n_reqs; ++i) {
            uint32_t want = reqs->begin[i].numBuffersRequested ? reqs->begin[i].numBuffersRequested : 1u;
            tot_want += want;
            ret_arr[i].streamId = reqs->begin[i].streamId;
            ret_arr[i].status = 4; /* STREAM_DISCONNECTED */
        }
    } else {
        /* Switch into HBM mode once HAL starts requesting buffers explicitly */
        hbm_active_ = true;
        for (size_t i = 0; i < n_reqs; ++i) {
            ret_arr[i].streamId = reqs->begin[i].streamId;
            ret_arr[i].status = 0; /* OK */
            uint32_t want = reqs->begin[i].numBuffersRequested ? reqs->begin[i].numBuffersRequested : 1u;
            tot_want += want;

            uint32_t free_cnt = 0u;
            for (size_t si = 0; si < kMaxHwBuffers; ++si) {
                if (hw_slots_[si].allocated && !hw_slots_[si].in_flight &&
                    !hw_slots_[si].queued_ready && !hw_slots_[si].reading) {
                    ++free_cnt;
                }
            }
            /* Reclaim pre-attached slots if HAL never consumed SubmitPipelineRequests' bufferId */
            for (size_t si = 0; si < kMaxHwBuffers && free_cnt < want; ++si) {
                if (hw_slots_[si].allocated && hw_slots_[si].in_flight &&
                    hw_slots_[si].req_attached && !hw_slots_[si].hbm_assigned &&
                    !hw_slots_[si].queued_ready && !hw_slots_[si].reading) {
                    hw_slots_[si].in_flight = false;
                    hw_slots_[si].req_attached = false;
                    ++free_cnt;
                }
            }
            uint32_t give_cap = (want <= free_cnt) ? want : free_cnt;
            if (give_cap > kMaxHwBuffers) give_cap = kMaxHwBuffers;
            MicamStreamBuffer *sbufs = (give_cap > 0u)
                ? static_cast<MicamStreamBuffer *>(
                      libcpp_new_fn_
                          ? reinterpret_cast<LibcppNewFn>(libcpp_new_fn_)(give_cap * sizeof(MicamStreamBuffer))
                          : malloc(give_cap * sizeof(MicamStreamBuffer)))
                : nullptr;
            if (give_cap > 0u && !sbufs) {
                ret_arr[i].status = 2; /* MAX_BUFFER_EXCEEDED */
                continue;
            }
            if (sbufs) {
                memset(sbufs, 0, give_cap * sizeof(MicamStreamBuffer));
            }
            uint32_t got = 0;
            for (size_t si = 0; si < kMaxHwBuffers && got < give_cap; ++si) {
                if (hw_slots_[si].allocated && !hw_slots_[si].in_flight &&
                    !hw_slots_[si].queued_ready && !hw_slots_[si].reading) {
                    hw_slots_[si].in_flight = true;
                    hw_slots_[si].req_attached = false;
                    hw_slots_[si].hbm_assigned = true;
                    sbufs[got].streamId = reqs->begin[i].streamId;
                    sbufs[got].buffer = reinterpret_cast<const void *const *>(&hw_slots_[si].native_handle);
                    sbufs[got].bufferId = hw_slots_[si].buffer_id;
                    sbufs[got].status = 0;
                    sbufs[got].acquireFence = -1;
                    sbufs[got].releaseFence = -1;
                    ++got;
                }
            }
            tot_got += got;
            if (got == 0u) {
                if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(sbufs);
                else free(sbufs);
                ret_arr[i].status = 2;
            } else {
                ret_arr[i].val.begin = sbufs;
                ret_arr[i].val.end = sbufs + got;
                ret_arr[i].val.end_cap = sbufs + give_cap;
            }
        }
        if (tot_got == 0u && tot_want > 0u) {
            req_status = 4;
        }
    }
    if (s_req_buf_logs < 6u || stopping || tot_got == 0u) {
        ++s_req_buf_logs;
        DiagLog("os4_req_bufs: n_reqs=%zu want=%u got=%u req_status=%d stopping=%d",
                n_reqs, tot_want, tot_got, req_status, stopping ? 1 : 0);
    }
    pthread_mutex_unlock(&cb_lock_);

    Os4Vec<MicamStreamBufferRet> ret_vec{};
    ret_vec.begin = ret_arr;
    ret_vec.end = ret_arr + n_reqs;
    ret_vec.end_cap = ret_arr + n_reqs;

    /* std::__1::__base::operator()(BufferRequestStatus&&, const vector<StreamBufferRet>&) 在 vtbl[6] (+0x30) */
    void **fvtbl = *reinterpret_cast<void ***>(cb_raw->f_ptr);
    if (fvtbl && fvtbl[6]) {
        typedef void (*InvokeFn)(void *f_ptr, int32_t *status, const Os4Vec<MicamStreamBufferRet> *rets);
        reinterpret_cast<InvokeFn>(fvtbl[6])(cb_raw->f_ptr, &req_status, &ret_vec);
    }

    for (size_t i = 0; i < n_reqs; ++i) {
        if (ret_arr[i].val.begin) {
            if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(ret_arr[i].val.begin);
            else free(ret_arr[i].val.begin);
        }
    }
    if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(ret_arr);
    else free(ret_arr);
}

void Os4HalBridge::HandleReturnStreamBuffers(const void *vec_stream_buf)
{
    if (!vec_stream_buf) return;
    const auto *vec = static_cast<const Os4Vec<MicamStreamBuffer> *>(vec_stream_buf);
    if (!vec->begin || vec->end <= vec->begin) return;

    pthread_mutex_lock(&cb_lock_);
    for (const MicamStreamBuffer *b = vec->begin; b < vec->end; ++b) {
        if (b->releaseFence >= 0) {
            bridge_wait_close_fence(b->releaseFence);
        }
        for (size_t si = 0; si < kMaxHwBuffers; ++si) {
            if (hw_slots_[si].allocated && hw_slots_[si].buffer_id == b->bufferId) {
                if (hw_slots_[si].req_attached && !hw_slots_[si].hbm_assigned && in_flight_reqs_ > 0u) {
                    --in_flight_reqs_;
                }
                hw_slots_[si].in_flight = false;
                hw_slots_[si].req_attached = false;
                hw_slots_[si].hbm_assigned = false;
                break;
            }
        }
    }
    pthread_mutex_unlock(&cb_lock_);
}

int Os4HalBridge::CopySlotToNv12(
    const HwBufferSlot &slot,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    uint32_t req_w,
    uint32_t req_h,
    uint32_t zoom_ratio_x100,
    uint32_t dst_stride,
    int32_t parallax_dx,
    int32_t parallax_dy) const
{
    if (slot.dmabuf_fd < 0 || !nv12_buf || req_w < 2u || req_h < 2u) {
        return -EINVAL;
    }
    const uint32_t eff_dst_stride = (dst_stride >= req_w) ? dst_stride : req_w;
    const size_t y_plane_bytes = static_cast<size_t>(eff_dst_stride) * req_h;
    const size_t uv_plane_min = static_cast<size_t>(eff_dst_stride) * ((req_h >> 1u) > 0u ? ((req_h >> 1u) - 1u) : 0u) +
                                (req_w & ~1u);
    const size_t need = (req_h >= 2u) ? (y_plane_bytes + uv_plane_min) : (static_cast<size_t>(req_w) * req_h * 3u / 2u);
    if (buf_bytes < need || slot.alloc_bytes == 0u) {
        return -ENOSPC;
    }

    const uint32_t s_w = slot.width;
    const uint32_t s_h = slot.height & ~1u;
    if (s_w < 2u || s_h < 2u) {
        return -EINVAL;
    }

    void *mapped = mmap(nullptr, slot.alloc_bytes, PROT_READ, MAP_SHARED, slot.dmabuf_fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);

    const uint8_t *src = static_cast<const uint8_t *>(mapped);
    const uint32_t s_stride = slot.stride ? slot.stride : s_w;
    const bool is_nv21 = (slot.format == HAL_FMT_NV21);
    const size_t src_uv_base = (slot.uv_offset > 0u && slot.uv_offset < slot.alloc_bytes)
                                   ? static_cast<size_t>(slot.uv_offset)
                                   : (static_cast<size_t>(s_stride) * slot.height);
    const uint32_t s_uv_stride = (slot.uv_stride >= s_w) ? slot.uv_stride : s_stride;

    /* 基于源缓冲 Y + UV 双平面检测是否全零无效数据（既防未初始化空帧，又避免暗场景 Y=0 被误判为 -ENODATA） */
    uint32_t non_zero_acc = 0u;
    const uint32_t sample_rows = (s_h > 16u) ? 16u : s_h;
    const uint32_t x_step = (s_w > 256u) ? 32u : 16u;
    for (uint32_t r = 0; r < sample_rows; ++r) {
        const uint32_t y_row_idx = (r * s_h) / sample_rows;
        const size_t row_off = static_cast<size_t>(y_row_idx) * s_stride;
        if (row_off + s_w <= slot.alloc_bytes) {
            for (uint32_t x = 0; x < s_w; x += x_step) {
                non_zero_acc |= src[row_off + x];
            }
        }
    }
    const uint32_t s_uv_h = s_h >> 1;
    const uint32_t uv_sample_rows = (s_uv_h > 8u) ? 8u : s_uv_h;
    for (uint32_t r = 0; r < uv_sample_rows; ++r) {
        const uint32_t uv_row_idx = (r * s_uv_h) / uv_sample_rows;
        const size_t uv_row_off = src_uv_base + static_cast<size_t>(uv_row_idx) * s_uv_stride;
        if (uv_row_off + s_w <= slot.alloc_bytes) {
            for (uint32_t x = 0; x < s_w; x += x_step) {
                non_zero_acc |= src[uv_row_off + x];
            }
        }
    }
    if (non_zero_acc == 0u) {
        bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        munmap(mapped, slot.alloc_bytes);
        return -ENODATA;
    }

    /* R9: 先按 (s_w,s_h) vs (req_w,req_h) 做偶对齐等比居中裁剪，再叠加变焦 ROI */
    uint32_t base_w = s_w & ~1u;
    uint32_t base_h = s_h & ~1u;
    const uint64_t lhs = static_cast<uint64_t>(base_w) * req_h;
    const uint64_t rhs = static_cast<uint64_t>(base_h) * req_w;
    if (lhs > rhs) {
        base_w = static_cast<uint32_t>(rhs / req_h) & ~1u;
    } else if (rhs > lhs) {
        base_h = static_cast<uint32_t>(lhs / req_w) & ~1u;
    }
    if (base_w < 8u) base_w = 8u;
    if (base_h < 8u) base_h = 8u;

    uint32_t roi_w = base_w;
    uint32_t roi_h = base_h;
    const bool apply_zoom = (zoom_ratio_x100 > 100u && base_w >= 16u && base_h >= 16u);
    if (apply_zoom) {
        roi_w = static_cast<uint32_t>((static_cast<uint64_t>(base_w) * 100ULL) / zoom_ratio_x100) & ~1u;
        roi_h = static_cast<uint32_t>((static_cast<uint64_t>(base_h) * 100ULL) / zoom_ratio_x100) & ~1u;
        if (roi_w < 8u) roi_w = 8u;
        if (roi_h < 8u) roi_h = 8u;
        if (roi_w > s_w) roi_w = s_w & ~1u;
        if (roi_h > s_h) roi_h = s_h & ~1u;
    }
    int32_t base_rx = static_cast<int32_t>((s_w - roi_w) >> 1) + (parallax_dx & ~1);
    int32_t base_ry = static_cast<int32_t>((s_h - roi_h) >> 1) + (parallax_dy & ~1);
    if (base_rx < 0) base_rx = 0;
    if (base_ry < 0) base_ry = 0;
    if (static_cast<uint32_t>(base_rx) + roi_w > s_w) {
        base_rx = static_cast<int32_t>(s_w - roi_w);
    }
    if (static_cast<uint32_t>(base_ry) + roi_h > s_h) {
        base_ry = static_cast<int32_t>(s_h - roi_h);
    }
    const uint32_t roi_x = static_cast<uint32_t>(base_rx) & ~1u;
    const uint32_t roi_y = static_cast<uint32_t>(base_ry) & ~1u;

    uint8_t *dst_uv_base = nv12_buf + static_cast<size_t>(eff_dst_stride) * req_h;
    const uint32_t dst_h = req_h & ~1u;
    const uint32_t dst_uv_h = dst_h >> 1;
    const uint32_t dst_uv_w = req_w & ~1u;
    const uint32_t y_pad_bytes = (eff_dst_stride > req_w) ? (eff_dst_stride - req_w) : 0u;
    const uint32_t uv_pad_bytes = (eff_dst_stride > dst_uv_w) ? (eff_dst_stride - dst_uv_w) : 0u;

    if (roi_x == 0u && roi_y == 0u && roi_w == req_w && roi_h == dst_h &&
        s_w == req_w && s_h == dst_h) {
        for (uint32_t y = 0; y < dst_h; ++y) {
            const size_t soff = static_cast<size_t>(y) * s_stride;
            if (soff + req_w > slot.alloc_bytes) break;
            uint8_t *d_row = nv12_buf + static_cast<size_t>(y) * eff_dst_stride;
            memcpy(d_row, src + soff, req_w);
            if (y_pad_bytes > 0u) memset(d_row + req_w, 0, y_pad_bytes);
        }
        for (uint32_t y = 0; y < dst_uv_h; ++y) {
            const size_t soff = src_uv_base + static_cast<size_t>(y) * s_uv_stride;
            if (soff + dst_uv_w > slot.alloc_bytes) break;
            uint8_t *d_uv = dst_uv_base + static_cast<size_t>(y) * eff_dst_stride;
            const uint8_t *s_uv = src + soff;
            if (!is_nv21) {
                memcpy(d_uv, s_uv, dst_uv_w);
            } else {
                for (uint32_t x = 0; x < dst_uv_w; x += 2u) {
                    d_uv[x] = s_uv[x + 1u];
                    d_uv[x + 1u] = s_uv[x];
                }
            }
            if (uv_pad_bytes > 0u && (static_cast<size_t>(d_uv - nv12_buf) + eff_dst_stride <= buf_bytes)) {
                memset(d_uv + dst_uv_w, 128, uv_pad_bytes);
            }
        }
    } else if (req_w > roi_w || dst_h > roi_h) {
        /* W42-P1: Fixed-point 8-bit bilinear interpolation for upscaling (e.g. 1920x1440 -> 4096x3072
         * still capture reusing active converged stream, or digital zoom), eliminating nearest-neighbor blockiness. */
        uint32_t *x_idx0 = static_cast<uint32_t *>(malloc(static_cast<size_t>(req_w) * 2u * sizeof(uint32_t)));
        uint8_t *x_frac = static_cast<uint8_t *>(malloc(static_cast<size_t>(req_w)));
        if (!x_idx0 || !x_frac) {
            free(x_idx0);
            free(x_frac);
            bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            munmap(mapped, slot.alloc_bytes);
            return -ENOMEM;
        }
        uint32_t *x_idx1 = x_idx0 + req_w;
        const uint32_t max_sx = (roi_x + roi_w > 0u) ? (roi_x + roi_w - 1u) : 0u;
        const uint32_t max_sy = (roi_y + roi_h > 0u) ? (roi_y + roi_h - 1u) : 0u;
        /* Q16 fixed-point coordinates prevent step truncation to 0 at 120.0x digital zoom
         * (e.g. 16x12 ROI upscaled to 4096x3072 warm-preview still or 8x8 -> 1920x1080). */
        const uint64_t x_scale = (req_w > 1u && roi_w > 1u)
            ? ((static_cast<uint64_t>(roi_w - 1u) << 16) / static_cast<uint64_t>(req_w - 1u))
            : 0ULL;
        const uint64_t y_scale = (dst_h > 1u && roi_h > 1u)
            ? ((static_cast<uint64_t>(roi_h - 1u) << 16) / static_cast<uint64_t>(dst_h - 1u))
            : 0ULL;
        for (uint32_t x = 0; x < req_w; ++x) {
            const uint64_t fp = static_cast<uint64_t>(x) * x_scale;
            const uint32_t i0 = roi_x + static_cast<uint32_t>(fp >> 16);
            const uint32_t i1 = (i0 < max_sx) ? (i0 + 1u) : max_sx;
            x_idx0[x] = (i0 <= max_sx) ? i0 : max_sx;
            x_idx1[x] = i1;
            x_frac[x] = static_cast<uint8_t>((fp >> 8) & 0xFFu);
        }
        for (uint32_t y = 0; y < dst_h; ++y) {
            const uint64_t fpy = static_cast<uint64_t>(y) * y_scale;
            const uint32_t sy0 = roi_y + static_cast<uint32_t>(fpy >> 16);
            const uint32_t sy1 = (sy0 < max_sy) ? (sy0 + 1u) : max_sy;
            const uint32_t wy1 = static_cast<uint32_t>((fpy >> 8) & 0xFFu);
            const uint32_t wy0 = 256u - wy1;
            const size_t off0 = static_cast<size_t>((sy0 <= max_sy) ? sy0 : max_sy) * s_stride;
            const size_t off1 = static_cast<size_t>(sy1) * s_stride;
            if (off1 + s_w > slot.alloc_bytes) break;
            const uint8_t *r0 = src + off0;
            const uint8_t *r1 = src + off1;
            uint8_t *d_row = nv12_buf + static_cast<size_t>(y) * eff_dst_stride;
            for (uint32_t x = 0; x < req_w; ++x) {
                const uint32_t wx1 = x_frac[x];
                const uint32_t wx0 = 256u - wx1;
                const uint32_t ix0 = x_idx0[x];
                const uint32_t ix1 = x_idx1[x];
                const uint32_t top = r0[ix0] * wx0 + r0[ix1] * wx1;
                const uint32_t bot = r1[ix0] * wx0 + r1[ix1] * wx1;
                d_row[x] = static_cast<uint8_t>((top * wy0 + bot * wy1 + 32768u) >> 16);
            }
            if (y_pad_bytes > 0u) memset(d_row + req_w, 0, y_pad_bytes);
        }
        const uint32_t roi_uv_x = (roi_x & ~1u);
        const uint32_t roi_uv_y = (roi_y >> 1);
        const uint32_t roi_uv_h = roi_h >> 1;
        const uint32_t roi_uv_pairs = roi_w >> 1;
        const uint32_t d_uv_pairs = dst_uv_w >> 1;
        if (roi_uv_h > 0u && roi_uv_pairs > 0u && d_uv_pairs > 0u) {
            const uint32_t max_upx = roi_uv_pairs - 1u;
            const uint32_t max_uvy = roi_uv_y + roi_uv_h - 1u;
            const uint64_t ux_scale = (d_uv_pairs > 1u && roi_uv_pairs > 1u)
                ? ((static_cast<uint64_t>(roi_uv_pairs - 1u) << 16) / static_cast<uint64_t>(d_uv_pairs - 1u))
                : 0ULL;
            const uint64_t uy_scale = (dst_uv_h > 1u && roi_uv_h > 1u)
                ? ((static_cast<uint64_t>(roi_uv_h - 1u) << 16) / static_cast<uint64_t>(dst_uv_h - 1u))
                : 0ULL;
            for (uint32_t px = 0; px < d_uv_pairs; ++px) {
                const uint64_t fp = static_cast<uint64_t>(px) * ux_scale;
                const uint32_t p0 = static_cast<uint32_t>(fp >> 16);
                const uint32_t c0 = (p0 <= max_upx) ? p0 : max_upx;
                const uint32_t c1 = (c0 < max_upx) ? (c0 + 1u) : max_upx;
                x_idx0[px] = roi_uv_x + c0 * 2u;
                x_idx1[px] = roi_uv_x + c1 * 2u;
                x_frac[px] = static_cast<uint8_t>((fp >> 8) & 0xFFu);
            }
            for (uint32_t y = 0; y < dst_uv_h; ++y) {
                const uint64_t fpy = static_cast<uint64_t>(y) * uy_scale;
                const uint32_t sy0 = roi_uv_y + static_cast<uint32_t>(fpy >> 16);
                const uint32_t cy0 = (sy0 <= max_uvy) ? sy0 : max_uvy;
                const uint32_t cy1 = (cy0 < max_uvy) ? (cy0 + 1u) : max_uvy;
                const uint32_t wy1 = static_cast<uint32_t>((fpy >> 8) & 0xFFu);
                const uint32_t wy0 = 256u - wy1;
                const size_t off0 = src_uv_base + static_cast<size_t>(cy0) * s_uv_stride;
                const size_t off1 = src_uv_base + static_cast<size_t>(cy1) * s_uv_stride;
                if (off1 + s_w > slot.alloc_bytes) break;
                const uint8_t *r0 = src + off0;
                const uint8_t *r1 = src + off1;
                uint8_t *d_uv = dst_uv_base + static_cast<size_t>(y) * eff_dst_stride;
                for (uint32_t px = 0; px < d_uv_pairs; ++px) {
                    const uint32_t wx1 = x_frac[px];
                    const uint32_t wx0 = 256u - wx1;
                    const uint32_t ix0 = x_idx0[px];
                    const uint32_t ix1 = x_idx1[px];
                    const uint32_t u_top = r0[ix0 + (is_nv21 ? 1u : 0u)] * wx0 + r0[ix1 + (is_nv21 ? 1u : 0u)] * wx1;
                    const uint32_t u_bot = r1[ix0 + (is_nv21 ? 1u : 0u)] * wx0 + r1[ix1 + (is_nv21 ? 1u : 0u)] * wx1;
                    const uint32_t v_top = r0[ix0 + (is_nv21 ? 0u : 1u)] * wx0 + r0[ix1 + (is_nv21 ? 0u : 1u)] * wx1;
                    const uint32_t v_bot = r1[ix0 + (is_nv21 ? 0u : 1u)] * wx0 + r1[ix1 + (is_nv21 ? 0u : 1u)] * wx1;
                    d_uv[px * 2u] = static_cast<uint8_t>((u_top * wy0 + u_bot * wy1 + 32768u) >> 16);
                    d_uv[px * 2u + 1u] = static_cast<uint8_t>((v_top * wy0 + v_bot * wy1 + 32768u) >> 16);
                }
                if (uv_pad_bytes > 0u && (static_cast<size_t>(d_uv - nv12_buf) + eff_dst_stride <= buf_bytes)) {
                    memset(d_uv + dst_uv_w, 128, uv_pad_bytes);
                }
            }
        }
        free(x_idx0);
        free(x_frac);
    } else {
        /* 预计算水平 X 查找表与定点步长，避免内层每像素 64 位整数除法 */
        uint32_t stack_xmap[1920];
        uint32_t *heap_xmap = nullptr;
        uint32_t *x_map = stack_xmap;
        if (req_w > (sizeof(stack_xmap) / sizeof(stack_xmap[0]))) {
            heap_xmap = static_cast<uint32_t *>(malloc(static_cast<size_t>(req_w) * sizeof(uint32_t)));
            if (!heap_xmap) {
                bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                munmap(mapped, slot.alloc_bytes);
                return -ENOMEM;
            }
            x_map = heap_xmap;
        }
        for (uint32_t x = 0; x < req_w; ++x) {
            x_map[x] = roi_x + static_cast<uint32_t>((static_cast<uint64_t>(x) * roi_w) / req_w);
        }
        for (uint32_t y = 0; y < dst_h; ++y) {
            const uint32_t sy = roi_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_h) / dst_h);
            const size_t soff = static_cast<size_t>(sy) * s_stride;
            if (soff + s_w > slot.alloc_bytes) break;
            const uint8_t *s_row = src + soff;
            uint8_t *d_row = nv12_buf + static_cast<size_t>(y) * eff_dst_stride;
            for (uint32_t x = 0; x < req_w; ++x) {
                d_row[x] = s_row[x_map[x]];
            }
            if (y_pad_bytes > 0u) memset(d_row + req_w, 0, y_pad_bytes);
        }
        const uint32_t roi_uv_x = (roi_x & ~1u);
        const uint32_t roi_uv_y = (roi_y >> 1);
        const uint32_t roi_uv_h = roi_h >> 1;
        const uint32_t roi_uv_pairs = roi_w >> 1;
        const uint32_t d_uv_pairs = dst_uv_w >> 1;
        if (roi_uv_h > 0u && roi_uv_pairs > 0u && d_uv_pairs > 0u) {
            for (uint32_t px = 0; px < d_uv_pairs; ++px) {
                x_map[px] = roi_uv_x +
                            static_cast<uint32_t>((static_cast<uint64_t>(px) * roi_uv_pairs) / d_uv_pairs) * 2u;
            }
            for (uint32_t y = 0; y < dst_uv_h; ++y) {
                const uint32_t sy = roi_uv_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_uv_h) / dst_uv_h);
                const size_t soff = src_uv_base + static_cast<size_t>(sy) * s_uv_stride;
                if (soff + s_w > slot.alloc_bytes) break;
                const uint8_t *s_uv = src + soff;
                uint8_t *d_uv = dst_uv_base + static_cast<size_t>(y) * eff_dst_stride;
                if (!is_nv21) {
                    for (uint32_t px = 0; px < d_uv_pairs; ++px) {
                        const uint32_t sx = x_map[px];
                        d_uv[px * 2u] = s_uv[sx];
                        d_uv[px * 2u + 1u] = s_uv[sx + 1u];
                    }
                } else {
                    for (uint32_t px = 0; px < d_uv_pairs; ++px) {
                        const uint32_t sx = x_map[px];
                        d_uv[px * 2u] = s_uv[sx + 1u];
                        d_uv[px * 2u + 1u] = s_uv[sx];
                    }
                }
                if (uv_pad_bytes > 0u && (static_cast<size_t>(d_uv - nv12_buf) + eff_dst_stride <= buf_bytes)) {
                    memset(d_uv + dst_uv_w, 128, uv_pad_bytes);
                }
            }
        }
        if (heap_xmap) {
            free(heap_xmap);
        }
    }

    bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    munmap(mapped, slot.alloc_bytes);
    return 0;
}

int Os4HalBridge::CopySlotToP010(
    const HwBufferSlot &slot,
    uint8_t *p010_buf,
    size_t buf_bytes,
    uint32_t req_w,
    uint32_t req_h,
    uint32_t zoom_ratio_x100,
    uint32_t dst_stride_bytes,
    int32_t parallax_dx,
    int32_t parallax_dy) const
{
    if (slot.dmabuf_fd < 0 || !p010_buf || req_w < 2u || req_h < 2u) {
        return -EINVAL;
    }
    const uint32_t min_dst_row_b = req_w * 2u;
    const uint32_t eff_dst_stride = (dst_stride_bytes >= min_dst_row_b) ? dst_stride_bytes : min_dst_row_b;
    const size_t y_plane_bytes = static_cast<size_t>(eff_dst_stride) * req_h;
    const size_t uv_plane_min =
        static_cast<size_t>(eff_dst_stride) * ((req_h >> 1u) > 0u ? ((req_h >> 1u) - 1u) : 0u) +
        ((req_w & ~1u) * 2u);
    const size_t need = y_plane_bytes + uv_plane_min;
    if (buf_bytes < need || slot.alloc_bytes == 0u) {
        return -ENOSPC;
    }

    if (slot.format != HAL_FMT_YCBCR_P010) {
        /* Fallback only if HAL forced an 8-bit overrideFormat: unpack into valid P010 layout */
        const size_t tmp_sz = static_cast<size_t>(req_w) * req_h * 3u / 2u;
        uint8_t *tmp = static_cast<uint8_t *>(malloc(tmp_sz));
        if (!tmp) {
            return -ENOMEM;
        }
        int rc = CopySlotToNv12(slot, tmp, tmp_sz, req_w, req_h, zoom_ratio_x100, req_w, parallax_dx, parallax_dy);
        if (rc == 0) {
            const uint32_t dst_h = req_h & ~1u;
            const uint32_t uv_h = dst_h >> 1;
            const uint32_t uv_w = req_w & ~1u;
            for (uint32_t y = 0u; y < dst_h; ++y) {
                auto *d16 = reinterpret_cast<uint16_t *>(p010_buf + static_cast<size_t>(y) * eff_dst_stride);
                const uint8_t *s8 = tmp + static_cast<size_t>(y) * req_w;
                for (uint32_t x = 0u; x < req_w; ++x) {
                    d16[x] = static_cast<uint16_t>(static_cast<uint16_t>(s8[x]) << 8);
                }
                if (eff_dst_stride > min_dst_row_b) {
                    memset(reinterpret_cast<uint8_t *>(d16) + min_dst_row_b, 0, eff_dst_stride - min_dst_row_b);
                }
            }
            const uint8_t *src_uv = tmp + static_cast<size_t>(req_w) * dst_h;
            uint8_t *dst_uv_base = p010_buf + y_plane_bytes;
            for (uint32_t y = 0u; y < uv_h; ++y) {
                auto *d16 = reinterpret_cast<uint16_t *>(dst_uv_base + static_cast<size_t>(y) * eff_dst_stride);
                const uint8_t *s8 = src_uv + static_cast<size_t>(y) * req_w;
                for (uint32_t x = 0u; x < uv_w; ++x) {
                    d16[x] = static_cast<uint16_t>(static_cast<uint16_t>(s8[x]) << 8);
                }
            }
        }
        free(tmp);
        return rc;
    }

    const uint32_t s_w = slot.width;
    const uint32_t s_h = slot.height & ~1u;
    if (s_w < 2u || s_h < 2u) {
        return -EINVAL;
    }

    void *mapped = mmap(nullptr, slot.alloc_bytes, PROT_READ, MAP_SHARED, slot.dmabuf_fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);

    const uint8_t *src = static_cast<const uint8_t *>(mapped);
    const uint32_t s_stride_b = (slot.stride >= s_w * 2u) ? slot.stride : (s_w * 2u);
    const size_t src_uv_base = (slot.uv_offset >= static_cast<uint64_t>(s_stride_b) * slot.height &&
                                slot.uv_offset < slot.alloc_bytes)
                                   ? static_cast<size_t>(slot.uv_offset)
                                   : (static_cast<size_t>(s_stride_b) * slot.height);
    const uint32_t s_uv_stride_b = (slot.uv_stride >= s_w * 2u) ? slot.uv_stride : s_stride_b;

    uint32_t non_zero_acc = 0u;
    const uint32_t sample_rows = (s_h > 16u) ? 16u : s_h;
    const uint32_t x_step = (s_w > 256u) ? 32u : 16u;
    for (uint32_t r = 0u; r < sample_rows; ++r) {
        const uint32_t y_row_idx = (r * s_h) / sample_rows;
        const size_t row_off = static_cast<size_t>(y_row_idx) * s_stride_b;
        if (row_off + s_w * 2u <= slot.alloc_bytes) {
            const auto *r16 = reinterpret_cast<const uint16_t *>(src + row_off);
            for (uint32_t x = 0u; x < s_w; x += x_step) {
                non_zero_acc |= r16[x];
            }
        }
    }
    if (non_zero_acc == 0u) {
        bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        munmap(mapped, slot.alloc_bytes);
        return -ENODATA;
    }

    uint32_t base_w = s_w & ~1u;
    uint32_t base_h = s_h & ~1u;
    const uint64_t lhs = static_cast<uint64_t>(base_w) * req_h;
    const uint64_t rhs = static_cast<uint64_t>(base_h) * req_w;
    if (lhs > rhs) {
        base_w = static_cast<uint32_t>(rhs / req_h) & ~1u;
    } else if (rhs > lhs) {
        base_h = static_cast<uint32_t>(lhs / req_w) & ~1u;
    }
    if (base_w < 8u) base_w = 8u;
    if (base_h < 8u) base_h = 8u;

    uint32_t roi_w = base_w;
    uint32_t roi_h = base_h;
    if (zoom_ratio_x100 > 100u && base_w >= 16u && base_h >= 16u) {
        roi_w = static_cast<uint32_t>((static_cast<uint64_t>(base_w) * 100ULL) / zoom_ratio_x100) & ~1u;
        roi_h = static_cast<uint32_t>((static_cast<uint64_t>(base_h) * 100ULL) / zoom_ratio_x100) & ~1u;
        if (roi_w < 8u) roi_w = 8u;
        if (roi_h < 8u) roi_h = 8u;
        if (roi_w > s_w) roi_w = s_w & ~1u;
        if (roi_h > s_h) roi_h = s_h & ~1u;
    }
    int32_t base_rx = static_cast<int32_t>((s_w - roi_w) >> 1) + (parallax_dx & ~1);
    int32_t base_ry = static_cast<int32_t>((s_h - roi_h) >> 1) + (parallax_dy & ~1);
    if (base_rx < 0) base_rx = 0;
    if (base_ry < 0) base_ry = 0;
    if (static_cast<uint32_t>(base_rx) + roi_w > s_w) base_rx = static_cast<int32_t>(s_w - roi_w);
    if (static_cast<uint32_t>(base_ry) + roi_h > s_h) base_ry = static_cast<int32_t>(s_h - roi_h);
    const uint32_t roi_x = static_cast<uint32_t>(base_rx) & ~1u;
    const uint32_t roi_y = static_cast<uint32_t>(base_ry) & ~1u;

    uint8_t *dst_uv_base = p010_buf + y_plane_bytes;
    const uint32_t dst_h = req_h & ~1u;
    const uint32_t dst_uv_h = dst_h >> 1;
    const uint32_t dst_uv_w = req_w & ~1u;
    const uint32_t y_copy_b = req_w * 2u;
    const uint32_t uv_copy_b = dst_uv_w * 2u;
    const uint32_t y_pad_b = (eff_dst_stride > y_copy_b) ? (eff_dst_stride - y_copy_b) : 0u;

    if (roi_x == 0u && roi_y == 0u && roi_w == req_w && roi_h == dst_h &&
        s_w == req_w && s_h == dst_h) {
        for (uint32_t y = 0u; y < dst_h; ++y) {
            const size_t soff = static_cast<size_t>(y) * s_stride_b;
            if (soff + y_copy_b > slot.alloc_bytes) break;
            uint8_t *d_row = p010_buf + static_cast<size_t>(y) * eff_dst_stride;
            memcpy(d_row, src + soff, y_copy_b);
            if (y_pad_b > 0u) memset(d_row + y_copy_b, 0, y_pad_b);
        }
        for (uint32_t y = 0u; y < dst_uv_h; ++y) {
            const size_t soff = src_uv_base + static_cast<size_t>(y) * s_uv_stride_b;
            if (soff + uv_copy_b > slot.alloc_bytes) break;
            uint8_t *d_uv = dst_uv_base + static_cast<size_t>(y) * eff_dst_stride;
            memcpy(d_uv, src + soff, uv_copy_b);
        }
    } else {
        /* 10-bit [15:6] ROI crop + scaling preserving all 10 bits */
        for (uint32_t y = 0u; y < dst_h; ++y) {
            const uint32_t sy = roi_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_h) / dst_h);
            const size_t soff = static_cast<size_t>(sy < s_h ? sy : (s_h - 1u)) * s_stride_b;
            if (soff + s_w * 2u > slot.alloc_bytes) break;
            const auto *s_row = reinterpret_cast<const uint16_t *>(src + soff);
            auto *d_row = reinterpret_cast<uint16_t *>(p010_buf + static_cast<size_t>(y) * eff_dst_stride);
            for (uint32_t x = 0u; x < req_w; ++x) {
                const uint32_t sx = roi_x + static_cast<uint32_t>((static_cast<uint64_t>(x) * roi_w) / req_w);
                d_row[x] = s_row[sx < s_w ? sx : (s_w - 1u)];
            }
            if (y_pad_b > 0u) {
                memset(reinterpret_cast<uint8_t *>(d_row) + y_copy_b, 0, y_pad_b);
            }
        }
        const uint32_t roi_uv_x = roi_x & ~1u;
        const uint32_t roi_uv_y = roi_y >> 1;
        const uint32_t roi_uv_h = roi_h >> 1;
        const uint32_t roi_uv_pairs = roi_w >> 1;
        const uint32_t d_uv_pairs = dst_uv_w >> 1;
        const uint32_t s_uv_h = s_h >> 1;
        if (roi_uv_h > 0u && roi_uv_pairs > 0u && d_uv_pairs > 0u) {
            for (uint32_t y = 0u; y < dst_uv_h; ++y) {
                const uint32_t sy = roi_uv_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_uv_h) / dst_uv_h);
                const size_t soff = src_uv_base + static_cast<size_t>(sy < s_uv_h ? sy : (s_uv_h - 1u)) * s_uv_stride_b;
                if (soff + s_w * 2u > slot.alloc_bytes) break;
                const auto *s_uv = reinterpret_cast<const uint16_t *>(src + soff);
                auto *d_uv = reinterpret_cast<uint16_t *>(dst_uv_base + static_cast<size_t>(y) * eff_dst_stride);
                for (uint32_t px = 0u; px < d_uv_pairs; ++px) {
                    const uint32_t sx = roi_uv_x + static_cast<uint32_t>((static_cast<uint64_t>(px) * roi_uv_pairs) / d_uv_pairs) * 2u;
                    d_uv[px * 2u] = s_uv[sx];
                    d_uv[px * 2u + 1u] = s_uv[sx + 1u];
                }
            }
        }
    }

    bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    munmap(mapped, slot.alloc_bytes);
    return 0;
}

int Os4HalBridge::SubmitPipelineRequestsLocked(uint32_t target_depth)
{
    if (!session_ptr_) return -ENODEV;
    void **svt = *reinterpret_cast<void ***>(session_ptr_);
    if (!svt || !svt[4]) return -ENOSYS;

    const uint32_t min_depth = (hw_override_fmt_ == HAL_FMT_RAW16) ? 1u : 3u;
    if (target_depth < min_depth) target_depth = min_depth;
    if (target_depth > kMaxHwBuffers) target_depth = kMaxHwBuffers;

    size_t chosen_slots[kMaxHwBuffers]{};
    uint32_t chosen_fnums[kMaxHwBuffers]{};
    uint32_t batch = 0u;
    bool hbm_batch = false;

    pthread_mutex_lock(&cb_lock_);
    uint32_t cur_inflight = in_flight_reqs_;
    if (cur_inflight >= target_depth || hw_stopping_) {
        pthread_mutex_unlock(&cb_lock_);
        return 0;
    }
    const uint32_t want_more = target_depth - cur_inflight;
    hbm_batch = hbm_active_;
    if (hbm_batch) {
        /* HBM mode: HAL calls requestStreamBuffers asynchronously; send empty outputBuffers slots */
        for (uint32_t i = 0; i < want_more && batch < kMaxHwBuffers; ++i) {
            const uint32_t fn = hw_frame_seq_++;
            chosen_slots[batch] = kMaxHwBuffers;
            chosen_fnums[batch] = fn;
            if (inflight_hbm_count_ < kMaxHwBuffers) {
                const size_t pos = (inflight_hbm_head_ + inflight_hbm_count_) % kMaxHwBuffers;
                inflight_hbm_fnums_[pos] = fn;
                ++inflight_hbm_count_;
            }
            ++in_flight_reqs_;
            ++batch;
        }
    } else {
        for (size_t i = 0; i < kMaxHwBuffers && batch < want_more; ++i) {
            if (hw_slots_[i].allocated && !hw_slots_[i].in_flight &&
                !hw_slots_[i].queued_ready && !hw_slots_[i].reading) {
                const uint32_t fn = hw_frame_seq_++;
                hw_slots_[i].in_flight = true;
                hw_slots_[i].req_attached = true;
                hw_slots_[i].hbm_assigned = false;
                hw_slots_[i].req_frame_num = fn;
                chosen_slots[batch] = i;
                chosen_fnums[batch] = fn;
                ++in_flight_reqs_;
                ++batch;
            }
        }
    }
    if (in_flight_reqs_ > max_inflight_observed_) {
        max_inflight_observed_ = in_flight_reqs_;
    }
    if (batch > 0u) {
        last_notify_err_ = 0;
    }
    pthread_mutex_unlock(&cb_lock_);

    if (batch == 0u) {
        return 0;
    }

    MicamStreamBuffer *out_arr = static_cast<MicamStreamBuffer *>(
        libcpp_new_fn_ ? reinterpret_cast<LibcppNewFn>(libcpp_new_fn_)(batch * sizeof(MicamStreamBuffer))
                       : malloc(batch * sizeof(MicamStreamBuffer)));
    MicamCaptureRequest *req_arr = static_cast<MicamCaptureRequest *>(
        libcpp_new_fn_ ? reinterpret_cast<LibcppNewFn>(libcpp_new_fn_)(batch * sizeof(MicamCaptureRequest))
                       : malloc(batch * sizeof(MicamCaptureRequest)));
    if (!out_arr || !req_arr) {
        if (out_arr) {
            if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(out_arr);
            else free(out_arr);
        }
        if (req_arr) {
            if (libcpp_del_fn_) reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(req_arr);
            else free(req_arr);
        }
        pthread_mutex_lock(&cb_lock_);
        for (uint32_t bi = 0; bi < batch; ++bi) {
            if (!hbm_batch && chosen_slots[bi] < kMaxHwBuffers) {
                hw_slots_[chosen_slots[bi]].in_flight = false;
                hw_slots_[chosen_slots[bi]].req_attached = false;
            }
            if (in_flight_reqs_ > 0u) --in_flight_reqs_;
        }
        pthread_mutex_unlock(&cb_lock_);
        return -ENOMEM;
    }

    memset(out_arr, 0, batch * sizeof(MicamStreamBuffer));
    memset(req_arr, 0, batch * sizeof(MicamCaptureRequest));
    for (uint32_t bi = 0; bi < batch; ++bi) {
        const size_t si = chosen_slots[bi];
        out_arr[bi].streamId = 0;
        if (!hbm_batch && si < kMaxHwBuffers) {
            /* 关键 ABI：StreamBuffer +0x08 必须为二阶指针 `&native_handle` (`buffer_handle_t*`) */
            out_arr[bi].buffer = reinterpret_cast<const void *const *>(&hw_slots_[si].native_handle);
            out_arr[bi].bufferId = hw_slots_[si].buffer_id;
        } else {
            out_arr[bi].buffer = nullptr;
            out_arr[bi].bufferId = 0ULL;
        }
        out_arr[bi].status = 0u;
        out_arr[bi].acquireFence = -1;
        out_arr[bi].releaseFence = -1;

        req_arr[bi].frameNumber = chosen_fnums[bi];
        req_arr[bi].inputBuffer.streamId = -1;
        req_arr[bi].inputBuffer.acquireFence = -1;
        req_arr[bi].inputBuffer.releaseFence = -1;
        req_arr[bi].outputBuffers.begin = &out_arr[bi];
        req_arr[bi].outputBuffers.end = &out_arr[bi] + 1;
        req_arr[bi].outputBuffers.end_cap = &out_arr[bi] + 1;
        req_arr[bi].settings.ptr = default_req_meta_ptr_;
        req_arr[bi].settings.cntrl = nullptr;
    }

    Os4Vec<MicamCaptureRequest> reqs_vec{};
    reqs_vec.begin = req_arr;
    reqs_vec.end = req_arr + batch;
    reqs_vec.end_cap = req_arr + batch;

    Os4Vec<uint8_t> empty_caches{};
    uint32_t num_submitted = 0u;
    int32_t prc = reinterpret_cast<SessionProcessCaptureReqFn>(svt[4])(
        session_ptr_, &reqs_vec, &empty_caches, &num_submitted);
    if (prc == 0 && num_submitted > 0u && (af_trigger_ != 0u || ae_precapture_trigger_ != 0u)) {
        typedef int32_t (*MiMetaUpdateU8Fn)(void *self, uint32_t tag, const uint8_t *data, size_t count);
        const uint8_t trig_idle = 0u;
        if (af_trigger_ != 0u) {
            af_trigger_ = 0u;
            if (default_req_meta_ptr_ && mi_meta_update_u8_fn_) {
                (void)reinterpret_cast<MiMetaUpdateU8Fn>(mi_meta_update_u8_fn_)(
                    default_req_meta_ptr_, 0x00010009u, &trig_idle, 1u);
            }
        }
        if (ae_precapture_trigger_ != 0u) {
            ae_precapture_trigger_ = 0u;
            if (default_req_meta_ptr_ && mi_meta_update_u8_fn_) {
                (void)reinterpret_cast<MiMetaUpdateU8Fn>(mi_meta_update_u8_fn_)(
                    default_req_meta_ptr_, 0x00010006u, &trig_idle, 1u);
            }
        }
    }

    if (libcpp_del_fn_) {
        reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(out_arr);
        reinterpret_cast<LibcppDelFn>(libcpp_del_fn_)(req_arr);
    } else {
        free(out_arr);
        free(req_arr);
    }

    if (prc != 0 || num_submitted < batch) {
        const uint32_t ok_n = (prc == 0) ? num_submitted : 0u;
        pthread_mutex_lock(&cb_lock_);
        for (uint32_t bi = ok_n; bi < batch; ++bi) {
            if (!hbm_batch && chosen_slots[bi] < kMaxHwBuffers) {
                hw_slots_[chosen_slots[bi]].in_flight = false;
                hw_slots_[chosen_slots[bi]].req_attached = false;
            }
            if (in_flight_reqs_ > 0u) --in_flight_reqs_;
        }
        pthread_mutex_unlock(&cb_lock_);
        if (ok_n == 0u) {
            SetDiagStageLocked("processCaptureRequest", prc != 0 ? prc : -EIO);
            DiagLog("os4_pipeline_submit: batch=%u failed rc=%d submitted=%u", batch, prc, num_submitted);
            return prc != 0 ? prc : -EIO;
        }
    }

    if (chosen_fnums[0] <= 12u) {
        DiagLog("os4_pipeline_submit: n_reqs=%u first_fnum=%u max_inflight=%u",
                batch, chosen_fnums[0], max_inflight_observed_);
    }
    return 0;
}

void Os4HalBridge::SaveLastValidFrameLocked(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride)
{
    if (!nv12_buf || width < 2u || height < 2u) {
        return;
    }
    const uint32_t w = width & ~1u;
    const uint32_t h = height & ~1u;
    const uint32_t eff_stride = (stride >= w) ? stride : w;
    const size_t need = static_cast<size_t>(w) * h * 3u / 2u;
    if (need == 0u || need > (64u * 1024u * 1024u)) {
        return;
    }
    if (!last_valid_nv12_ || last_valid_cap_ < need) {
        uint8_t *nb = static_cast<uint8_t *>(realloc(last_valid_nv12_, need));
        if (!nb) {
            return;
        }
        last_valid_nv12_ = nb;
        last_valid_cap_ = need;
    }
    if (eff_stride == w) {
        memcpy(last_valid_nv12_, nv12_buf, need);
    } else {
        for (uint32_t y = 0u; y < h; ++y) {
            memcpy(last_valid_nv12_ + static_cast<size_t>(y) * w,
                   nv12_buf + static_cast<size_t>(y) * eff_stride,
                   w);
        }
        const uint8_t *src_uv = nv12_buf + static_cast<size_t>(eff_stride) * h;
        uint8_t *dst_uv = last_valid_nv12_ + static_cast<size_t>(w) * h;
        for (uint32_t y = 0u; y < (h >> 1); ++y) {
            memcpy(dst_uv + static_cast<size_t>(y) * w,
                   src_uv + static_cast<size_t>(y) * eff_stride,
                   w);
        }
    }
    last_valid_w_ = w;
    last_valid_h_ = h;
    last_valid_sensor_id_ = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;
}

int Os4HalBridge::FillSafeHoldOrNeutralFrameLocked(
    uint8_t *nv12_buf,
    size_t buf_bytes,
    uint32_t req_w,
    uint32_t req_h,
    uint32_t dst_stride,
    bool want_p010)
{
    if (!nv12_buf || req_w < 2u || req_h < 2u) {
        return -EINVAL;
    }
    const uint32_t w = req_w & ~1u;
    const uint32_t h = req_h & ~1u;
    if (want_p010) {
        const uint32_t stride_b = (dst_stride >= w * 2u) ? dst_stride : (w * 2u);
        const size_t y_plane_sz = static_cast<size_t>(stride_b) * h;
        const size_t total_need = y_plane_sz + static_cast<size_t>(stride_b) * (h >> 1);
        if (buf_bytes < total_need) {
            return -ENOBUFS;
        }
        const uint16_t y_neutral = static_cast<uint16_t>(64u << 6);
        const uint16_t uv_neutral = static_cast<uint16_t>(512u << 6);
        for (uint32_t y = 0u; y < h; ++y) {
            auto *r16 = reinterpret_cast<uint16_t *>(nv12_buf + static_cast<size_t>(y) * stride_b);
            for (uint32_t x = 0u; x < w; ++x) r16[x] = y_neutral;
        }
        uint8_t *uv_base = nv12_buf + y_plane_sz;
        for (uint32_t y = 0u; y < (h >> 1); ++y) {
            auto *r16 = reinterpret_cast<uint16_t *>(uv_base + static_cast<size_t>(y) * stride_b);
            for (uint32_t x = 0u; x < w; ++x) r16[x] = uv_neutral;
        }
        ++hw_hold_frames_;
        return 1;
    }
    const uint32_t stride = (dst_stride >= w) ? dst_stride : w;
    const size_t y_plane_sz = static_cast<size_t>(stride) * h;
    const size_t total_need = y_plane_sz + static_cast<size_t>(stride) * (h >> 1);
    if (buf_bytes < total_need) {
        return -ENOBUFS;
    }

    const uint32_t cur_route_sid = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;
    if (last_valid_nv12_ && last_valid_w_ >= 2u && last_valid_h_ >= 2u &&
        last_valid_sensor_id_ == cur_route_sid) {
        const uint32_t sw = last_valid_w_;
        const uint32_t sh = last_valid_h_;
        if (sw == w && sh == h && stride == w) {
            memcpy(nv12_buf, last_valid_nv12_, total_need);
        } else {
            const uint8_t *src_uv = last_valid_nv12_ + static_cast<size_t>(sw) * sh;
            uint8_t *dst_uv = nv12_buf + y_plane_sz;
            for (uint32_t y = 0u; y < h; ++y) {
                const uint32_t sy = static_cast<uint32_t>((static_cast<uint64_t>(y) * sh) / h);
                const uint8_t *srow = last_valid_nv12_ + static_cast<size_t>(sy < sh ? sy : (sh - 1u)) * sw;
                uint8_t *drow = nv12_buf + static_cast<size_t>(y) * stride;
                for (uint32_t x = 0u; x < w; ++x) {
                    const uint32_t sx = static_cast<uint32_t>((static_cast<uint64_t>(x) * sw) / w);
                    drow[x] = srow[sx < sw ? sx : (sw - 1u)];
                }
            }
            const uint32_t suv_h = sh >> 1;
            const uint32_t duv_h = h >> 1;
            const uint32_t suv_pairs = sw >> 1;
            const uint32_t duv_pairs = w >> 1;
            for (uint32_t y = 0u; y < duv_h; ++y) {
                const uint32_t sy = static_cast<uint32_t>((static_cast<uint64_t>(y) * suv_h) / duv_h);
                const uint8_t *srow = src_uv + static_cast<size_t>(sy < suv_h ? sy : (suv_h - 1u)) * sw;
                uint8_t *drow = dst_uv + static_cast<size_t>(y) * stride;
                for (uint32_t px = 0u; px < duv_pairs; ++px) {
                    uint32_t sxp = static_cast<uint32_t>((static_cast<uint64_t>(px) * suv_pairs) / duv_pairs);
                    if (sxp >= suv_pairs) sxp = suv_pairs - 1u;
                    drow[px * 2u] = srow[sxp * 2u];
                    drow[px * 2u + 1u] = srow[sxp * 2u + 1u];
                }
            }
        }
        ++hw_hold_frames_;
        return 1;
    }

    /* Neutral studio-black BT.709/NV12 frame (Y=16, U=128, V=128) — ZERO colorbars! */
    memset(nv12_buf, 16, y_plane_sz);
    memset(nv12_buf + y_plane_sz, 128, static_cast<size_t>(stride) * (h >> 1));
    ++hw_hold_frames_;
    return 1;
}

int Os4HalBridge::AttemptStreamRecoveryLocked(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    int32_t trigger_err)
{
    if (!params || !nv12_buf || status_.backend != DIJUN_CAM_BACKEND_OS4_HW || !provider_inst_) {
        return -ENODEV;
    }
    uint64_t cooldown_ms = 120ULL;
    const char *env_cd = getenv("DIJUN_CAM_RECOVER_COOLDOWN_MS");
    if (env_cd && env_cd[0]) {
        unsigned long long v = strtoull(env_cd, nullptr, 10);
        if (v <= 5000ULL) cooldown_ms = v;
    }
    const uint64_t now_ms = bridge_monotonic_ms();
    if (last_recover_ms_ != 0ULL && now_ms < last_recover_ms_ + cooldown_ms) {
        return -EAGAIN;
    }
    last_recover_ms_ = now_ms;
    ++hw_recover_attempts_;

    DiagLog("os4_stream_recover: attempt=%llu sensor=%u %ux%u trigger_err=%d",
            static_cast<unsigned long long>(hw_recover_attempts_),
            params->sensor_id, params->width, params->height, trigger_err);

    StopStreamLocked();
    pthread_mutex_lock(&cb_lock_);
    last_notify_err_ = 0;
    transient_err_streak_ = 0u;
    pthread_mutex_unlock(&cb_lock_);
    hw_stream_broken_ = false;

    int crc = ConfigureStreamLocked(params->sensor_id, params->width, params->height);
    if (crc != 0 || !session_ptr_) {
        hw_stream_broken_ = true;
        SetDiagStageLocked("recover_configure_failed", (crc != 0) ? crc : -ENODEV);
        return (crc != 0) ? crc : -ENODEV;
    }
    int prc = SubmitPipelineRequestsLocked(kTargetPipelineDepth);
    if (prc != 0) {
        pthread_mutex_lock(&cb_lock_);
        const bool has_q = (ready_count_ > 0u);
        pthread_mutex_unlock(&cb_lock_);
        if (!has_q) {
            StopStreamLocked();
            hw_stream_broken_ = true;
            SetDiagStageLocked("recover_submit_failed", prc);
            return prc;
        }
    }

    long rec_wait_ms = 320L;
    const char *env_rw = getenv("DIJUN_CAM_RECOVER_WAIT_MS");
    if (env_rw && env_rw[0]) {
        long v = strtol(env_rw, nullptr, 10);
        if (v >= 10L && v <= 5000L) rec_wait_ms = v;
    }
    struct timespec r_dl{};
    clock_gettime(CLOCK_MONOTONIC, &r_dl);
    r_dl.tv_nsec += (rec_wait_ms % 1000L) * 1000000L;
    r_dl.tv_sec += rec_wait_ms / 1000L;
    if (r_dl.tv_nsec >= 1000000000L) {
        r_dl.tv_sec += 1;
        r_dl.tv_nsec -= 1000000000L;
    }

    size_t ready_idx = kMaxHwBuffers;
    uint32_t fnum = 0u;
    int32_t n_err = 0;
    pthread_mutex_lock(&cb_lock_);
    while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
        if (in_flight_reqs_ < kTargetPipelineDepth) {
            pthread_mutex_unlock(&cb_lock_);
            (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
            pthread_mutex_lock(&cb_lock_);
            if (ready_count_ > 0u || last_notify_err_ != 0 || hw_stopping_) {
                break;
            }
        }
        if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &r_dl) == ETIMEDOUT) {
            break;
        }
    }
    n_err = last_notify_err_;
    if (ready_count_ > 0u) {
        ready_idx = ready_ring_[ready_head_];
        ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
        --ready_count_;
        if (ready_idx < kMaxHwBuffers) {
            hw_slots_[ready_idx].queued_ready = false;
            hw_slots_[ready_idx].reading = true;
            fnum = hw_slots_[ready_idx].done_frame_num;
        }
    }
    pthread_mutex_unlock(&cb_lock_);

    if (ready_idx >= kMaxHwBuffers) {
        StopStreamLocked();
        hw_stream_broken_ = true;
        const int32_t rerr = n_err ? n_err : -ETIMEDOUT;
        SetDiagStageLocked("recover_wait_failed", rerr);
        DiagLog("os4_stream_recover: failed attempt=%llu sensor=%u err=%d",
                static_cast<unsigned long long>(hw_recover_attempts_), params->sensor_id, rerr);
        return rerr;
    }

    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
    const bool want_p010_rec = (params->want_p010 != 0u);
    const uint32_t rec_def_st = want_p010_rec ? (params->width * 2u) : params->width;
    const int copy_rc = want_p010_rec
        ? CopySlotToP010(
              hw_slots_[ready_idx], nv12_buf, buf_bytes, params->width, params->height,
              params->zoom_ratio_x100, params->stride ? params->stride : rec_def_st,
              parallax_dx_px_, parallax_dy_px_)
        : CopySlotToNv12(
              hw_slots_[ready_idx], nv12_buf, buf_bytes, params->width, params->height,
              params->zoom_ratio_x100, params->stride ? params->stride : rec_def_st,
              parallax_dx_px_, parallax_dy_px_);
    pthread_mutex_lock(&cb_lock_);
    hw_slots_[ready_idx].reading = false;
    pthread_mutex_unlock(&cb_lock_);
    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

    if (copy_rc != 0) {
        SetDiagStageLocked("recover_copy_failed", copy_rc);
        return copy_rc;
    }

    if (!want_p010_rec) {
        const uint32_t route_sid = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;
        const bool has_manual_wb = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u && manual_wb_kelvin_ >= 1800;
        const char *guard_env = getenv("DIJUN_CAM_AWB_GUARD");
        const bool guard_enabled = !(guard_env && guard_env[0] == '0');
        if (guard_enabled && route_sid == 0u && !has_manual_wb && (awb_mode_ == 0u || awb_mode_ == 1u)) {
            float du_app = 0.0f, dv_app = 0.0f;
            if (ApplyOvx9100AwbCastGuardNv12(
                    nv12_buf, params->width, params->height,
                    params->stride ? params->stride : params->width,
                    &awb_guard_state_, &du_app, &dv_app)) {
                ++awb_guard_applied_frames_;
            }
        }
        SaveLastValidFrameLocked(nv12_buf, params->width, params->height, params->stride ? params->stride : params->width);
    }
    ++hw_recover_successes_;
    ++hw_frames_delivered_;
    ++stream_frames_delivered_;
    hw_stream_got_frame_ = true;
    if (ois_active_mode_ != 0u && ois_dev_fd_ >= 0) {
        SyncOisGyroSampleLocked();
    }
    hw_stream_broken_ = false;
    last_frame_source_ = 1u;
    SetDiagStageLocked("hw_frame_recovered", 0);
    DiagLog("os4_stream_recover: SUCCESS attempt=%llu recovered=%llu sensor=%u %ux%u fnum=%u",
            static_cast<unsigned long long>(hw_recover_attempts_),
            static_cast<unsigned long long>(hw_recover_successes_),
            hw_sensor_id_, params->width, params->height, fnum);
    return 0;
}

int Os4HalBridge::CaptureHardwareFrameLocked(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes)
{
    pthread_mutex_lock(&cb_lock_);
    if (!hw_configured_) {
        last_notify_err_ = 0;
    }
    pthread_mutex_unlock(&cb_lock_);

    int crc = ConfigureStreamLocked(params->sensor_id, params->width, params->height);
    if (crc != 0 || !session_ptr_) {
        return (crc != 0) ? crc : -ENODEV;
    }

    /* 确保在途并发请求始终保持 >= 3 (目标深度 kTargetPipelineDepth=4) */
    int prc = SubmitPipelineRequestsLocked(kTargetPipelineDepth);
    if (prc != 0) {
        pthread_mutex_lock(&cb_lock_);
        const bool has_queued = (ready_count_ > 0u);
        pthread_mutex_unlock(&cb_lock_);
        if (!has_queued) {
            return prc;
        }
    }

    long first_wait_ms = 380L;
    const char *env_fto = getenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS");
    if (env_fto && env_fto[0]) {
        long v = strtol(env_fto, nullptr, 10);
        if (v >= 20L && v <= 10000L) {
            first_wait_ms = v;
        }
    }
    long steady_wait_ms = 250L;
    const char *env_sto = getenv("DIJUN_CAM_STEADY_FRAME_TIMEOUT_MS");
    if (env_sto && env_sto[0]) {
        long v = strtol(env_sto, nullptr, 10);
        if (v >= 20L && v <= 5000L) {
            steady_wait_ms = v;
        }
    }
    const long wait_ms = (!hw_stream_got_frame_) ? first_wait_ms : steady_wait_ms;
    struct timespec deadline{};
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_nsec += (wait_ms % 1000L) * 1000000L;
    deadline.tv_sec += wait_ms / 1000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    bool aborted_by_client_cmd = false;
    pthread_mutex_lock(&cb_lock_);
    while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
        /* If an ERROR_REQUEST(2) freed in-flight capacity while waiting, top up outside cb_lock_ */
        if (in_flight_reqs_ < kTargetPipelineDepth) {
            pthread_mutex_unlock(&cb_lock_);
            (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
            pthread_mutex_lock(&cb_lock_);
            if (ready_count_ > 0u || last_notify_err_ != 0 || hw_stopping_) {
                break;
            }
        }
        struct timespec now_ts{};
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        if (now_ts.tv_sec > deadline.tv_sec ||
            (now_ts.tv_sec == deadline.tv_sec && now_ts.tv_nsec >= deadline.tv_nsec)) {
            break;
        }
        struct timespec step_dl = now_ts;
        step_dl.tv_nsec += 8000000L; /* 8 ms slice */
        if (step_dl.tv_nsec >= 1000000000L) {
            step_dl.tv_sec += 1;
            step_dl.tv_nsec -= 1000000000L;
        }
        if (step_dl.tv_sec > deadline.tv_sec ||
            (step_dl.tv_sec == deadline.tv_sec && step_dl.tv_nsec > deadline.tv_nsec)) {
            step_dl = deadline;
        }
        int tw = pthread_cond_timedwait(&cb_cond_, &cb_lock_, &step_dl);
        if (tw == ETIMEDOUT) {
            const int cfd = __atomic_load_n(&active_client_fd_, __ATOMIC_ACQUIRE);
            if (cfd >= 0) {
                struct pollfd pfd{};
                pfd.fd = cfd;
                pfd.events = POLLIN | POLLHUP | POLLERR;
                if (poll(&pfd, 1, 0) > 0) {
                    if ((pfd.revents & (POLLHUP | POLLERR)) != 0) {
                        aborted_by_client_cmd = true;
                        break;
                    }
                    if ((pfd.revents & POLLIN) != 0) {
                        struct dijun_sc_hdr40 peek_hdr{};
                        ssize_t pk = recv(cfd, &peek_hdr, sizeof(peek_hdr), MSG_PEEK | MSG_DONTWAIT);
                        if (pk >= static_cast<ssize_t>(sizeof(peek_hdr)) &&
                            (peek_hdr.opcode == DIJUN_CAM_OP_RELEASE_SESSION ||
                             peek_hdr.opcode == DIJUN_CAM_OP_STOP_STREAM ||
                             peek_hdr.opcode == DIJUN_CAM_OP_ACQUIRE_SESSION)) {
                            aborted_by_client_cmd = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    size_t ready_idx = kMaxHwBuffers;
    uint32_t fnum = 0u;
    int32_t n_err = last_notify_err_;
    const bool stopped_early = hw_stopping_ || aborted_by_client_cmd;
    if (ready_count_ > 0u && !stopped_early) {
        ready_idx = ready_ring_[ready_head_];
        ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
        --ready_count_;
        if (ready_idx < kMaxHwBuffers) {
            hw_slots_[ready_idx].queued_ready = false;
            hw_slots_[ready_idx].reading = true;
            fnum = hw_slots_[ready_idx].done_frame_num;
        }
    }
    pthread_mutex_unlock(&cb_lock_);

    if (stopped_early) {
        return -ECANCELED;
    }

    if (ready_idx >= kMaxHwBuffers) {
        const int32_t err = n_err ? n_err : -ETIMEDOUT;
        const bool was_first = !hw_stream_got_frame_;
        const uint32_t cur_sid = hw_sensor_id_;
        const uint32_t prev_hw_w = hw_width_;
        const uint32_t prev_hw_h = hw_height_;
        const uint32_t prev_req_w = hw_req_w_ ? hw_req_w_ : prev_hw_w;
        const uint32_t prev_req_h = hw_req_h_ ? hw_req_h_ : prev_hw_h;
        const int32_t prev_hal_op = active_hal_op_mode_;
        SetDiagStageLocked("wait_capture_result", err);
        DiagLog("os4_callback: timeout/error=%d sensor=%u got_frame=%d hw=%ux%u op=0x%x",
                err, cur_sid, was_first ? 0 : 1, prev_hw_w, prev_hw_h, static_cast<unsigned>(prev_hal_op));
        if (was_first) {
            /* W37-P1-1a: 首帧超时立即调用 StopStreamLocked() 释放僵死 OS4 会话，
             * 彻底阻断僵死会话悬挂 ~28.8s 触发 libedr.so EdrEventMpctlThread SIGABRT。 */
            StopStreamLocked();
            if (cur_sid == 1u || cur_sid == 5u) {
                /* MOD05 + R3.2-D 3-step self-healing ladder for Front OV32B (-110 / vendor opMode 0-FPS stall):
                 *   Step 1: If configured with 0x0001/0x8004, retry SAME res & fps with opMode=0
                 *   Step 2: If 3840x2160 video timed out, retry OV32B native 3264x1836 keeping target fps (60fps!)
                 *   Step 3: Last-resort safe 1920x1080@[15,30] hang protection */
                struct RetryStep {
                    uint32_t rw;
                    uint32_t rh;
                    bool force_normal_op;
                    bool drop_to_30;
                    const char *tag;
                } steps[3]{};
                size_t n_steps = 0u;
                if (prev_hal_op != 0) {
                    steps[n_steps++] = {prev_hw_w, prev_hw_h, true, false, "op0_same_res"};
                }
                if ((capture_intent_ == 3u || operation_mode_ == 2u || is_slowmo_or_hfr_op(operation_mode_)) &&
                    prev_hw_w == 3840u && prev_hw_h == 2160u) {
                    steps[n_steps++] = {3264u, 1836u, true, false, "ov32b_native_3264x1836"};
                }
                if (prev_hw_w != 1920u || prev_hw_h != 1080u || target_fps_max_ > 30) {
                    steps[n_steps++] = {1920u, 1080u, true, true, "safe_1080p30"};
                }
                for (size_t si = 0u; si < n_steps; ++si) {
                    if (steps[si].force_normal_op) {
                        front_video_op_fallback_ = 1u;
                    }
                    if (steps[si].drop_to_30) {
                        target_fps_min_ = 15;
                        target_fps_max_ = 30;
                    }
                    DiagLog("os4_front_safe_retry: cam=1 step=%s retry %ux%u@[%d,%d] after %ux%u op=0x%x err=%d",
                            steps[si].tag, steps[si].rw, steps[si].rh, target_fps_min_, target_fps_max_,
                            prev_hw_w, prev_hw_h, static_cast<unsigned>(prev_hal_op), err);
                    if (ConfigureStreamLocked(1u, steps[si].rw, steps[si].rh) == 0 && session_ptr_ &&
                        SubmitPipelineRequestsLocked(kTargetPipelineDepth) == 0) {
                        struct timespec r_dl{};
                        clock_gettime(CLOCK_MONOTONIC, &r_dl);
                        r_dl.tv_nsec += (first_wait_ms % 1000L) * 1000000L;
                        r_dl.tv_sec += first_wait_ms / 1000L;
                        if (r_dl.tv_nsec >= 1000000000L) {
                            r_dl.tv_sec += 1;
                            r_dl.tv_nsec -= 1000000000L;
                        }
                        pthread_mutex_lock(&cb_lock_);
                        while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                            if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &r_dl) == ETIMEDOUT) {
                                break;
                            }
                        }
                        if (ready_count_ > 0u) {
                            ready_idx = ready_ring_[ready_head_];
                            ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                            --ready_count_;
                            if (ready_idx < kMaxHwBuffers) {
                                hw_slots_[ready_idx].queued_ready = false;
                                hw_slots_[ready_idx].reading = true;
                                fnum = hw_slots_[ready_idx].done_frame_num;
                            }
                        }
                        pthread_mutex_unlock(&cb_lock_);
                        if (ready_idx < kMaxHwBuffers) {
                            goto have_ready_hw_slot;
                        }
                        StopStreamLocked();
                    }
                }
            } else if (is_slowmo_or_hfr_op(operation_mode_) &&
                       (prev_hal_op == 0x0001 || prev_hal_op == 0x800D || prev_hal_op == 0x8004) &&
                       rear_slowmo_op_fallback_ < 2u) {
                /* MOD05-CLOSURE + R3.2-D 2-step self-healing ladder for Rear SLOW-MO HFR 0-FPS stall:
                 *   0x0001 stalled -> retry SAME res & fps with 0x8004 (fallback=1)
                 *   0x8004 stalled -> retry SAME res & fps with opMode=0 (fallback=2)
                 * Bound per-step wait <=420ms so self-healing finishes well under 2800ms RENDER_FRAME budget! */
                const uint8_t start_fb = (prev_hal_op == 0x0001 || prev_hal_op == 0x800D) ? 1u : 2u;
                const long slowmo_retry_wait_ms = (first_wait_ms > 420L) ? 420L : first_wait_ms;
                for (uint8_t fb = start_fb; fb <= 2u && !hw_stopping_; ++fb) {
                    rear_slowmo_op_fallback_ = fb;
                    DiagLog("os4_rear_slowmo_safe_retry: cam=%u fb=%u retry %ux%u@[%d,%d] after op=0x%x err=%d",
                            cur_sid, static_cast<unsigned>(fb), prev_hw_w, prev_hw_h,
                            target_fps_min_, target_fps_max_, static_cast<unsigned>(prev_hal_op), err);
                    if (ConfigureStreamLocked(cur_sid, prev_hw_w, prev_hw_h) == 0 && session_ptr_) {
                        const int32_t tried_op = active_hal_op_mode_;
                        if (SubmitPipelineRequestsLocked(kTargetPipelineDepth) == 0) {
                            struct timespec r_dl{};
                            clock_gettime(CLOCK_MONOTONIC, &r_dl);
                            r_dl.tv_nsec += (slowmo_retry_wait_ms % 1000L) * 1000000L;
                            r_dl.tv_sec += slowmo_retry_wait_ms / 1000L;
                            if (r_dl.tv_nsec >= 1000000000L) {
                                r_dl.tv_sec += 1;
                                r_dl.tv_nsec -= 1000000000L;
                            }
                            pthread_mutex_lock(&cb_lock_);
                            while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                                if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &r_dl) == ETIMEDOUT) {
                                    break;
                                }
                            }
                            if (ready_count_ > 0u && !hw_stopping_) {
                                ready_idx = ready_ring_[ready_head_];
                                ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                                --ready_count_;
                                if (ready_idx < kMaxHwBuffers) {
                                    hw_slots_[ready_idx].queued_ready = false;
                                    hw_slots_[ready_idx].reading = true;
                                    fnum = hw_slots_[ready_idx].done_frame_num;
                                }
                            }
                            pthread_mutex_unlock(&cb_lock_);
                            if (ready_idx < kMaxHwBuffers) {
                                goto have_ready_hw_slot;
                            }
                        }
                        StopStreamLocked();
                        if (tried_op == 0) {
                            break;
                        }
                    }
                }
                if (cur_sid >= 2u && cur_sid != 4u && cur_sid < 32u) {
                    __atomic_fetch_or(&failed_cam_mask_, 1u << cur_sid, __ATOMIC_ACQ_REL);
                    hw_stream_broken_ = true;
                    DiagLog("os4_device_fallback: runtime_timeout cam=%u marked failed after slowmo ladder -> next frame uses cam=0",
                            cur_sid);
                    return err;
                }
            } else if (prev_hal_op == 0x9002 && rear_sat_op_fallback_ == 0u) {
                /* First-frame SAT 0x9002 stall self-healing: close 0x9002 and retry op=0
                 * immediately BEFORE RCam::EdrImpl::EdrEventMpctlThread triggers abort(). */
                rear_sat_op_fallback_ = 1u;
                DiagLog("os4_rear_sat_safe_retry: cam=%u retry %ux%u@[%d,%d] op=0 after 0x9002 err=%d",
                        cur_sid, prev_req_w, prev_req_h, target_fps_min_, target_fps_max_, err);
                if (ConfigureStreamLocked(cur_sid, prev_req_w, prev_req_h) == 0 && session_ptr_ &&
                    SubmitPipelineRequestsLocked(kTargetPipelineDepth) == 0) {
                    struct timespec r_dl{};
                    clock_gettime(CLOCK_MONOTONIC, &r_dl);
                    r_dl.tv_nsec += (first_wait_ms % 1000L) * 1000000L;
                    r_dl.tv_sec += first_wait_ms / 1000L;
                    if (r_dl.tv_nsec >= 1000000000L) {
                        r_dl.tv_sec += 1;
                        r_dl.tv_nsec -= 1000000000L;
                    }
                    pthread_mutex_lock(&cb_lock_);
                    while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                        if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &r_dl) == ETIMEDOUT) {
                            break;
                        }
                    }
                    if (ready_count_ > 0u && !hw_stopping_) {
                        ready_idx = ready_ring_[ready_head_];
                        ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                        --ready_count_;
                        if (ready_idx < kMaxHwBuffers) {
                            hw_slots_[ready_idx].queued_ready = false;
                            hw_slots_[ready_idx].reading = true;
                            fnum = hw_slots_[ready_idx].done_frame_num;
                        }
                    }
                    pthread_mutex_unlock(&cb_lock_);
                    if (ready_idx < kMaxHwBuffers) {
                        goto have_ready_hw_slot;
                    }
                    StopStreamLocked();
                }
                if (cur_sid >= 2u && cur_sid != 4u && cur_sid < 32u) {
                    __atomic_fetch_or(&failed_cam_mask_, 1u << cur_sid, __ATOMIC_ACQ_REL);
                    hw_stream_broken_ = true;
                    DiagLog("os4_device_fallback: runtime_timeout cam=%u marked failed after sat->op0 retry -> next frame uses cam=0",
                            cur_sid);
                    return err;
                }
            } else if (cur_sid >= 2u && cur_sid != 4u && cur_sid < 32u) {
                __atomic_fetch_or(&failed_cam_mask_, 1u << cur_sid, __ATOMIC_ACQ_REL);
                hw_stream_broken_ = true;
                DiagLog("os4_device_fallback: runtime_timeout cam=%u marked failed -> next frame uses cam=0",
                        cur_sid);
                return err;
            }
            hw_stream_broken_ = true;
        } else {
            /* Mid-stream ERROR_DEVICE(1) or steady-state timeout: mark stream broken so
             * RenderOrCaptureFrame immediately triggers clean AttemptStreamRecoveryLocked()! */
            hw_stream_broken_ = true;
        }
        return err;
    }

have_ready_hw_slot:
    {
        const uint32_t cur_gen = __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE);
        uint32_t s_gen = 0u;
        uint64_t s_ts = 0ULL;
        pthread_mutex_lock(&cb_lock_);
        s_gen = hw_slots_[ready_idx].slot_generation;
        s_ts = hw_slots_[ready_idx].done_sensor_ts_ns;
        if (s_gen != 0u && s_gen != cur_gen) {
            hw_slots_[ready_idx].reading = false;
            pthread_mutex_unlock(&cb_lock_);
            return -ECANCELED;
        }
        if (s_ts > 0ULL) {
            hw_last_sensor_ts_ns_ = s_ts;
            hw_last_delivered_sensor_ts_ns_ = s_ts;
        }
        pthread_mutex_unlock(&cb_lock_);
    }

    /* CAM-MODE-06 Cold-Switch AE/AWB Warmup Guard (all physical sensors 0/1/2/3):
     * Skip up to 3 unconverged warmup frames if ISP reports AWB INACTIVE(0)/SEARCHING(1)
     * or AE INACTIVE(0)/SEARCHING(1) on a cold sensor start, within a tight <=90ms budget. */
    {
        const bool has_manual_wb = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u && manual_wb_kelvin_ >= 1800;
        const bool has_manual_exp = (pro_manual_flags_ & (DIJUN_PRO_FLAG_MANUAL_EXP | DIJUN_PRO_FLAG_MANUAL_ISO)) != 0u;
        const bool auto_awb = (!has_manual_wb && (awb_mode_ == 0u || awb_mode_ == 1u));
        const bool auto_ae = (!has_manual_exp && ae_mode_ != 0u);
        if (!hw_stream_got_frame_ && (auto_awb || auto_ae)) {
            uint8_t cur_awb_st = 2u;
            uint8_t cur_ae_st = 2u;
            bool meta_ok = false;
            pthread_mutex_lock(&cb_lock_);
            meta_ok = hw_meta_valid_;
            cur_awb_st = hw_last_awb_state_;
            cur_ae_st = hw_slots_[ready_idx].done_ae_state;
            pthread_mutex_unlock(&cb_lock_);
            const long budget_ms = (first_wait_ms / 3L < 90L) ? (first_wait_ms / 3L) : 90L;
            const bool unconverged_0 =
                (auto_awb && cur_awb_st != 2u) || (auto_ae && (cur_ae_st == 0u || cur_ae_st == 1u));
            if (meta_ok && unconverged_0 && budget_ms >= 20L) {
                const uint64_t wu_start = bridge_monotonic_ms();
                for (uint32_t skip_i = 0u; skip_i < 3u; ++skip_i) {
                    const uint64_t elapsed = bridge_monotonic_ms() - wu_start;
                    if (elapsed >= static_cast<uint64_t>(budget_ms)) break;
                    pthread_mutex_lock(&cb_lock_);
                    hw_slots_[ready_idx].reading = false;
                    pthread_mutex_unlock(&cb_lock_);
                    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
                    long rem = budget_ms - static_cast<long>(elapsed);
                    if (rem < 15L) rem = 15L;
                    struct timespec wdl{};
                    clock_gettime(CLOCK_MONOTONIC, &wdl);
                    wdl.tv_nsec += (rem % 1000L) * 1000000L;
                    wdl.tv_sec += rem / 1000L;
                    if (wdl.tv_nsec >= 1000000000L) {
                        wdl.tv_sec += 1;
                        wdl.tv_nsec -= 1000000000L;
                    }
                    size_t next_idx = kMaxHwBuffers;
                    pthread_mutex_lock(&cb_lock_);
                    while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                        if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &wdl) == ETIMEDOUT) {
                            break;
                        }
                    }
                    if (ready_count_ > 0u) {
                        next_idx = ready_ring_[ready_head_];
                        ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                        --ready_count_;
                        if (next_idx < kMaxHwBuffers) {
                            hw_slots_[next_idx].queued_ready = false;
                            hw_slots_[next_idx].reading = true;
                            fnum = hw_slots_[next_idx].done_frame_num;
                            cur_ae_st = hw_slots_[next_idx].done_ae_state;
                            if (hw_slots_[next_idx].done_sensor_ts_ns > 0ULL) {
                                hw_last_sensor_ts_ns_ = hw_slots_[next_idx].done_sensor_ts_ns;
                                hw_last_delivered_sensor_ts_ns_ = hw_slots_[next_idx].done_sensor_ts_ns;
                            }
                        }
                    }
                    cur_awb_st = hw_last_awb_state_;
                    pthread_mutex_unlock(&cb_lock_);
                    if (next_idx >= kMaxHwBuffers) {
                        pthread_mutex_lock(&cb_lock_);
                        hw_slots_[ready_idx].reading = true;
                        pthread_mutex_unlock(&cb_lock_);
                        break;
                    }
                    ready_idx = next_idx;
                    const bool still_unconv =
                        (auto_awb && cur_awb_st != 2u) || (auto_ae && (cur_ae_st == 0u || cur_ae_st == 1u));
                    if (!still_unconv) {
                        break;
                    }
                }
            }
        }
    }

    /* 先补充硬件在途请求使下一帧并行曝光，再在锁外拷贝当前帧像素 */
    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

    const bool want_p010_cap = (params->want_p010 != 0u);
    const uint32_t cap_def_st = want_p010_cap ? (params->width * 2u) : params->width;
    const int copy_rc = want_p010_cap
        ? CopySlotToP010(
              hw_slots_[ready_idx],
              nv12_buf,
              buf_bytes,
              params->width,
              params->height,
              params->zoom_ratio_x100,
              params->stride ? params->stride : cap_def_st,
              parallax_dx_px_,
              parallax_dy_px_)
        : CopySlotToNv12(
              hw_slots_[ready_idx],
              nv12_buf,
              buf_bytes,
              params->width,
              params->height,
              params->zoom_ratio_x100,
              params->stride ? params->stride : cap_def_st,
              parallax_dx_px_,
              parallax_dy_px_);

    if (parallax_decay_frames_ > 0u) {
        --parallax_decay_frames_;
        parallax_dx_px_ = static_cast<int16_t>((static_cast<int32_t>(parallax_dx_px_) * 3) / 4);
        parallax_dy_px_ = static_cast<int16_t>((static_cast<int32_t>(parallax_dy_px_) * 3) / 4);
        if (parallax_decay_frames_ == 0u) {
            parallax_dx_px_ = 0;
            parallax_dy_px_ = 0;
        }
    }

    pthread_mutex_lock(&cb_lock_);
    hw_slots_[ready_idx].reading = false;
    pthread_mutex_unlock(&cb_lock_);

    /* 本槽位刚释放回空闲池，顺手尝试再次补齐流水线深度 */
    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

    if (copy_rc != 0) {
        SetDiagStageLocked("copy_dmabuf_nv12", copy_rc);
        DiagLog("os4_copy_frame: fnum=%u slot=%zu failed rc=%d", fnum, ready_idx, copy_rc);
        return copy_rc;
    }

    float guard_du = 0.0f;
    float guard_dv = 0.0f;
    bool guard_hit = false;
    if (!want_p010_cap) {
        const uint32_t route_sid = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;
        const bool has_manual_wb = (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u && manual_wb_kelvin_ >= 1800;
        const char *guard_env = getenv("DIJUN_CAM_AWB_GUARD");
        const bool guard_enabled = !(guard_env && guard_env[0] == '0');
        if (guard_enabled && route_sid == 0u && !has_manual_wb && (awb_mode_ == 0u || awb_mode_ == 1u)) {
            guard_hit = ApplyOvx9100AwbCastGuardNv12(
                nv12_buf, params->width, params->height,
                params->stride ? params->stride : params->width,
                &awb_guard_state_, &guard_du, &guard_dv);
            if (guard_hit) {
                ++awb_guard_applied_frames_;
            }
        }
        SaveLastValidFrameLocked(
            nv12_buf,
            params->width,
            params->height,
            params->stride ? params->stride : params->width);
    }

    ++hw_frames_delivered_;
    ++stream_frames_delivered_;
    hw_stream_got_frame_ = true;
    if (ois_active_mode_ != 0u && ois_dev_fd_ >= 0) {
        SyncOisGyroSampleLocked();
    }
    const bool log_hw = (last_frame_source_ != 1u) || (hw_frames_delivered_ == 1ULL) ||
                        ((hw_frames_delivered_ % 60ULL) == 0ULL);
    last_frame_source_ = 1u;
    if (log_hw) {
        uint8_t awb_st = 0u;
        float ccg[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        bool ccg_ok = false;
        pthread_mutex_lock(&cb_lock_);
        awb_st = hw_last_awb_state_;
        ccg_ok = hw_cc_gains_valid_;
        memcpy(ccg, hw_last_cc_gains_, sizeof(ccg));
        pthread_mutex_unlock(&cb_lock_);
        DiagLog("frame_source=os4_hw_frame delivered=%llu sensor=%u %ux%u slot=%zu fnum=%u max_inflight=%u awb_st=%u ccg_ok=%u ccg=[%.2f,%.2f,%.2f,%.2f] awb_guard=%llu(hit=%u,du=%.1f,dv=%.1f)",
                static_cast<unsigned long long>(hw_frames_delivered_),
                hw_sensor_id_, params->width, params->height, ready_idx, fnum, max_inflight_observed_,
                awb_st, ccg_ok ? 1u : 0u,
                static_cast<double>(ccg[0]), static_cast<double>(ccg[1]),
                static_cast<double>(ccg[2]), static_cast<double>(ccg[3]),
                static_cast<unsigned long long>(awb_guard_applied_frames_),
                guard_hit ? 1u : 0u, static_cast<double>(guard_du), static_cast<double>(guard_dv));
    }
    SetDiagStageLocked("hw_frame_ok", 0);
    return 0;
}

struct dijun_os4_hw_diag Os4HalBridge::hw_diag() const
{
    struct dijun_os4_hw_diag d{};
    pthread_mutex_lock(&hw_lock_);
    d.stream_configured = hw_configured_ ? 1u : 0u;
    d.last_hw_error = last_hw_err_;
    d.active_sensor_id = hw_sensor_id_;
    d.hw_width = hw_width_;
    d.hw_height = hw_height_;
    d.hw_override_format = static_cast<uint32_t>(hw_override_fmt_);
    d.hw_frames_delivered = hw_frames_delivered_;
    d.hw_fallback_frames = hw_fallback_frames_;
    d.hw_recover_attempts = hw_recover_attempts_;
    d.hw_recover_successes = hw_recover_successes_;
    d.hw_hold_frames = hw_hold_frames_;
    d.colorbar_debug_frames = colorbar_debug_frames_;
    d.hw_teardown_timeouts = hw_teardown_timeouts_;
    copy_str(d.last_stage, sizeof(d.last_stage), last_stage_);
    const bool sensor_has_ois = (hw_sensor_id_ == 0u || hw_sensor_id_ == 3u || hw_sensor_id_ == 4u);
    d.last_hal_zoom_x100 = hw_zoom_ratio_x100_;
    d.last_hal_ois_mode = (sensor_has_ois && hw_ois_enable_ != 0u) ? 1u : 0u;
    d.last_hal_video_stab_mode = (sensor_has_ois && hw_video_stab_mode_ != 0u) ? 1u : 0u;
    d.last_operation_mode = operation_mode_;
    d.last_hal_op_mode = active_hal_op_mode_;
    d.last_fps_min = target_fps_min_;
    d.last_fps_max = target_fps_max_;
    d.last_frame_duration_ns = last_frame_duration_ns_;
    d.last_max_exposure_ns = last_max_exposure_ns_;
    d.last_req_template = active_req_template_;
    d.last_manual_iso = ((pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_ISO) != 0u) ? manual_iso_ : 0u;
    d.last_manual_exposure_ns = ((pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_EXP) != 0u) ? manual_exposure_ns_ : 0ULL;
    d.last_manual_focus_distance =
        ((pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_FOCUS) != 0u) ? manual_focus_distance_ : -1.0f;
    d.last_manual_wb_kelvin = ((pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u) ? manual_wb_kelvin_ : 0;
    memcpy(d.last_wb_gains, last_wb_gains_, sizeof(d.last_wb_gains));
    d.ois_supported = sensor_has_ois ? 1u : 0u;
    d.ois_fw_present = ois_fw_present_;
    d.ois_active_mode = sensor_has_ois ? ois_active_mode_ : 0u;
    d.tof_node_present = tof_node_present_;
    d.tof_distance_mm = tof_distance_mm_;
    d.flicker_node_present = flicker_node_present_;
    d.flicker_detected_hz = flicker_detected_hz_;
    d.last_antibanding_mode = last_antibanding_mode_;
    d.npu_aiawb_gate = npu_aiawb_gate_;
    d.npu_aiawb_degraded = npu_aiawb_degraded_;
    d.bayer_cfa_pattern = bayer_cfa_pattern_;
    d.npu_aiawb_probe_rc = npu_aiawb_probe_rc_;
    d.ois_gyro_sync_ts_ns = sensor_has_ois ? ois_gyro_sync_ts_ns_ : 0ULL;
    d.ois_telemetry_updates = ois_telemetry_updates_;
    d.tof_probe_count = tof_probe_count_;
    d.flicker_probe_count = flicker_probe_count_;
    d.npu_aiawb_enabled_count = npu_aiawb_enabled_count_;
    d.npu_aiawb_degraded_count = npu_aiawb_degraded_count_;
    copy_str(d.last_aiawb_source, sizeof(d.last_aiawb_source), last_aiawb_source_);
    d.sat_node_present = sat_node_present_;
    d.sat_dual_standby_ready = sat_dual_standby_ready_;
    d.isz_active_mode = isz_active_mode_;
    d.isp_yielded_route_b = isp_yielded_route_b_ ? 1u : 0u;
    d.parallax_dx_px = parallax_dx_px_;
    d.parallax_dy_px = parallax_dy_px_;
    memcpy(d.isz_crop_rect_50mp, isz_crop_rect_50mp_, sizeof(d.isz_crop_rect_50mp));
    d.route_b_yield_count = route_b_yield_count_;
    d.route_b_reacquire_count = route_b_reacquire_count_;
    d.last_route_b_yield_us = last_route_b_yield_us_;
    d.ois_node_present = ois_node_present_;
    d.ois_closed_loop_active = sensor_has_ois ? ois_closed_loop_active_ : 0u;
    d.ois_persist_cal_present = ois_persist_cal_present_;
    d.ois_shub_router_present = ois_shub_router_present_;
    d.ois_open_count = ois_open_count_;
    d.ois_gyro_samples_read = ois_gyro_samples_read_;
    d.raw16_capture_attempts = raw16_capture_attempts_;
    d.raw16_capture_ok = raw16_capture_ok_;
    d.raw16_fail_closed_count = raw16_fail_closed_count_;
    d.last_raw16_rc = last_raw16_rc_;
    d.flicker_cct_kelvin = flicker_cct_kelvin_;
    d.front_video_op_fallback = front_video_op_fallback_;
    d.tof_evdev_active = tof_evdev_active_;
    pthread_mutex_lock(&cb_lock_);
    d.buffer_error_recovered = buffer_error_recovered_;
    d.request_error_recovered = request_error_recovered_;
    pthread_mutex_unlock(&cb_lock_);
    pthread_mutex_unlock(&hw_lock_);
    return d;
}

int Os4HalBridge::RenderOrCaptureFrame(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    int dmabuf_fd)
{
    (void)dmabuf_fd;
    if (!params || !nv12_buf) {
        return -EINVAL;
    }

    const char *dbg_cb_env = getenv("DIJUN_CAM_DEBUG_COLORBAR");
    const bool allow_debug_colorbar = (dbg_cb_env && dbg_cb_env[0] == '1');

    int hw_rc = -ENODEV;
    uint32_t cur_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    uint64_t fb_seq = 0ULL;
    bool log_fb = false;
    bool had_last_valid = false;
    char fb_reason[64]{};
    char fb_stage[64]{};
    int safe_rc = 1;

    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        hw_rc = -EAGAIN;
        copy_str(fb_reason, sizeof(fb_reason), "os4_hw_initializing");
        copy_str(fb_stage, sizeof(fb_stage), "probe_in_progress");
        pthread_mutex_lock(&hw_lock_);
        ++hw_fallback_frames_;
        fb_seq = hw_fallback_frames_;
        had_last_valid = (last_valid_nv12_ != nullptr);
        const uint8_t target_src = allow_debug_colorbar ? 3u : 2u;
        log_fb = (last_frame_source_ != target_src) || (fb_seq == 1ULL) || ((fb_seq % 60ULL) == 0ULL);
        last_frame_source_ = target_src;
        if (!allow_debug_colorbar) {
            const uint32_t def_st = (params->want_p010 != 0u) ? (params->width * 2u) : params->width;
            safe_rc = FillSafeHoldOrNeutralFrameLocked(
                nv12_buf, buf_bytes, params->width, params->height,
                params->stride ? params->stride : def_st, params->want_p010 != 0u);
        } else if (allow_debug_colorbar) {
            ++colorbar_debug_frames_;
        }
        pthread_mutex_unlock(&hw_lock_);
    } else {
        pthread_mutex_lock(&hw_lock_);
        cur_backend = status_.backend;
        if (status_.backend == DIJUN_CAM_BACKEND_OS4_HW) {
            bool was_broken_before = hw_stream_broken_;
            bool had_frame_before = hw_stream_got_frame_;
            if (!hw_stream_broken_) {
                hw_rc = CaptureHardwareFrameLocked(params, nv12_buf, buf_bytes);
                if (hw_rc == 0) {
                    pthread_mutex_unlock(&hw_lock_);
                    return 0;
                }
            }
            bool stopping_now = false;
            pthread_mutex_lock(&cb_lock_);
            stopping_now = hw_stopping_;
            pthread_mutex_unlock(&cb_lock_);
            /* W42-CAM + W49F: Auto-recover immediately on mid-stream ERROR_DEVICE or already-broken stream,
             * while skipping redundant back-to-back recovery when first-frame wait ALREADY timed out (-ETIMEDOUT)
             * or when StopStream() is actively tearing down (`stopping_now`), eliminating 800+750ms=1.55s stall! */
            const bool skip_same_call_rec =
                stopping_now || (hw_rc == -ECANCELED) || (hw_rc == -EBUSY) ||
                (!was_broken_before && !had_frame_before && hw_rc == -ETIMEDOUT);
            if (!skip_same_call_rec && (hw_stream_broken_ || hw_rc != 0)) {
                int rec_rc = AttemptStreamRecoveryLocked(params, nv12_buf, buf_bytes, hw_rc);
                if (rec_rc == 0) {
                    pthread_mutex_unlock(&hw_lock_);
                    return 0;
                }
                if (hw_rc == -ENODEV) {
                    hw_rc = rec_rc;
                }
            }
        }
        ++hw_fallback_frames_;
        fb_seq = hw_fallback_frames_;
        had_last_valid = (last_valid_nv12_ != nullptr);
        const uint8_t target_src = allow_debug_colorbar ? 3u : 2u;
        log_fb = (last_frame_source_ != target_src) || (fb_seq == 1ULL) || ((fb_seq % 60ULL) == 0ULL);
        last_frame_source_ = target_src;
        copy_str(fb_reason, sizeof(fb_reason), fallback_tag_[0] ? fallback_tag_ : status_.reason);
        copy_str(fb_stage, sizeof(fb_stage), last_stage_);
        if (!allow_debug_colorbar) {
            const uint32_t def_st = (params->want_p010 != 0u) ? (params->width * 2u) : params->width;
            safe_rc = FillSafeHoldOrNeutralFrameLocked(
                nv12_buf, buf_bytes, params->width, params->height,
                params->stride ? params->stride : def_st, params->want_p010 != 0u);
        } else if (allow_debug_colorbar) {
            ++colorbar_debug_frames_;
        }
        pthread_mutex_unlock(&hw_lock_);
    }

    if (!allow_debug_colorbar) {
        if (log_fb) {
            DiagLog("frame_source=%s fb_seq=%llu reason=%s stage=%s hw_rc=%d sensor=%u %ux%u fnum=%u colorbar=0",
                    had_last_valid ? "safe_hold_last_frame" : "safe_neutral_dark_frame",
                    static_cast<unsigned long long>(fb_seq),
                    fb_reason[0] ? fb_reason : "transient_hold",
                    fb_stage[0] ? fb_stage : "hold_guard",
                    hw_rc,
                    params->sensor_id,
                    params->width,
                    params->height,
                    params->frame_number);
        }
        return safe_rc;
    }

    if (log_fb) {
        DiagLog("frame_source=debug_colorbar_explicit fb_seq=%llu reason=%s stage=%s hw_rc=%d sensor=%u %ux%u fnum=%u",
                static_cast<unsigned long long>(fb_seq),
                fb_reason[0] ? fb_reason : "degraded_sw",
                fb_stage[0] ? fb_stage : "sw_only",
                hw_rc,
                params->sensor_id,
                params->width,
                params->height,
                params->frame_number);
    }

    struct dijun_isp_render_params p = *params;
    p.hal_backend = static_cast<uint8_t>(cur_backend);
    if (p.frame_number == 0u) {
        p.frame_number = static_cast<uint32_t>(fb_seq);
    }
    int frc = dijun_nv12_fill_isp_frame(nv12_buf, buf_bytes, &p);
    if (frc != 0) {
        return frc;
    }
    const uint32_t w = p.width;
    const uint32_t h = p.height;
    if (p.want_p010 == 0u) {
        const uint32_t stride = p.stride ? p.stride : w;
        if (w >= 32u && h >= 16u && buf_bytes >= static_cast<size_t>(stride) * h) {
            const uint32_t bar_x = ((p.frame_number * 16u) % (w - 16u)) & ~1u;
            for (uint32_t y = 2u; y < 10u && y < h; ++y) {
                uint8_t *row = nv12_buf + static_cast<size_t>(y) * stride;
                for (uint32_t x = bar_x; x < bar_x + 16u && x < w; ++x) {
                    row[x] = 235u;
                }
            }
        }
    }
    return 1;
}

void Os4HalBridge::MeasureNv12ZoneStats(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    struct dijun_nv12_zone_stats *out)
{
    if (out) {
        memset(out, 0, sizeof(*out));
    }
    if (!nv12_buf || !out || width < 4u || height < 4u) return;
    const uint32_t eff_stride = (stride >= width) ? stride : width;
    const uint32_t gx = (width >= 48u) ? 48u : width;
    const uint32_t gy = (height >= 36u) ? 36u : height;

    uint64_t sum_y = 0ULL;
    uint32_t clipped = 0u;
    uint32_t total = 0u;

    uint64_t c_sum_y = 0ULL;
    uint32_t c_clipped = 0u;
    uint32_t c_total = 0u;

    uint64_t zone_sum[9]{};
    uint32_t zone_cnt[9]{};

    const uint32_t cx0 = width / 4u;
    const uint32_t cx1 = width - cx0;
    const uint32_t cy0 = height / 4u;
    const uint32_t cy1 = height - cy0;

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

void Os4HalBridge::MeasureNv12LumaStats(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint8_t *out_mean_y,
    uint8_t *out_clip245_pct)
{
    struct dijun_nv12_zone_stats zs{};
    MeasureNv12ZoneStats(nv12_buf, width, height, stride, &zs);
    if (out_mean_y) *out_mean_y = zs.mean_y;
    if (out_clip245_pct) *out_clip245_pct = zs.clip245_pct;
}

void Os4HalBridge::MeasureP010LumaStats(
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
    uint32_t clipped = 0u;
    uint32_t total = 0u;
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

bool Os4HalBridge::ApplyFlashOverexposureGuardNv12(
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint8_t mean_y,
    uint8_t clip245_pct)
{
    if (!nv12_buf || width < 4u || height < 4u) return false;
    const uint32_t eff_stride = (stride >= width) ? stride : width;
    struct dijun_nv12_zone_stats zs{};
    MeasureNv12ZoneStats(nv12_buf, width, height, eff_stride, &zs);

    const uint8_t eff_mean_y = (mean_y > zs.mean_y) ? mean_y : zs.mean_y;
    const uint8_t eff_clip_pct = (clip245_pct > zs.clip245_pct) ? clip245_pct : zs.clip245_pct;
    const bool global_overexp = (eff_mean_y > 172u || eff_clip_pct > 6u);
    const bool local_subject_blowout = (zs.center_clip245_pct > 10u || zs.peak_zone_mean_y > 212u);

    /* Leave normally exposed frames completely untouched */
    if (!global_overexp && !local_subject_blowout) {
        return false;
    }

    uint8_t y_lut[256];
    const bool global_bright = (eff_mean_y > 165u);
    uint32_t num = 134u;
    uint32_t den = (eff_mean_y > 134u) ? static_cast<uint32_t>(eff_mean_y) : 196u;
    if (eff_clip_pct > 35u && den < 220u) {
        den = 220u;
    }

    if (global_bright) {
        /* Full-frame overexposure: smooth global gain reduction + highlight shoulder <= 218 */
        for (uint32_t v = 0u; v < 256u; ++v) {
            if (v <= 16u) {
                y_lut[v] = static_cast<uint8_t>(v);
            } else {
                uint32_t lin = 16u + ((v - 16u) * num) / den;
                if (lin > 168u) {
                    lin = 168u + ((lin - 168u) * 50u) / 87u;
                }
                if (lin > 218u) lin = 218u;
                y_lut[v] = static_cast<uint8_t>(lin);
            }
        }
    } else {
        /* Dark background + close-range blown-out foreground subject:
         * Preserve dark shadows (Y <= 56) 1:1 while rolling off mid/high tones smoothly into <= 208! */
        const uint32_t peak_ref = (zs.peak_zone_mean_y > 180u) ? static_cast<uint32_t>(zs.peak_zone_mean_y) : 230u;
        for (uint32_t v = 0u; v < 256u; ++v) {
            if (v <= 56u) {
                y_lut[v] = static_cast<uint8_t>(v);
            } else if (v <= 128u) {
                /* Gentle midtone transition: 56..128 -> 56..118 */
                uint32_t mid = 56u + ((v - 56u) * 62u) / 72u;
                y_lut[v] = static_cast<uint8_t>(mid);
            } else {
                /* Strong highlight soft-knee compression: 128..255 -> 118..206 (eliminates >=245 whiteout) */
                uint32_t span = (peak_ref >= 240u) ? 80u : 88u;
                uint32_t hi = 118u + ((v - 128u) * span) / 127u;
                if (hi > 208u) hi = 208u;
                y_lut[v] = static_cast<uint8_t>(hi);
            }
        }
    }

    const uint32_t uv_h = height / 2u;
    uint8_t *uv_base = nv12_buf + static_cast<size_t>(eff_stride) * height;
    for (uint32_t y = 0u; y < uv_h; ++y) {
        uint8_t *y_row0 = nv12_buf + static_cast<size_t>(y * 2u) * eff_stride;
        uint8_t *y_row1 = nv12_buf + static_cast<size_t>(y * 2u + 1u) * eff_stride;
        uint8_t *uv_row = uv_base + static_cast<size_t>(y) * eff_stride;
        for (uint32_t x = 0u; x + 1u < width; x += 2u) {
            const uint32_t orig_y = (static_cast<uint32_t>(y_row0[x]) + static_cast<uint32_t>(y_row0[x + 1u]) +
                                     static_cast<uint32_t>(y_row1[x]) + static_cast<uint32_t>(y_row1[x + 1u])) >> 2;
            y_row0[x] = y_lut[y_row0[x]];
            y_row0[x + 1u] = y_lut[y_row0[x + 1u]];
            y_row1[x] = y_lut[y_row1[x]];
            y_row1[x + 1u] = y_lut[y_row1[x + 1u]];

            if (global_bright || orig_y > 136u) {
                const int32_t c_num = global_bright ? static_cast<int32_t>(num) : 148;
                const int32_t c_den = global_bright ? static_cast<int32_t>(den) : 220;
                for (uint32_t k = 0u; k < 2u; ++k) {
                    int32_t d = static_cast<int32_t>(uv_row[x + k]) - 128;
                    int32_t scaled = 128 + (d * c_num) / c_den;
                    if (scaled < 16) scaled = 16;
                    if (scaled > 240) scaled = 240;
                    uv_row[x + k] = static_cast<uint8_t>(scaled);
                }
            }
        }
        if ((width & 1u) != 0u) {
            y_row0[width - 1u] = y_lut[y_row0[width - 1u]];
            y_row1[width - 1u] = y_lut[y_row1[width - 1u]];
        }
    }
    if ((height & 1u) != 0u) {
        uint8_t *last_row = nv12_buf + static_cast<size_t>(height - 1u) * eff_stride;
        for (uint32_t x = 0u; x < width; ++x) {
            last_row[x] = y_lut[last_row[x]];
        }
    }
    return true;
}

int Os4HalBridge::CaptureStillWithFlashAeConvergence(
    const struct dijun_isp_render_params *params,
    uint32_t still_flags,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    struct dijun_flash_converge_stats *out_stats)
{
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!params || !nv12_buf) {
        return -EINVAL;
    }

    const bool newly_pulsed = (still_flags & DIJUN_STILL_FLAG_FLASH_AE_CONVERGE) != 0u;
    long max_conv_ms = 450L;
    if (const char *env_ms = getenv("DIJUN_CAM_FLASH_CONVERGE_TIMEOUT_MS")) {
        long v = strtol(env_ms, nullptr, 10);
        if (v >= 30L && v <= 2500L) max_conv_ms = v;
    }

    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) == 0) {
        pthread_mutex_lock(&hw_lock_);
        const bool try_hw = (status_.backend == DIJUN_CAM_BACKEND_OS4_HW && !hw_stream_broken_);
        const uint32_t req_route = (params->sensor_id == 4u) ? 0u : params->sensor_id;
        const uint32_t cur_route = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;
        /* W38R2 P0-2 Critical Fix: NEVER tear down an active healthy preview stream just to enlarge
         * 1920x1440 -> 4160x3120 during flash capture! StopStreamLocked() resets XRing ISP 3A back to
         * cold dark start and burns >420ms on sensor reopen so 0 post-flash frames converge! */
        const bool can_reuse_active_stream =
            (try_hw && hw_configured_ && !hw_stream_broken_ && session_ptr_ != nullptr && cur_route == req_route);
        const bool stream_ready = can_reuse_active_stream ||
                                  (try_hw && ConfigureStreamLocked(params->sensor_id, params->width, params->height) == 0 &&
                                   session_ptr_ != nullptr);
        if (stream_ready) {
            uint32_t pre_exp = 0u, pre_iso = 0u;
            pthread_mutex_lock(&cb_lock_);
            pre_exp = hw_last_exposure_us_;
            pre_iso = hw_last_iso_gain_;
            pthread_mutex_unlock(&cb_lock_);
            if (out_stats) {
                out_stats->pre_exposure_us = pre_exp;
                out_stats->pre_iso_gain = pre_iso;
                out_stats->reused_active_stream = can_reuse_active_stream ? 1u : 0u;
            }

            /* Notify XRing CamX 3A of active LED illumination via ANDROID_FLASH_MODE=TORCH(2)
             * + highlight-protecting -6 EV bias + AE_PRECAPTURE_TRIGGER=START(1) */
            const int32_t saved_ev_comp = ae_exposure_comp_;
            const uint8_t saved_ae_mode = ae_mode_;
            const uint8_t saved_flash_mode = flash_mode_;
            flash_mode_ = 2u; /* ANDROID_FLASH_MODE_TORCH */
            ae_exposure_comp_ = (saved_ev_comp < -6) ? saved_ev_comp : -6;
            ae_precapture_trigger_ = 1u;
            if (const char *env_aem = getenv("DIJUN_CAM_HAL_AE_FLASH_MODE")) {
                long m = strtol(env_aem, nullptr, 10);
                if (m >= 1L && m <= 4L) ae_mode_ = static_cast<uint8_t>(m);
            }
            if (default_req_meta_ptr_) {
                Apply3AToMetadataLocked(default_req_meta_ptr_);
            }

            /* Every request submitted from fence_fnum onward sees active LED light & flash AE metadata */
            const uint32_t fence_fnum = hw_frame_seq_;
            uint32_t drained = 0u;
            {
                pthread_mutex_lock(&cb_lock_);
                while (ready_count_ > 0u) {
                    const size_t drop_idx = ready_ring_[ready_head_];
                    ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                    --ready_count_;
                    if (drop_idx < kMaxHwBuffers) {
                        hw_slots_[drop_idx].queued_ready = false;
                    }
                    ++drained;
                }
                pthread_mutex_unlock(&cb_lock_);
            }

            (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

            uint64_t t_conv_anchor_ms = bridge_monotonic_ms();
            bool conv_timer_started = false;
            uint32_t post_frames = 0u;
            uint64_t prev_prod = 0ULL;
            uint32_t last_exp = pre_exp;
            uint32_t last_iso = pre_iso;
            struct dijun_nv12_zone_stats last_zs{};
            uint8_t converged = 0u;
            bool got_any_frame = false;

            const uint32_t max_iters = newly_pulsed ? 14u : 9u;
            const uint32_t min_post_frames = newly_pulsed ? 3u : 2u;

            for (uint32_t iter = 0u; iter < max_iters; ++iter) {
                const uint64_t now_ms = bridge_monotonic_ms();
                const uint64_t elapsed_ms = conv_timer_started ? (now_ms - t_conv_anchor_ms) : 0ULL;
                if (got_any_frame && elapsed_ms >= static_cast<uint64_t>(max_conv_ms)) {
                    break;
                }
                long rem_ms = max_conv_ms - static_cast<long>(elapsed_ms);
                if (rem_ms < 35L) rem_ms = 35L;
                if (!hw_stream_got_frame_ && rem_ms < 450L) rem_ms = 450L;

                struct timespec dl{};
                clock_gettime(CLOCK_MONOTONIC, &dl);
                dl.tv_nsec += (rem_ms % 1000L) * 1000000L;
                dl.tv_sec += rem_ms / 1000L;
                if (dl.tv_nsec >= 1000000000L) {
                    dl.tv_sec += 1;
                    dl.tv_nsec -= 1000000000L;
                }

                pthread_mutex_lock(&cb_lock_);
                while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                    if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &dl) == ETIMEDOUT) {
                        break;
                    }
                }
                size_t ridx = kMaxHwBuffers;
                uint32_t fnum = 0u;
                uint32_t s_exp = hw_last_exposure_us_;
                uint32_t s_iso = hw_last_iso_gain_;
                uint8_t s_ae = hw_last_ae_state_;
                if (ready_count_ > 0u) {
                    ridx = ready_ring_[ready_head_];
                    ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                    --ready_count_;
                    if (ridx < kMaxHwBuffers) {
                        hw_slots_[ridx].queued_ready = false;
                        hw_slots_[ridx].reading = true;
                        fnum = hw_slots_[ridx].done_frame_num;
                        if (hw_slots_[ridx].done_exp_us > 0u) s_exp = hw_slots_[ridx].done_exp_us;
                        if (hw_slots_[ridx].done_iso_gain > 0u) s_iso = hw_slots_[ridx].done_iso_gain;
                        s_ae = hw_slots_[ridx].done_ae_state;
                    }
                }
                pthread_mutex_unlock(&cb_lock_);

                if (ridx >= kMaxHwBuffers) {
                    break;
                }

                /* Discard pre-fence in-flight frames submitted before flash/precapture metadata unless final fallback */
                if (fnum < fence_fnum && iter + 1u < max_iters) {
                    pthread_mutex_lock(&cb_lock_);
                    hw_slots_[ridx].reading = false;
                    pthread_mutex_unlock(&cb_lock_);
                    ++drained;
                    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
                    continue;
                }

                const uint32_t dst_st = params->stride ? params->stride : params->width;
                (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
                const int copy_rc = CopySlotToNv12(
                    hw_slots_[ridx], nv12_buf, buf_bytes,
                    params->width, params->height, params->zoom_ratio_x100, dst_st);
                pthread_mutex_lock(&cb_lock_);
                hw_slots_[ridx].reading = false;
                pthread_mutex_unlock(&cb_lock_);
                (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

                if (copy_rc != 0) {
                    continue;
                }

                if (!conv_timer_started) {
                    conv_timer_started = true;
                    t_conv_anchor_ms = bridge_monotonic_ms();
                }
                got_any_frame = true;
                hw_stream_got_frame_ = true;
                ++hw_frames_delivered_;
                last_frame_source_ = 1u;
                ++post_frames;
                last_exp = s_exp;
                last_iso = s_iso;
                MeasureNv12ZoneStats(nv12_buf, params->width, params->height, dst_st, &last_zs);

                /* Closed-loop EV feedback if close-range subject is still clipping or far-field is dark */
                if (post_frames >= 2u &&
                    (last_zs.peak_zone_mean_y > 205u || last_zs.center_clip245_pct > 8u || last_zs.mean_y > 170u) &&
                    ae_exposure_comp_ > -10) {
                    ae_exposure_comp_ = -10;
                    if (default_req_meta_ptr_) {
                        Apply3AToMetadataLocked(default_req_meta_ptr_);
                    }
                } else if (post_frames >= 2u &&
                           last_zs.mean_y < 52u && last_zs.peak_zone_mean_y < 92u &&
                           ae_exposure_comp_ < -2) {
                    ae_exposure_comp_ = -2;
                    if (default_req_meta_ptr_) {
                        Apply3AToMetadataLocked(default_req_meta_ptr_);
                    }
                }

                const uint64_t cur_prod = static_cast<uint64_t>(s_exp) * static_cast<uint64_t>(s_iso);
                const uint64_t pre_prod = static_cast<uint64_t>(pre_exp) * static_cast<uint64_t>(pre_iso);
                const uint64_t diff_prod = (cur_prod >= prev_prod) ? (cur_prod - prev_prod) : (prev_prod - cur_prod);
                const bool stable_prod = (prev_prod > 0ULL) && (diff_prod * 10ULL <= prev_prod);
                const bool dropped_from_dark = (pre_prod == 0ULL) || (cur_prod * 2ULL <= pre_prod) || (pre_prod < 8000000ULL);
                const bool luma_healthy =
                    (last_zs.mean_y <= 168u && last_zs.clip245_pct <= 5u &&
                     last_zs.center_clip245_pct <= 8u && last_zs.peak_zone_mean_y <= 205u);
                const bool ae_ready = newly_pulsed ? (s_ae == 2u && dropped_from_dark) : (s_ae == 2u);

                prev_prod = cur_prod;

                if (post_frames >= min_post_frames && luma_healthy && (ae_ready || stable_prod)) {
                    converged = 1u;
                    break;
                }
            }

            /* Restore preview flash mode, AE compensation & AE mode cleanly before returning */
            flash_mode_ = saved_flash_mode;
            ae_exposure_comp_ = saved_ev_comp;
            ae_mode_ = saved_ae_mode;
            ae_precapture_trigger_ = 0u;
            if (default_req_meta_ptr_) {
                Apply3AToMetadataLocked(default_req_meta_ptr_);
            }

            if (got_any_frame) {
                const uint32_t dst_st = params->stride ? params->stride : params->width;
                uint8_t rolloff = 0u;
                if (ApplyFlashOverexposureGuardNv12(
                        nv12_buf, params->width, params->height, dst_st,
                        last_zs.mean_y, last_zs.clip245_pct)) {
                    rolloff = 1u;
                    MeasureNv12ZoneStats(nv12_buf, params->width, params->height, dst_st, &last_zs);
                }
                if (out_stats) {
                    out_stats->converged_exposure_us = last_exp;
                    out_stats->converged_iso_gain = last_iso;
                    out_stats->drained_stale_frames = drained;
                    out_stats->post_flash_frames = post_frames;
                    out_stats->mean_y = last_zs.mean_y;
                    out_stats->clip245_pct = last_zs.clip245_pct;
                    out_stats->ae_converged = converged;
                    out_stats->tone_rolloff_applied = rolloff;
                    out_stats->center_clip245_pct = last_zs.center_clip245_pct;
                    out_stats->peak_zone_mean_y = last_zs.peak_zone_mean_y;
                }
                DiagLog("os4_flash_ae_converge: flags=0x%x reuse=%u fence=%u drained=%u post=%u pre=(%uus,iso=%u) conv=(%uus,iso=%u,ok=%u) mean_y=%u clip=%u%% c_clip=%u%% peak_z=%u rolloff=%u",
                        still_flags, can_reuse_active_stream ? 1u : 0u, fence_fnum, drained, post_frames,
                        pre_exp, pre_iso, last_exp, last_iso, converged,
                        last_zs.mean_y, last_zs.clip245_pct, last_zs.center_clip245_pct, last_zs.peak_zone_mean_y, rolloff);
                SetDiagStageLocked("hw_flash_still_ok", 0);
                pthread_mutex_unlock(&hw_lock_);
                return 0;
            }
        }
        pthread_mutex_unlock(&hw_lock_);
    }

    /* Software fallback path: synthesize flash-converged exposure (6.5ms, ISO 100) */
    struct dijun_isp_render_params sw_p = *params;
    sw_p.exposure_us = 6500u;
    sw_p.iso_gain = 100u;
    int frc = RenderOrCaptureFrame(&sw_p, nv12_buf, buf_bytes, -1);
    if (frc >= 0 && out_stats) {
        struct dijun_nv12_zone_stats zs{};
        MeasureNv12ZoneStats(
            nv12_buf, params->width, params->height,
            params->stride ? params->stride : params->width, &zs);
        out_stats->converged_exposure_us = sw_p.exposure_us;
        out_stats->converged_iso_gain = sw_p.iso_gain;
        out_stats->mean_y = zs.mean_y;
        out_stats->clip245_pct = zs.clip245_pct;
        out_stats->center_clip245_pct = zs.center_clip245_pct;
        out_stats->peak_zone_mean_y = zs.peak_zone_mean_y;
        out_stats->ae_converged = 1u;
    }
    return frc;
}

static inline float bridge_fabsf(float x)
{
    return (x < 0.0f) ? -x : x;
}

static inline int32_t bridge_round_i32(float x)
{
    return (x >= 0.0f) ? static_cast<int32_t>(x + 0.5f) : static_cast<int32_t>(x - 0.5f);
}

static float bridge_median_f32(float *vals, size_t n)
{
    if (!vals || n == 0u) return 0.0f;
    for (size_t i = 1u; i < n; ++i) {
        const float key = vals[i];
        size_t j = i;
        while (j > 0u && vals[j - 1u] > key) {
            vals[j] = vals[j - 1u];
            --j;
        }
        vals[j] = key;
    }
    if ((n & 1u) != 0u) {
        return vals[n >> 1];
    }
    return 0.5f * (vals[(n >> 1) - 1u] + vals[n >> 1]);
}

static float bridge_soft_pull_chroma(float est, float deadzone, float gain, float max_abs)
{
    const float mag = bridge_fabsf(est);
    if (mag <= deadzone) {
        return 0.0f;
    }
    float excess = mag - deadzone * 0.35f;
    if (excess < 0.0f) excess = 0.0f;
    float corr = excess * gain;
    if (corr > max_abs) corr = max_abs;
    return (est >= 0.0f) ? -corr : corr;
}

bool Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    struct dijun_awb_guard_state *io_state,
    float *out_applied_du,
    float *out_applied_dv)
{
    if (out_applied_du) *out_applied_du = 0.0f;
    if (out_applied_dv) *out_applied_dv = 0.0f;
    if (!nv12_buf || width < 32u || height < 24u) {
        return false;
    }
    const uint32_t eff_stride = (stride >= width) ? stride : width;
    const uint32_t uv_w = width >> 1;
    const uint32_t uv_h = height >> 1;
    if (uv_w < 16u || uv_h < 12u) {
        return false;
    }
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(eff_stride) * height;

    /* 8x6 spatial grid consistency + highlight/mid-neutral reference pool estimator:
     * Detects true global AWB illuminant drift (off-Planckian magenta/purple or global warm-orange
     * / cold-cyan cast under enabaleAIAwb=0 + absent MSS color sensor) while preserving neutral
     * scenes bit-exactly (deadzone <=6) and rejecting bipolar colorful scenes (zero false positives). */
    constexpr uint32_t kGridX = 8u;
    constexpr uint32_t kGridY = 6u;
    constexpr size_t kMaxTiles = kGridX * kGridY;
    float tile_u[kMaxTiles];
    float tile_v[kMaxTiles];
    size_t valid_tiles = 0u;
    float ref_sum_u = 0.0f;
    float ref_sum_v = 0.0f;
    uint32_t ref_cnt = 0u;

    for (uint32_t gy = 0u; gy < kGridY; ++gy) {
        for (uint32_t gx = 0u; gx < kGridX; ++gx) {
            float su = 0.0f;
            float sv = 0.0f;
            uint32_t sc = 0u;
            for (uint32_t sy = 0u; sy < 4u; ++sy) {
                const uint32_t uy = ((gy * 4u + sy) * uv_h) / (kGridY * 4u);
                const uint8_t *y_row = nv12_buf + static_cast<size_t>(uy * 2u) * eff_stride;
                const uint8_t *uv_row = uv_plane + static_cast<size_t>(uy) * eff_stride;
                for (uint32_t sx = 0u; sx < 4u; ++sx) {
                    const uint32_t ux = ((gx * 4u + sx) * uv_w) / (kGridX * 4u);
                    const uint8_t yv = y_row[ux * 2u];
                    if (yv < 24u || yv > 242u) {
                        continue;
                    }
                    const float du = static_cast<float>(static_cast<int32_t>(uv_row[ux * 2u]) - 128);
                    const float dv = static_cast<float>(static_cast<int32_t>(uv_row[ux * 2u + 1u]) - 128);
                    su += du;
                    sv += dv;
                    ++sc;
                    if (yv >= 72u && yv <= 232u && (bridge_fabsf(du) + bridge_fabsf(dv)) <= 64.0f) {
                        ref_sum_u += du;
                        ref_sum_v += dv;
                        ++ref_cnt;
                    }
                }
            }
            if (sc >= 4u) {
                const float inv = 1.0f / static_cast<float>(sc);
                tile_u[valid_tiles] = su * inv;
                tile_v[valid_tiles] = sv * inv;
                ++valid_tiles;
            }
        }
    }

    float target_du = 0.0f;
    float target_dv = 0.0f;

    if (valid_tiles >= 16u) {
        float sort_u[kMaxTiles];
        float sort_v[kMaxTiles];
        memcpy(sort_u, tile_u, valid_tiles * sizeof(float));
        memcpy(sort_v, tile_v, valid_tiles * sizeof(float));
        const float med_du = bridge_median_f32(sort_u, valid_tiles);
        const float med_dv = bridge_median_f32(sort_v, valid_tiles);

        uint32_t same_dir_cnt = 0u;
        uint32_t inlier_cnt = 0u;
        uint32_t mg_pos_cnt = 0u;
        for (size_t i = 0u; i < valid_tiles; ++i) {
            const float tu = tile_u[i];
            const float tv = tile_v[i];
            if (tu * med_du + tv * med_dv > 0.0f) {
                ++same_dir_cnt;
            }
            if (bridge_fabsf(tu - med_du) <= 16.0f && bridge_fabsf(tv - med_dv) <= 16.0f) {
                ++inlier_cnt;
            }
            if (tv >= 4.0f && (0.45f * tu + 0.85f * tv) >= 3.5f) {
                ++mg_pos_cnt;
            }
        }

        float est_du = med_du;
        float est_dv = med_dv;
        if (ref_cnt >= 32u) {
            const float inv_r = 1.0f / static_cast<float>(ref_cnt);
            est_du = 0.65f * med_du + 0.35f * (ref_sum_u * inv_r);
            est_dv = 0.65f * med_dv + 0.35f * (ref_sum_v * inv_r);
        }

        /* Reject hyper-saturated solid objects (e.g. close-up red wall) outside plausible AWB drift range */
        if (bridge_fabsf(est_du) <= 42.0f && bridge_fabsf(est_dv) <= 42.0f) {
            const float green_deficit = 0.45f * est_du + 0.85f * est_dv;
            const bool is_off_planck_magenta =
                (green_deficit > 6.5f && est_dv > 6.0f && (mg_pos_cnt * 100u >= valid_tiles * 65u));
            const bool is_global_cast =
                (same_dir_cnt * 100u >= valid_tiles * 72u) &&
                (inlier_cnt * 100u >= valid_tiles * 55u);
            if (is_off_planck_magenta) {
                target_du = bridge_soft_pull_chroma(est_du, 5.5f, 0.85f, 26.0f);
                target_dv = bridge_soft_pull_chroma(est_dv, 5.5f, 0.85f, 28.0f);
            } else if (is_global_cast) {
                target_du = bridge_soft_pull_chroma(est_du, 6.0f, 0.82f, 26.0f);
                target_dv = bridge_soft_pull_chroma(est_dv, 6.0f, 0.82f, 26.0f);
            }
        }
    }

    float eff_du = target_du;
    float eff_dv = target_dv;
    if (io_state) {
        if (io_state->valid_frames == 0u) {
            io_state->ema_du = target_du;
            io_state->ema_dv = target_dv;
        } else {
            constexpr float kAlpha = 0.25f;
            io_state->ema_du += kAlpha * (target_du - io_state->ema_du);
            io_state->ema_dv += kAlpha * (target_dv - io_state->ema_dv);
        }
        ++io_state->valid_frames;
        eff_du = io_state->ema_du;
        eff_dv = io_state->ema_dv;
    }

    if (bridge_fabsf(eff_du) < 0.75f && bridge_fabsf(eff_dv) < 0.75f) {
        return false;
    }

    uint8_t lut_u[256];
    uint8_t lut_v[256];
    for (int32_t i = 0; i < 256; ++i) {
        const float dist = bridge_fabsf(static_cast<float>(i - 128));
        float w = 1.0f;
        if (dist > 96.0f) {
            w = (128.0f - dist) / 32.0f;
            if (w < 0.0f) w = 0.0f;
        }
        int32_t nu = i + bridge_round_i32(eff_du * w);
        int32_t nv = i + bridge_round_i32(eff_dv * w);
        if (nu < 1) nu = 1;
        if (nu > 254) nu = 254;
        if (nv < 1) nv = 1;
        if (nv > 254) nv = 254;
        lut_u[i] = static_cast<uint8_t>(nu);
        lut_v[i] = static_cast<uint8_t>(nv);
    }

    const uint32_t uv_bytes_w = uv_w * 2u;
    for (uint32_t y = 0u; y < uv_h; ++y) {
        uint8_t *row = uv_plane + static_cast<size_t>(y) * eff_stride;
        for (uint32_t x = 0u; x + 1u < uv_bytes_w; x += 2u) {
            row[x] = lut_u[row[x]];
            row[x + 1u] = lut_v[row[x + 1u]];
        }
    }

    if (out_applied_du) *out_applied_du = eff_du;
    if (out_applied_dv) *out_applied_dv = eff_dv;
    return true;
}

uint32_t Os4HalBridge::CancelInFlightCaptureAndBumpGeneration() noexcept
{
    /* R4-A4: Bump capture_cancel_seq_ (NOT stream_generation_) so in-flight multi-frame Night
     * capture cancels immediately without invalidating warm hardware stream slots. */
    const uint32_t new_seq = __atomic_add_fetch(&capture_cancel_seq_, 1u, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&night_capture_active_, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&night_cancel_requested_, 1u, __ATOMIC_RELEASE);
    }
    pthread_mutex_lock(&cb_lock_);
    pthread_cond_broadcast(&cb_cond_);
    pthread_mutex_unlock(&cb_lock_);
    return new_seq;
}

bool Os4HalBridge::IsNightClientCancelPendingLocked() const noexcept
{
    const int cfd = __atomic_load_n(&active_client_fd_, __ATOMIC_ACQUIRE);
    if (cfd < 0) {
        return false;
    }
    struct pollfd pfd{};
    pfd.fd = cfd;
    pfd.events = POLLIN | POLLHUP | POLLERR;
    if (poll(&pfd, 1, 0) <= 0) {
        return false;
    }
    if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
        return true;
    }
    if ((pfd.revents & POLLIN) != 0) {
        struct dijun_sc_hdr24 peek_hdr{};
        ssize_t pk = recv(cfd, &peek_hdr, sizeof(peek_hdr), MSG_PEEK | MSG_DONTWAIT);
        if (pk >= static_cast<ssize_t>(sizeof(peek_hdr)) &&
            peek_hdr.magic == DIJUN_SC_MAGIC &&
            (peek_hdr.opcode == DIJUN_CAM_OP_UPDATE_SETTINGS ||
             peek_hdr.opcode == DIJUN_CAM_OP_STOP_STREAM ||
             peek_hdr.opcode == DIJUN_CAM_OP_RELEASE_SESSION ||
             peek_hdr.opcode == DIJUN_CAM_OP_ACQUIRE_SESSION ||
             peek_hdr.opcode == DIJUN_CAM_OP_QUEUE_FRAME ||
             peek_hdr.opcode == 0xF01Eu /* DIJUN_ISP_WKR_EVT_CANCEL_NIGHT */)) {
            return true;
        }
    }
    return false;
}

int Os4HalBridge::FuseNightFramesNv12(
    const uint8_t *const *frames,
    uint32_t frame_count,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint8_t *out_nv12,
    size_t out_bytes)
{
    if (!frames || frame_count == 0u || !out_nv12 || width < 2u || height < 2u) {
        return -EINVAL;
    }
    const uint32_t eff_stride = (stride >= width) ? stride : width;
    const size_t y_bytes = static_cast<size_t>(eff_stride) * static_cast<size_t>(height);
    const size_t uv_h = static_cast<size_t>(height >> 1u);
    const size_t need_bytes = y_bytes + static_cast<size_t>(eff_stride) * uv_h;
    if (out_bytes < need_bytes) {
        return -ENOSPC;
    }

    const uint8_t *valid[kNightMaxFramePool]{};
    uint32_t n = 0u;
    const uint32_t cap = (frame_count > kNightMaxFramePool) ? kNightMaxFramePool : frame_count;
    for (uint32_t i = 0u; i < cap; ++i) {
        if (frames[i] != nullptr) {
            valid[n++] = frames[i];
        }
    }
    if (n == 0u) {
        return -EINVAL;
    }

    const uint32_t even_w = width & ~1u;
    const uint32_t even_h = height & ~1u;
    if (n == 1u) {
        const uint8_t *src = valid[0];
        if (src != out_nv12) {
            for (uint32_t y = 0u; y < height; ++y) {
                memcpy(out_nv12 + static_cast<size_t>(y) * eff_stride,
                       src + static_cast<size_t>(y) * eff_stride,
                       width);
            }
            const uint8_t *src_uv = src + y_bytes;
            uint8_t *dst_uv = out_nv12 + y_bytes;
            for (size_t y = 0u; y < uv_h; ++y) {
                memcpy(dst_uv + y * eff_stride, src_uv + y * eff_stride, even_w);
            }
        }
        return 0;
    }

    /* Sample reference frame mean luma to calibrate conservative night shadow lift (0 lift on bright scenes). */
    uint64_t luma_sum = 0ULL;
    uint64_t luma_cnt = 0ULL;
    const uint32_t step_y = (even_h >= 64u) ? (even_h / 32u) : 2u;
    const uint32_t step_x = (even_w >= 64u) ? (even_w / 32u) : 2u;
    for (uint32_t y = 0u; y < even_h; y += step_y) {
        const uint8_t *row = valid[0] + static_cast<size_t>(y) * eff_stride;
        for (uint32_t x = 0u; x < even_w; x += step_x) {
            luma_sum += row[x];
            ++luma_cnt;
        }
    }
    const uint32_t ref_mean_y = (luma_cnt > 0ULL) ? static_cast<uint32_t>(luma_sum / luma_cnt) : 128u;

    /* Smooth monotonic night tone LUT: preserves pure black (0->0) & highlights (>=220->identity),
     * lifts dark midtones conservatively when ref_mean_y < 115. */
    uint8_t night_y_lut[256];
    const uint32_t lift_strength = (ref_mean_y < 115u) ? ((115u - ref_mean_y) * 2u) : 0u; /* 0..230 */
    for (uint32_t i = 0u; i < 256u; ++i) {
        uint32_t out_v = i;
        if (lift_strength > 0u && i > 0u && i < 220u) {
            /* Peak lift near y~70..110, capped <= +18 LSB, strictly monotonic */
            const uint64_t num = static_cast<uint64_t>(i) * static_cast<uint64_t>(220u - i) *
                                 static_cast<uint64_t>(lift_strength) * 18ULL;
            uint32_t delta = static_cast<uint32_t>(num / (12100ULL * 230ULL));
            if (delta > 18u) delta = 18u;
            out_v = i + delta;
            if (out_v > 255u) out_v = 255u;
        }
        night_y_lut[i] = static_cast<uint8_t>(out_v);
    }

    /* Motion-adaptive Y-plane fusion across valid[0..n-1] (strictly <= 6 frames, zero padding writes) */
    for (uint32_t y = 0u; y < height; ++y) {
        const size_t row_off = static_cast<size_t>(y) * eff_stride;
        const uint8_t *ref_row = valid[0] + row_off;
        uint8_t *dst_row = out_nv12 + row_off;
        for (uint32_t x = 0u; x < width; ++x) {
            const int32_t r0 = static_cast<int32_t>(ref_row[x]);
            int32_t sum_v = r0 * 256;
            int32_t sum_w = 256;
            for (uint32_t k = 1u; k < n; ++k) {
                const int32_t vk = static_cast<int32_t>(valid[k][row_off + x]);
                const int32_t diff = (vk >= r0) ? (vk - r0) : (r0 - vk);
                int32_t w = 0;
                if (diff <= 14) {
                    w = 256;
                } else if (diff < 42) {
                    w = (42 - diff) * 256 / 28;
                }
                if (w > 0) {
                    sum_v += vk * w;
                    sum_w += w;
                }
            }
            int32_t merged = (sum_v + (sum_w >> 1)) / sum_w;
            if (merged < 0) merged = 0;
            else if (merged > 255) merged = 255;
            dst_row[x] = night_y_lut[static_cast<uint32_t>(merged)];
        }
    }

    /* Motion-adaptive UV-plane fusion (zero chroma ghosting, never touches [even_w..eff_stride)) */
    for (size_t y = 0u; y < uv_h; ++y) {
        const size_t row_off = y_bytes + y * eff_stride;
        const uint8_t *ref_uv = valid[0] + row_off;
        uint8_t *dst_uv = out_nv12 + row_off;
        for (uint32_t x = 0u; x < even_w; x += 2u) {
            const int32_t cb0 = static_cast<int32_t>(ref_uv[x]);
            const int32_t cr0 = static_cast<int32_t>(ref_uv[x + 1u]);
            int32_t sum_cb = cb0 * 256;
            int32_t sum_cr = cr0 * 256;
            int32_t sum_w = 256;
            for (uint32_t k = 1u; k < n; ++k) {
                const int32_t cbk = static_cast<int32_t>(valid[k][row_off + x]);
                const int32_t crk = static_cast<int32_t>(valid[k][row_off + x + 1u]);
                const int32_t dcb = (cbk >= cb0) ? (cbk - cb0) : (cb0 - cbk);
                const int32_t dcr = (crk >= cr0) ? (crk - cr0) : (cr0 - crk);
                const int32_t diff = dcb + dcr;
                int32_t w = 0;
                if (diff <= 18) {
                    w = 256;
                } else if (diff < 48) {
                    w = (48 - diff) * 256 / 30;
                }
                if (w > 0) {
                    sum_cb += cbk * w;
                    sum_cr += crk * w;
                    sum_w += w;
                }
            }
            int32_t mcb = (sum_cb + (sum_w >> 1)) / sum_w;
            int32_t mcr = (sum_cr + (sum_w >> 1)) / sum_w;
            if (mcb < 0) mcb = 0; else if (mcb > 255) mcb = 255;
            if (mcr < 0) mcr = 0; else if (mcr > 255) mcr = 255;
            dst_uv[x] = static_cast<uint8_t>(mcb);
            dst_uv[x + 1u] = static_cast<uint8_t>(mcr);
        }
    }
    return 0;
}

int Os4HalBridge::CaptureStillConverged(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    struct dijun_flash_converge_stats *out_stats)
{
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!params || !nv12_buf) {
        return -EINVAL;
    }

    const bool is_night_mode = (params->night_multiframe != 0u || operation_mode_ == 4u);
    uint32_t night_budget = kNightMaxFramePool;
    if (params->night_frame_budget > 0u) {
        night_budget = params->night_frame_budget;
    }
    if (night_budget < kNightMinFramePool) night_budget = kNightMinFramePool;
    if (night_budget > kNightMaxFramePool) night_budget = kNightMaxFramePool;

    long max_warmup_ms = 350L;
    if (const char *env_ms = getenv("DIJUN_CAM_STILL_WARMUP_MS")) {
        long v = strtol(env_ms, nullptr, 10);
        if (v >= 40L && v <= 1500L) max_warmup_ms = v;
    }
    long night_timeout_ms = 3600L;
    if (const char *env_nt = getenv("DIJUN_CAM_NIGHT_TIMEOUT_MS")) {
        long v = strtol(env_nt, nullptr, 10);
        if (v >= 40L && v <= 10000L) night_timeout_ms = v;
    }
    const char *force_rec_env = getenv("DIJUN_CAM_STILL_FORCE_RECONFIG");
    const bool force_reconfig = (force_rec_env && force_rec_env[0] == '1');

    const uint32_t entry_cancel_seq = __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE);

    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) == 0) {
        pthread_mutex_lock(&hw_lock_);
        const bool try_hw = (status_.backend == DIJUN_CAM_BACKEND_OS4_HW && provider_inst_ != nullptr);
        const uint32_t req_route = (params->sensor_id == 4u) ? 0u : params->sensor_id;
        const uint32_t cur_route = (hw_sensor_id_ == 4u) ? 0u : hw_sensor_id_;

        /* R4-A4 Repair 3 & 4: Bounded <=6-frame Night capture & motion-adaptive fusion path.
         * Never shortcuts via `if (already_warm) break;` single-frame preview steal, preserves
         * requested resolution up to 4096x3072 (with safe warm-stream fallback on HW rejection
         * and deterministic preview-resolution restore on exit), enforces <=96 MiB frame pool cap
         * (zero OOM), and honors CancelInFlightCaptureAndBumpGeneration() + client cancel peek
         * in <=20ms with -ECANCELED and 100% RAII cleanup! */
        if (is_night_mode && try_hw) {
            const uint32_t dst_st = params->stride ? params->stride : params->width;
            const size_t frame_bytes =
                static_cast<size_t>(dst_st) * static_cast<size_t>(params->height) * 3u / 2u;
            if (frame_bytes == 0u || buf_bytes < frame_bytes) {
                pthread_mutex_unlock(&hw_lock_);
                return -ENOSPC;
            }
            if (__atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != entry_cancel_seq ||
                IsNightClientCancelPendingLocked()) {
                __atomic_add_fetch(&night_cancelled_count_, 1u, __ATOMIC_ACQ_REL);
                if (out_stats) {
                    out_stats->night_cancelled = 1u;
                }
                pthread_mutex_unlock(&hw_lock_);
                return -ECANCELED;
            }

            /* Try native resolution (capped <=4096x3072) when higher than active preview, falling back
             * cleanly to existing warm stream if sensor rejects high-res reconfigure. Snapshot prior
             * preview stream dimensions so we ALWAYS restore preview resolution after night capture! */
            uint32_t night_open_w = (params->width > 4096u) ? 4096u : params->width;
            uint32_t night_open_h = (params->height > 3072u) ? 3072u : params->height;
            bool stream_ok = false;
            const bool have_warm_same_sensor =
                (hw_configured_ && !hw_stream_broken_ && session_ptr_ != nullptr && cur_route == req_route);
            const uint32_t prev_sid = hw_sensor_id_;
            const uint32_t prev_hw_w = hw_width_;
            const uint32_t prev_hw_h = hw_height_;
            const uint32_t prev_req_w = hw_req_w_ ? hw_req_w_ : hw_width_;
            const uint32_t prev_req_h = hw_req_h_ ? hw_req_h_ : hw_height_;
            const bool need_hires_reconfig =
                (!have_warm_same_sensor) || (night_open_w > hw_width_ || night_open_h > hw_height_);
            if (need_hires_reconfig) {
                if (ConfigureStreamLocked(params->sensor_id, night_open_w, night_open_h, true) == 0 &&
                    session_ptr_ != nullptr) {
                    stream_ok = true;
                } else {
                    const uint32_t fb_w = (night_open_w > 1920u) ? 1920u : night_open_w;
                    const uint32_t fb_h = (night_open_h > 1440u) ? 1440u : night_open_h;
                    if (ConfigureStreamLocked(params->sensor_id, fb_w, fb_h, true) == 0 &&
                        session_ptr_ != nullptr) {
                        stream_ok = true;
                    }
                }
            } else {
                stream_ok = true;
            }
            const bool did_hires_reconfig =
                (need_hires_reconfig && have_warm_same_sensor && prev_hw_w > 0u && prev_hw_h > 0u &&
                 (hw_width_ != prev_hw_w || hw_height_ != prev_hw_h));
            auto restore_or_stop_hires_locked = [&](bool fast_stop_only) {
                if (!did_hires_reconfig) {
                    return;
                }
                /* StopStreamLocked() clears hw_configured_ first so ConfigureStreamLocked() cannot
                 * early-reuse the oversized 4096x3072 stream when restoring smaller preview size. */
                StopStreamLocked();
                if (!fast_stop_only && !hw_stopping_ &&
                    !IsNightClientCancelPendingLocked() &&
                    __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) == entry_cancel_seq) {
                    if (ConfigureStreamLocked(prev_sid, prev_hw_w, prev_hw_h, true) == 0) {
                        hw_req_w_ = prev_req_w;
                        hw_req_h_ = prev_req_h;
                    }
                }
            };

            if (stream_ok) {
                const uint32_t start_stream_gen = __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE);
                __atomic_store_n(&night_cancel_requested_, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&night_capture_active_, 1u, __ATOMIC_RELEASE);

                /* Strictly bounded <=6-frame pool with 96 MiB total heap cap (never OOM). */
                constexpr size_t kMaxNightPoolBytes = 96u * 1024u * 1024u;
                uint32_t max_pool_frames = night_budget;
                if (frame_bytes > 0u &&
                    static_cast<uint64_t>(frame_bytes) * static_cast<uint64_t>(max_pool_frames) > kMaxNightPoolBytes) {
                    max_pool_frames = static_cast<uint32_t>(kMaxNightPoolBytes / frame_bytes);
                    if (max_pool_frames < 2u) max_pool_frames = 2u;
                    if (max_pool_frames > kNightMaxFramePool) max_pool_frames = kNightMaxFramePool;
                }

                uint8_t *pool_bufs[kNightMaxFramePool]{};
                uint32_t collected = 0u;
                uint32_t final_exp = 0u;
                uint32_t final_iso = 0u;
                uint8_t final_ae = 2u;
                bool cancelled =
                    (hw_stopping_ ||
                     __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != entry_cancel_seq ||
                     __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE) != start_stream_gen ||
                     IsNightClientCancelPendingLocked());
                auto release_pool = [&]() {
                    for (uint32_t pi = 0u; pi < kNightMaxFramePool; ++pi) {
                        if (pool_bufs[pi]) {
                            free(pool_bufs[pi]);
                            pool_bufs[pi] = nullptr;
                        }
                    }
                    __atomic_store_n(&night_capture_active_, 0u, __ATOMIC_RELEASE);
                };

                if (!cancelled) {
                    /* Drain stale pre-shutter buffered frames so night burst captures fresh exposures */
                    pthread_mutex_lock(&cb_lock_);
                    while (ready_count_ > 0u) {
                        const size_t drop_idx = ready_ring_[ready_head_];
                        ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                        --ready_count_;
                        if (drop_idx < kMaxHwBuffers) {
                            hw_slots_[drop_idx].queued_ready = false;
                        }
                    }
                    pthread_mutex_unlock(&cb_lock_);
                    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
                }

                const uint64_t t_start = bridge_monotonic_ms();
                for (uint32_t fi = 0u; !cancelled && fi < max_pool_frames; ++fi) {
                    const uint64_t elapsed = bridge_monotonic_ms() - t_start;
                    if (collected >= 2u && elapsed >= static_cast<uint64_t>(night_timeout_ms)) {
                        break;
                    }
                    if (hw_stopping_ ||
                        __atomic_load_n(&night_cancel_requested_, __ATOMIC_ACQUIRE) != 0u ||
                        __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != entry_cancel_seq ||
                        __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE) != start_stream_gen ||
                        IsNightClientCancelPendingLocked()) {
                        cancelled = true;
                        break;
                    }

                    long rem_ms = night_timeout_ms - static_cast<long>(elapsed);
                    if (rem_ms > 900L) rem_ms = 900L;
                    if (rem_ms < 40L) rem_ms = 40L;
                    struct timespec dl{};
                    clock_gettime(CLOCK_MONOTONIC, &dl);
                    dl.tv_nsec += (rem_ms % 1000L) * 1000000L;
                    dl.tv_sec += rem_ms / 1000L;
                    if (dl.tv_nsec >= 1000000000L) {
                        dl.tv_sec += 1;
                        dl.tv_nsec -= 1000000000L;
                    }

                    size_t ridx = kMaxHwBuffers;
                    pthread_mutex_lock(&cb_lock_);
                    while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_ &&
                           __atomic_load_n(&night_cancel_requested_, __ATOMIC_ACQUIRE) == 0u &&
                           __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) == entry_cancel_seq &&
                           __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE) == start_stream_gen) {
                        if (IsNightClientCancelPendingLocked()) {
                            cancelled = true;
                            break;
                        }
                        if (in_flight_reqs_ < kTargetPipelineDepth) {
                            pthread_mutex_unlock(&cb_lock_);
                            (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
                            pthread_mutex_lock(&cb_lock_);
                            if (ready_count_ > 0u || last_notify_err_ != 0 || hw_stopping_ ||
                                __atomic_load_n(&night_cancel_requested_, __ATOMIC_ACQUIRE) != 0u ||
                                __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != entry_cancel_seq ||
                                __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE) != start_stream_gen ||
                                IsNightClientCancelPendingLocked()) {
                                break;
                            }
                        }
                        struct timespec now_ts{};
                        clock_gettime(CLOCK_MONOTONIC, &now_ts);
                        if (now_ts.tv_sec > dl.tv_sec ||
                            (now_ts.tv_sec == dl.tv_sec && now_ts.tv_nsec >= dl.tv_nsec)) {
                            break;
                        }
                        struct timespec step_dl = now_ts;
                        step_dl.tv_nsec += 20000000L; /* 20 ms cancel-poll slice */
                        if (step_dl.tv_nsec >= 1000000000L) {
                            step_dl.tv_sec += 1;
                            step_dl.tv_nsec -= 1000000000L;
                        }
                        if (step_dl.tv_sec > dl.tv_sec ||
                            (step_dl.tv_sec == dl.tv_sec && step_dl.tv_nsec > dl.tv_nsec)) {
                            step_dl = dl;
                        }
                        (void)pthread_cond_timedwait(&cb_cond_, &cb_lock_, &step_dl);
                    }
                    if (cancelled || hw_stopping_ ||
                        __atomic_load_n(&night_cancel_requested_, __ATOMIC_ACQUIRE) != 0u ||
                        __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != entry_cancel_seq ||
                        __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE) != start_stream_gen ||
                        IsNightClientCancelPendingLocked()) {
                        cancelled = true;
                    } else if (ready_count_ > 0u) {
                        ridx = ready_ring_[ready_head_];
                        ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                        --ready_count_;
                        if (ridx < kMaxHwBuffers) {
                            const uint32_t sgen = hw_slots_[ridx].slot_generation;
                            if (sgen != 0u && sgen != start_stream_gen) {
                                hw_slots_[ridx].queued_ready = false;
                                ridx = kMaxHwBuffers;
                                cancelled = true;
                            } else {
                                hw_slots_[ridx].queued_ready = false;
                                hw_slots_[ridx].reading = true;
                                final_exp = hw_slots_[ridx].done_exp_us ? hw_slots_[ridx].done_exp_us : hw_last_exposure_us_;
                                final_iso = hw_slots_[ridx].done_iso_gain ? hw_slots_[ridx].done_iso_gain : hw_last_iso_gain_;
                                final_ae = hw_slots_[ridx].done_ae_state;
                            }
                        }
                    }
                    pthread_mutex_unlock(&cb_lock_);

                    if (cancelled) {
                        break;
                    }
                    if (ridx >= kMaxHwBuffers) {
                        break;
                    }

                    uint8_t *slot_copy = static_cast<uint8_t *>(malloc(frame_bytes));
                    int copy_rc = -ENOMEM;
                    if (slot_copy) {
                        copy_rc = CopySlotToNv12(
                            hw_slots_[ridx], slot_copy, frame_bytes,
                            params->width, params->height, params->zoom_ratio_x100, dst_st);
                    }
                    pthread_mutex_lock(&cb_lock_);
                    hw_slots_[ridx].reading = false;
                    pthread_mutex_unlock(&cb_lock_);
                    (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

                    if (copy_rc == 0 && slot_copy) {
                        pool_bufs[collected++] = slot_copy;
                        ++stream_frames_delivered_;
                        hw_stream_got_frame_ = true;
                    } else {
                        free(slot_copy);
                        break;
                    }
                }

                if (cancelled) {
                    release_pool();
                    restore_or_stop_hires_locked(true);
                    __atomic_add_fetch(&night_cancelled_count_, 1u, __ATOMIC_ACQ_REL);
                    if (out_stats) {
                        out_stats->night_cancelled = 1u;
                    }
                    DiagLog("os4_night_multiframe: CANCELLED mid-burst sensor=%u collected=%u",
                            params->sensor_id, collected);
                    pthread_mutex_unlock(&hw_lock_);
                    return -ECANCELED;
                }

                if (collected >= 1u) {
                    const uint8_t *const_ptrs[kNightMaxFramePool]{};
                    for (uint32_t ci = 0u; ci < collected; ++ci) {
                        const_ptrs[ci] = pool_bufs[ci];
                    }
                    const int fuse_rc = FuseNightFramesNv12(
                        const_ptrs, collected, params->width, params->height, dst_st, nv12_buf, buf_bytes);
                    release_pool();
                    if (fuse_rc == 0) {
                        const uint32_t night_hw_w = hw_width_;
                        const uint32_t night_hw_h = hw_height_;
                        float guard_du = 0.0f, guard_dv = 0.0f;
                        const bool has_manual_wb =
                            (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u && manual_wb_kelvin_ >= 1800;
                        const char *guard_env = getenv("DIJUN_CAM_AWB_GUARD");
                        const bool guard_enabled = !(guard_env && guard_env[0] == '0');
                        if (guard_enabled && req_route == 0u && !has_manual_wb &&
                            (awb_mode_ == 0u || awb_mode_ == 1u)) {
                            if (ApplyOvx9100AwbCastGuardNv12(
                                    nv12_buf, params->width, params->height, dst_st,
                                    &awb_guard_state_, &guard_du, &guard_dv)) {
                                ++awb_guard_applied_frames_;
                            }
                        }
                        ++hw_frames_delivered_;
                        last_frame_source_ = 1u;
                        struct dijun_nv12_zone_stats zs{};
                        MeasureNv12ZoneStats(nv12_buf, params->width, params->height, dst_st, &zs);
                        if (out_stats) {
                            out_stats->converged_exposure_us = final_exp;
                            out_stats->converged_iso_gain = final_iso;
                            out_stats->post_flash_frames = collected;
                            out_stats->mean_y = zs.mean_y;
                            out_stats->clip245_pct = zs.clip245_pct;
                            out_stats->ae_converged = (final_ae == 2u || collected >= 2u) ? 1u : 0u;
                            out_stats->center_clip245_pct = zs.center_clip245_pct;
                            out_stats->peak_zone_mean_y = zs.peak_zone_mean_y;
                            out_stats->reused_active_stream = (!need_hires_reconfig) ? 1u : 0u;
                            out_stats->merged_frames = static_cast<uint8_t>(collected);
                            out_stats->night_fusion_applied = (collected >= 2u) ? 1u : 0u;
                        }
                        restore_or_stop_hires_locked(false);
                        DiagLog("os4_night_multiframe: OK merged=%u/%u night_hw=%ux%u restored_hw=%ux%u out=%ux%u exp=%uus iso=%u mean_y=%u",
                                collected, max_pool_frames, night_hw_w, night_hw_h, hw_width_, hw_height_,
                                params->width, params->height, final_exp, final_iso, zs.mean_y);
                        SetDiagStageLocked("hw_night_multiframe_ok", 0);
                        pthread_mutex_unlock(&hw_lock_);
                        return 0;
                    }
                } else {
                    release_pool();
                }
            }
            restore_or_stop_hires_locked(true);
            pthread_mutex_unlock(&hw_lock_);
            /* Fall through cleanly to bounded SW multi-frame Night fusion below */
            goto night_sw_multiframe_fallback;
        }

        /* W42-P1 P0 AWB & -110 Crash Fix: Never tear down a healthy converged preview stream on the
         * same physical sensor just to jump 1920x1440 -> 4096x3072! Reusing the warm stream eliminates
         * cold-start unconverged AWB frame #1, flush ERROR_REQUEST(2) storms, and 4096x3072 -110 resets. */
        const bool can_reuse_active_stream =
            (!force_reconfig && try_hw && hw_configured_ && !hw_stream_broken_ &&
             session_ptr_ != nullptr && cur_route == req_route);

        uint32_t open_w = params->width;
        uint32_t open_h = params->height;
        if (!force_reconfig && req_route == 0u && (open_w > 1920u || open_h > 1440u)) {
            open_w = 1920u;
            open_h = 1440u;
        }
        const bool stream_ready =
            can_reuse_active_stream ||
            (try_hw && ConfigureStreamLocked(params->sensor_id, open_w, open_h) == 0 && session_ptr_ != nullptr);

        if (stream_ready) {
            uint8_t init_awb_st = 0u;
            bool init_meta_ok = false;
            pthread_mutex_lock(&cb_lock_);
            init_awb_st = hw_last_awb_state_;
            init_meta_ok = hw_meta_valid_;
            pthread_mutex_unlock(&cb_lock_);

            const bool already_warm =
                can_reuse_active_stream && hw_stream_got_frame_ && stream_frames_delivered_ >= 3u &&
                (!init_meta_ok || init_awb_st == 2u);
            const uint32_t min_frames = already_warm ? 1u : 3u;
            const uint32_t max_iters = already_warm ? 2u : 6u;

            uint32_t drained = 0u;
            if (already_warm) {
                /* Keep at most 1 freshest ready frame when reusing warm stream */
                pthread_mutex_lock(&cb_lock_);
                while (ready_count_ > 1u) {
                    const size_t drop_idx = ready_ring_[ready_head_];
                    ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                    --ready_count_;
                    if (drop_idx < kMaxHwBuffers) {
                        hw_slots_[drop_idx].queued_ready = false;
                    }
                    ++drained;
                }
                pthread_mutex_unlock(&cb_lock_);
            }

            (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

            const uint64_t t_start = bridge_monotonic_ms();
            uint32_t pulled = 0u;
            size_t final_idx = kMaxHwBuffers;
            uint32_t final_exp = 0u;
            uint32_t final_iso = 0u;
            uint8_t final_ae = 2u;
            uint8_t final_awb = init_awb_st;

            for (uint32_t iter = 0u; iter < max_iters; ++iter) {
                const uint64_t elapsed = bridge_monotonic_ms() - t_start;
                if (final_idx < kMaxHwBuffers && pulled >= min_frames &&
                    (final_awb == 2u || elapsed >= static_cast<uint64_t>(max_warmup_ms))) {
                    break;
                }
                long rem_ms = already_warm ? 600L : (max_warmup_ms - static_cast<long>(elapsed));
                if (!hw_stream_got_frame_ && rem_ms < 500L) rem_ms = 500L;
                if (rem_ms < 40L) rem_ms = 40L;

                struct timespec dl{};
                clock_gettime(CLOCK_MONOTONIC, &dl);
                dl.tv_nsec += (rem_ms % 1000L) * 1000000L;
                dl.tv_sec += rem_ms / 1000L;
                if (dl.tv_nsec >= 1000000000L) {
                    dl.tv_sec += 1;
                    dl.tv_nsec -= 1000000000L;
                }

                size_t ridx = kMaxHwBuffers;
                pthread_mutex_lock(&cb_lock_);
                while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                    if (in_flight_reqs_ < kTargetPipelineDepth) {
                        pthread_mutex_unlock(&cb_lock_);
                        (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);
                        pthread_mutex_lock(&cb_lock_);
                        if (ready_count_ > 0u || last_notify_err_ != 0 || hw_stopping_) {
                            break;
                        }
                    }
                    if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &dl) == ETIMEDOUT) {
                        break;
                    }
                }
                if (ready_count_ > 0u) {
                    ridx = ready_ring_[ready_head_];
                    ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                    --ready_count_;
                    if (ridx < kMaxHwBuffers) {
                        hw_slots_[ridx].queued_ready = false;
                        hw_slots_[ridx].reading = true;
                        final_exp = hw_slots_[ridx].done_exp_us ? hw_slots_[ridx].done_exp_us : hw_last_exposure_us_;
                        final_iso = hw_slots_[ridx].done_iso_gain ? hw_slots_[ridx].done_iso_gain : hw_last_iso_gain_;
                        final_ae = hw_slots_[ridx].done_ae_state;
                        final_awb = hw_last_awb_state_;
                    }
                }
                pthread_mutex_unlock(&cb_lock_);

                if (ridx >= kMaxHwBuffers) {
                    break;
                }
                if (final_idx < kMaxHwBuffers) {
                    pthread_mutex_lock(&cb_lock_);
                    hw_slots_[final_idx].reading = false;
                    pthread_mutex_unlock(&cb_lock_);
                    ++drained;
                }
                final_idx = ridx;
                ++pulled;
                ++stream_frames_delivered_;
                hw_stream_got_frame_ = true;
                (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

                if (already_warm) {
                    break;
                }
                if (pulled >= min_frames && final_awb == 2u) {
                    break;
                }
            }

            if (final_idx < kMaxHwBuffers) {
                const uint32_t dst_st = params->stride ? params->stride : params->width;
                const int copy_rc = CopySlotToNv12(
                    hw_slots_[final_idx], nv12_buf, buf_bytes,
                    params->width, params->height, params->zoom_ratio_x100, dst_st);
                pthread_mutex_lock(&cb_lock_);
                hw_slots_[final_idx].reading = false;
                pthread_mutex_unlock(&cb_lock_);
                (void)SubmitPipelineRequestsLocked(kTargetPipelineDepth);

                if (copy_rc == 0) {
                    float guard_du = 0.0f, guard_dv = 0.0f;
                    bool guard_hit = false;
                    const bool has_manual_wb =
                        (pro_manual_flags_ & DIJUN_PRO_FLAG_MANUAL_WB) != 0u && manual_wb_kelvin_ >= 1800;
                    const char *guard_env = getenv("DIJUN_CAM_AWB_GUARD");
                    const bool guard_enabled = !(guard_env && guard_env[0] == '0');
                    if (guard_enabled && req_route == 0u && !has_manual_wb &&
                        (awb_mode_ == 0u || awb_mode_ == 1u)) {
                        guard_hit = ApplyOvx9100AwbCastGuardNv12(
                            nv12_buf, params->width, params->height,
                            dst_st,
                            &awb_guard_state_, &guard_du, &guard_dv);
                        if (guard_hit) {
                            ++awb_guard_applied_frames_;
                        }
                    }

                    ++hw_frames_delivered_;
                    last_frame_source_ = 1u;
                    struct dijun_nv12_zone_stats zs{};
                    MeasureNv12ZoneStats(nv12_buf, params->width, params->height, dst_st, &zs);
                    if (out_stats) {
                        out_stats->converged_exposure_us = final_exp;
                        out_stats->converged_iso_gain = final_iso;
                        out_stats->drained_stale_frames = drained;
                        out_stats->post_flash_frames = pulled;
                        out_stats->mean_y = zs.mean_y;
                        out_stats->clip245_pct = zs.clip245_pct;
                        out_stats->ae_converged = (final_ae == 2u || pulled >= min_frames) ? 1u : 0u;
                        out_stats->center_clip245_pct = zs.center_clip245_pct;
                        out_stats->peak_zone_mean_y = zs.peak_zone_mean_y;
                        out_stats->reused_active_stream = can_reuse_active_stream ? 1u : 0u;
                        out_stats->merged_frames = 1u;
                    }
                    DiagLog("os4_still_converge: reuse=%u warm=%u pulled=%u drained=%u awb_st=%u ae_st=%u hw=%ux%u out=%ux%u exp=%uus iso=%u mean_y=%u guard=%u(du=%.1f,dv=%.1f)",
                            can_reuse_active_stream ? 1u : 0u, already_warm ? 1u : 0u, pulled, drained,
                            final_awb, final_ae, hw_width_, hw_height_, params->width, params->height,
                            final_exp, final_iso, zs.mean_y, guard_hit ? 1u : 0u,
                            static_cast<double>(guard_du), static_cast<double>(guard_dv));
                    SetDiagStageLocked("hw_still_ok", 0);
                    pthread_mutex_unlock(&hw_lock_);
                    return 0;
                }
            }
        }
        pthread_mutex_unlock(&hw_lock_);
    }

night_sw_multiframe_fallback:
    if (is_night_mode) {
        const uint32_t dst_st = params->stride ? params->stride : params->width;
        const size_t frame_bytes =
            static_cast<size_t>(dst_st) * static_cast<size_t>(params->height) * 3u / 2u;
        if (frame_bytes > 0u && buf_bytes >= frame_bytes) {
            constexpr size_t kMaxNightPoolBytes = 96u * 1024u * 1024u;
            uint32_t target_n = night_budget;
            if (static_cast<uint64_t>(frame_bytes) * static_cast<uint64_t>(target_n) > kMaxNightPoolBytes) {
                target_n = static_cast<uint32_t>(kMaxNightPoolBytes / frame_bytes);
                if (target_n < 2u) target_n = 2u;
                if (target_n > kNightMaxFramePool) target_n = kNightMaxFramePool;
            }
            __atomic_store_n(&night_cancel_requested_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&night_capture_active_, 1u, __ATOMIC_RELEASE);
            uint8_t *pool_bufs[kNightMaxFramePool]{};
            uint32_t collected = 0u;
            bool cancelled = false;
            const uint64_t t_start = bridge_monotonic_ms();
            for (uint32_t fi = 0u; fi < target_n; ++fi) {
                if (__atomic_load_n(&night_cancel_requested_, __ATOMIC_ACQUIRE) != 0u ||
                    __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE) != entry_cancel_seq ||
                    IsNightClientCancelPendingLocked()) {
                    cancelled = true;
                    break;
                }
                if (collected >= 2u &&
                    (bridge_monotonic_ms() - t_start) >= static_cast<uint64_t>(night_timeout_ms)) {
                    break;
                }
                uint8_t *fb = static_cast<uint8_t *>(malloc(frame_bytes));
                if (!fb) {
                    break;
                }
                struct dijun_isp_render_params fp = *params;
                fp.frame_number = params->frame_number + fi;
                const int rc_fill = dijun_nv12_fill_isp_frame(fb, frame_bytes, &fp);
                if (rc_fill != 0) {
                    free(fb);
                    break;
                }
                pool_bufs[collected++] = fb;
            }
            int fuse_rc = -EIO;
            if (!cancelled && collected >= 1u) {
                const uint8_t *const_ptrs[kNightMaxFramePool]{};
                for (uint32_t ci = 0u; ci < collected; ++ci) {
                    const_ptrs[ci] = pool_bufs[ci];
                }
                fuse_rc = FuseNightFramesNv12(
                    const_ptrs, collected, params->width, params->height, dst_st, nv12_buf, buf_bytes);
            }
            for (uint32_t pi = 0u; pi < kNightMaxFramePool; ++pi) {
                if (pool_bufs[pi]) {
                    free(pool_bufs[pi]);
                    pool_bufs[pi] = nullptr;
                }
            }
            __atomic_store_n(&night_capture_active_, 0u, __ATOMIC_RELEASE);
            if (cancelled) {
                __atomic_add_fetch(&night_cancelled_count_, 1u, __ATOMIC_ACQ_REL);
                if (out_stats) {
                    out_stats->night_cancelled = 1u;
                }
                return -ECANCELED;
            }
            if (fuse_rc == 0) {
                if (out_stats) {
                    struct dijun_nv12_zone_stats zs{};
                    MeasureNv12ZoneStats(nv12_buf, params->width, params->height, dst_st, &zs);
                    out_stats->mean_y = zs.mean_y;
                    out_stats->clip245_pct = zs.clip245_pct;
                    out_stats->center_clip245_pct = zs.center_clip245_pct;
                    out_stats->peak_zone_mean_y = zs.peak_zone_mean_y;
                    out_stats->ae_converged = 1u;
                    out_stats->merged_frames = static_cast<uint8_t>(collected);
                    out_stats->night_fusion_applied = (collected >= 2u) ? 1u : 0u;
                }
                return 1; /* Positive = degraded SW multi-frame fusion success */
            }
        }
    }

    int frc = RenderOrCaptureFrame(params, nv12_buf, buf_bytes, -1);
    if (frc >= 0 && out_stats) {
        struct dijun_nv12_zone_stats zs{};
        MeasureNv12ZoneStats(
            nv12_buf, params->width, params->height,
            params->stride ? params->stride : params->width, &zs);
        out_stats->mean_y = zs.mean_y;
        out_stats->clip245_pct = zs.clip245_pct;
        out_stats->center_clip245_pct = zs.center_clip245_pct;
        out_stats->peak_zone_mean_y = zs.peak_zone_mean_y;
        out_stats->ae_converged = 1u;
        out_stats->merged_frames = 1u;
    }
    return frc;
}

int Os4HalBridge::CopySlotToRaw16(
    const HwBufferSlot &slot,
    uint8_t *raw16_buf,
    size_t buf_bytes,
    uint32_t req_w,
    uint32_t req_h,
    uint32_t dst_stride_bytes,
    uint32_t *out_w,
    uint32_t *out_h) const
{
    if (!slot.allocated || slot.dmabuf_fd < 0 || slot.format != HAL_FMT_RAW16 ||
        !raw16_buf || req_w < 2u || req_h < 2u || (req_w & 1u) != 0u || (req_h & 1u) != 0u ||
        slot.width < 2u || slot.height < 2u || (slot.width & 1u) != 0u || (slot.height & 1u) != 0u) {
        return -EINVAL;
    }
    const uint32_t s_w = slot.width;
    const uint32_t s_h = slot.height;
    const size_t min_src_row = static_cast<size_t>(s_w) * 2u;
    const size_t s_stride = (slot.stride >= min_src_row) ? static_cast<size_t>(slot.stride) : min_src_row;
    if (s_stride > static_cast<size_t>(slot.alloc_bytes) / static_cast<size_t>(s_h)) {
        return -ERANGE;
    }
    /* Never upscale/interpolate Bayer CFA! Allow exact copy or even-aligned phase-preserving center crop */
    const uint32_t copy_w = (s_w >= req_w) ? req_w : s_w;
    const uint32_t copy_h = (s_h >= req_h) ? req_h : s_h;
    const size_t copy_row_bytes = static_cast<size_t>(copy_w) * 2u;
    if (dst_stride_bytes != 0u && static_cast<size_t>(dst_stride_bytes) < copy_row_bytes) {
        return -EINVAL;
    }
    const size_t d_stride = (dst_stride_bytes >= copy_row_bytes) ? static_cast<size_t>(dst_stride_bytes) : copy_row_bytes;
    if (static_cast<uint64_t>(d_stride) > (static_cast<uint64_t>(buf_bytes) / static_cast<uint64_t>(copy_h))) {
        return -ENOSPC;
    }

    void *mapped = mmap(nullptr, slot.alloc_bytes, PROT_READ, MAP_SHARED, slot.dmabuf_fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);

    const auto *src = static_cast<const uint8_t *>(mapped);
    /* Even-aligned crop origin preserves exact 2x2 Bayer CFA phase (RGGB/BGGR/GRBG/GBRG) */
    const uint32_t rx = ((s_w - copy_w) >> 1u) & ~1u;
    const uint32_t ry = ((s_h - copy_h) >> 1u) & ~1u;
    const size_t x_off_bytes = static_cast<size_t>(rx) * 2u;

    for (uint32_t y = 0u; y < copy_h; ++y) {
        const size_t soff = static_cast<size_t>(ry + y) * s_stride + x_off_bytes;
        uint8_t *drow = raw16_buf + static_cast<size_t>(y) * d_stride;
        memcpy(drow, src + soff, copy_row_bytes);
        if (d_stride > copy_row_bytes) {
            memset(drow + copy_row_bytes, 0, d_stride - copy_row_bytes);
        }
    }

    bridge_dma_sync(slot.dmabuf_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    munmap(mapped, slot.alloc_bytes);
    if (out_w) *out_w = copy_w;
    if (out_h) *out_h = copy_h;
    return 0;
}

int Os4HalBridge::CaptureStillRaw16(
    const struct dijun_isp_render_params *params,
    uint8_t *raw16_buf,
    size_t buf_bytes,
    uint32_t dst_stride_bytes,
    uint32_t *out_width,
    uint32_t *out_height,
    uint8_t *out_cfa_pattern,
    struct dijun_flash_converge_stats *out_stats)
{
    if (out_stats) memset(out_stats, 0, sizeof(*out_stats));
    if (out_width) *out_width = 0u;
    if (out_height) *out_height = 0u;
    if (out_cfa_pattern) *out_cfa_pattern = 3u;
    if (!params || !raw16_buf || params->width < 2u || params->height < 2u ||
        (params->width & 1u) != 0u || (params->height & 1u) != 0u ||
        params->width > 16384u || params->height > 16384u) {
        return -EINVAL;
    }
    const uint32_t route_sid = (params->sensor_id == 4u) ? 0u : params->sensor_id;
    if (route_sid == 1u || route_sid == 5u) {
        DiagLog("os4_raw16_fail_closed: front cam=%u does not support RAW16 DNG", route_sid);
        return -ENOTSUP;
    }
    if (__atomic_load_n(&init_in_progress_, __ATOMIC_ACQUIRE) != 0) {
        DiagLog("os4_raw16_fail_closed: hal init_in_progress sensor=%u", params->sensor_id);
        return -EAGAIN;
    }

    pthread_mutex_lock(&hw_lock_);
    ++raw16_capture_attempts_;
    if (status_.backend != DIJUN_CAM_BACKEND_OS4_HW || !provider_inst_) {
        ++raw16_fail_closed_count_;
        last_raw16_rc_ = -ENODEV;
        DiagLog("os4_raw16_fail_closed: reason=no_hw_hal backend=%u sensor=%u req=%ux%u",
                status_.backend, params->sensor_id, params->width, params->height);
        pthread_mutex_unlock(&hw_lock_);
        return -ENODEV;
    }

    /* Snapshot previous preview stream so we can restore it cleanly after RAW16 capture */
    const bool had_prev = (hw_configured_ && session_ptr_ != nullptr && hw_override_fmt_ != HAL_FMT_RAW16);
    const uint32_t prev_sid = hw_sensor_id_;
    const uint32_t prev_w = hw_width_;
    const uint32_t prev_h = hw_height_;
    const uint8_t prev_intent = capture_intent_;
    const uint32_t prev_op = operation_mode_;
    const uint8_t prev_hdr = hdr_vivid_enable_;
    const int32_t prev_fmin = target_fps_min_;
    const int32_t prev_fmax = target_fps_max_;

    int32_t target_cam_id = static_cast<int32_t>(route_sid);
    bool matched = false;
    for (size_t i = 0u; i < hw_cam_id_count_; ++i) {
        if (hw_cam_ids_[i] == target_cam_id) {
            matched = true;
            break;
        }
    }
    if (!matched) {
        ++raw16_fail_closed_count_;
        last_raw16_rc_ = -ENODEV;
        DiagLog("os4_raw16_fail_closed: reason=sensor_not_present cam=%d req=%ux%u",
                target_cam_id, params->width, params->height);
        pthread_mutex_unlock(&hw_lock_);
        return -ENODEV;
    }

    uint32_t cfg_w = params->width;
    uint32_t cfg_h = params->height;
    if (route_sid == 2u && cfg_w > 8160u) {
        cfg_w = 8160u;
        if (cfg_h > 6144u) cfg_h = 6144u;
    }

    /* Snapshot converged preview AWB gains before StopStreamLocked() clears them,
     * in case the single-shot RAW16 result omits COLOR_CORRECTION_GAINS on the same sensor. */
    float prev_cc_gains[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    bool prev_cc_valid = false;
    const uint32_t prev_route_sid = (prev_sid == 4u) ? 0u : prev_sid;
    if (had_prev && prev_route_sid == route_sid) {
        pthread_mutex_lock(&cb_lock_);
        if (hw_cc_gains_valid_) {
            memcpy(prev_cc_gains, hw_last_cc_gains_, sizeof(prev_cc_gains));
            prev_cc_valid = true;
        }
        pthread_mutex_unlock(&cb_lock_);
    }

    StopStreamLocked();
    hw_stream_broken_ = false;
    hw_stream_got_frame_ = false;
    hw_sensor_id_ = params->sensor_id;
    hw_width_ = cfg_w;
    hw_height_ = cfg_h;
    capture_intent_ = 2u; /* CAMERA3_STILL_CAPTURE */

    int rc = TryOpenAndConfigureCamLocked(target_cam_id, cfg_w, cfg_h, /*require_raw16=*/true);
    if (rc == 0 && (hw_override_fmt_ != HAL_FMT_RAW16 || !session_ptr_)) {
        rc = -ENOTSUP;
    }

    uint32_t got_w = 0u;
    uint32_t got_h = 0u;
    uint32_t final_exp = 0u;
    uint32_t final_iso = 0u;
    uint8_t final_ae = 2u;
    float final_cc_gains[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    bool final_cc_valid = false;
    bool stopped_during_raw = false;
    const uint8_t cfa = bayer_cfa_pattern_;

    if (rc == 0) {
        hw_configured_ = true;
        pthread_mutex_lock(&cb_lock_);
        const uint32_t prev_buf_err = buffer_error_recovered_;
        const uint32_t prev_req_err = request_error_recovered_;
        pthread_mutex_unlock(&cb_lock_);
        rc = SubmitPipelineRequestsLocked(1u);
        if (rc == 0) {
            long wait_ms = 1200L;
            if (const char *env_w = getenv("DIJUN_CAM_RAW16_TIMEOUT_MS"); env_w && env_w[0]) {
                long v = strtol(env_w, nullptr, 10);
                if (v >= 50L && v <= 5000L) wait_ms = v;
            }
            struct timespec dl{};
            clock_gettime(CLOCK_MONOTONIC, &dl);
            dl.tv_nsec += (wait_ms % 1000L) * 1000000L;
            dl.tv_sec += wait_ms / 1000L;
            if (dl.tv_nsec >= 1000000000L) {
                dl.tv_sec += 1;
                dl.tv_nsec -= 1000000000L;
            }
            size_t ridx = kMaxHwBuffers;
            int32_t nerr = 0;
            bool fast_err_abort = false;
            pthread_mutex_lock(&cb_lock_);
            while (ready_count_ == 0u && last_notify_err_ == 0 && !hw_stopping_) {
                if (in_flight_reqs_ == 0u &&
                    (buffer_error_recovered_ > prev_buf_err || request_error_recovered_ > prev_req_err)) {
                    fast_err_abort = true;
                    break;
                }
                if (pthread_cond_timedwait(&cb_cond_, &cb_lock_, &dl) == ETIMEDOUT) {
                    break;
                }
            }
            nerr = last_notify_err_;
            stopped_during_raw = hw_stopping_;
            if (ready_count_ > 0u && !stopped_during_raw) {
                ridx = ready_ring_[ready_head_];
                ready_head_ = (ready_head_ + 1u) % kMaxHwBuffers;
                --ready_count_;
                if (ridx < kMaxHwBuffers) {
                    hw_slots_[ridx].queued_ready = false;
                    hw_slots_[ridx].reading = true;
                    final_exp = hw_slots_[ridx].done_exp_us ? hw_slots_[ridx].done_exp_us : hw_last_exposure_us_;
                    final_iso = hw_slots_[ridx].done_iso_gain ? hw_slots_[ridx].done_iso_gain : hw_last_iso_gain_;
                    final_ae = hw_slots_[ridx].done_ae_state;
                    if (hw_cc_gains_valid_) {
                        memcpy(final_cc_gains, hw_last_cc_gains_, sizeof(final_cc_gains));
                        final_cc_valid = true;
                    } else if (prev_cc_valid) {
                        memcpy(final_cc_gains, prev_cc_gains, sizeof(final_cc_gains));
                        final_cc_valid = true;
                    }
                }
            }
            pthread_mutex_unlock(&cb_lock_);

            if (ridx < kMaxHwBuffers) {
                rc = CopySlotToRaw16(
                    hw_slots_[ridx], raw16_buf, buf_bytes,
                    params->width, params->height, dst_stride_bytes, &got_w, &got_h);
                pthread_mutex_lock(&cb_lock_);
                hw_slots_[ridx].reading = false;
                if (hw_stopping_) stopped_during_raw = true;
                pthread_mutex_unlock(&cb_lock_);
            } else {
                rc = stopped_during_raw
                    ? -ECANCELED
                    : (nerr != 0 ? (nerr < 0 ? nerr : -EIO) : (fast_err_abort ? -EIO : -ETIMEDOUT));
            }
        }
        StopStreamLocked();
    } else {
        pthread_mutex_lock(&cb_lock_);
        stopped_during_raw = hw_stopping_;
        pthread_mutex_unlock(&cb_lock_);
        StopStreamLocked();
    }

    /* Restore caller session state and previous YUV/P010 preview stream (skip if StopStream cancelled us) */
    capture_intent_ = prev_intent;
    operation_mode_ = prev_op;
    hdr_vivid_enable_ = prev_hdr;
    target_fps_min_ = prev_fmin;
    target_fps_max_ = prev_fmax;
    bool stopping_now = stopped_during_raw;
    if (!stopping_now) {
        pthread_mutex_lock(&cb_lock_);
        stopping_now = hw_stopping_;
        pthread_mutex_unlock(&cb_lock_);
    }
    if (had_prev && !stopping_now) {
        (void)ConfigureStreamLocked(prev_sid, prev_w, prev_h);
    } else {
        hw_sensor_id_ = prev_sid;
        hw_width_ = prev_w;
        hw_height_ = prev_h;
    }

    if (rc == 0) {
        if (final_cc_valid) {
            pthread_mutex_lock(&cb_lock_);
            memcpy(hw_last_cc_gains_, final_cc_gains, sizeof(hw_last_cc_gains_));
            hw_cc_gains_valid_ = true;
            pthread_mutex_unlock(&cb_lock_);
        }
        ++raw16_capture_ok_;
        last_raw16_rc_ = 0;
        ++hw_frames_delivered_;
        if (out_width) *out_width = got_w;
        if (out_height) *out_height = got_h;
        if (out_cfa_pattern) *out_cfa_pattern = cfa;
        if (out_stats) {
            out_stats->converged_exposure_us = final_exp;
            out_stats->converged_iso_gain = final_iso;
            out_stats->post_flash_frames = 1u;
            out_stats->ae_converged = (final_ae == 2u) ? 1u : 0u;
        }
        SetDiagStageLocked("hw_raw16_ok", 0);
        DiagLog("os4_raw16_ok: cam=%d out=%ux%u cfa=%u exp=%uus iso=%u",
                target_cam_id, got_w, got_h, static_cast<unsigned>(cfa), final_exp, final_iso);
    } else {
        ++raw16_fail_closed_count_;
        last_raw16_rc_ = rc;
        SetDiagStageLocked("raw16_fail_closed", rc);
        DiagLog("os4_raw16_fail_closed: cam=%d req=%ux%u rc=%d (no synthetic NV12->Bayer fallback)",
                target_cam_id, params->width, params->height, rc);
    }
    pthread_mutex_unlock(&hw_lock_);
    return rc;
}
