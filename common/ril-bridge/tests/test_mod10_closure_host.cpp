// SPDX-License-Identifier: Apache-2.0
// Mod10 Closure Comprehensive Host Unit Tests (O2 / ASan+UBSan+LSan / TSan, fd_delta == 0)
// Covers:
//   Task 1: dijun_ril_bridge ready marker + dijun_sidecar_wait --wait-rild barrier
//   Task 2: dijun_ril_vendor.c 10 non-NULL ABI responses (4 specified + 6 extra scanned)
//   Task 4: pd_jeita_guard_core policy_source=seed|user + legacy R2 seed + control_bridge + dijun_data_seed

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cassert>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#include "../src/ril/dijun_ril_bridge.cpp"

extern "C" {
#include "../src/ril/hril_dijun_abi.h"
#include "dijun_w39_guard.h"
#include "control_bridge.h"
#include "dijun_log_ipc.h"

const HRilOps *RilInitOps(const struct HRilReport *report);
void DijunRilVendorShutdown(void);
}

namespace {

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1; // exclude opendir's own fd
}

static void rm_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[1024];
        snprintf(p, sizeof(p), "%s/%s", dir_path, de->d_name);
        struct stat st {};
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
}

static void ensure_dir_p(const char *path)
{
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static void write_file_str(const char *path, const char *content, mode_t mode = 0644)
{
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl > dir) {
        *sl = '\0';
        ensure_dir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t len = strlen(content);
    if (len > 0) {
        ssize_t nw = write(fd, content, len);
        assert(nw == static_cast<ssize_t>(len));
    }
    close(fd);
    (void)chmod(path, mode);
}

static bool read_file_str(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t nr = read(fd, out, cap - 1);
    close(fd);
    if (nr < 0) return false;
    out[nr] = '\0';
    return true;
}

static int run_proc_capture(const char *bin, char *const argv[], char *out, size_t out_cap)
{
    int pfd[2];
    assert(pipe2(pfd, O_CLOEXEC) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        execv(bin, argv);
        _exit(127);
    }
    close(pfd[1]);
    size_t pos = 0;
    while (pos + 1 < out_cap) {
        ssize_t n = read(pfd[0], out + pos, out_cap - 1 - pos);
        if (n <= 0) break;
        pos += static_cast<size_t>(n);
    }
    out[pos] = '\0';
    close(pfd[0]);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// ============================================================================
// Task 1: dijun_ril_bridge ready marker + dijun_sidecar_wait --wait-rild
// ============================================================================
struct DelayedWriterCtx {
    char path[512];
    int delay_ms;
};

static void *delayed_rild_writer(void *arg)
{
    auto *ctx = static_cast<DelayedWriterCtx *>(arg);
    struct timespec ts {};
    ts.tv_sec = ctx->delay_ms / 1000;
    ts.tv_nsec = (ctx->delay_ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
    int rc = write_rild_ready_marker(ctx->path, 13310, "aidl_bound");
    assert(rc == 0);
    return nullptr;
}

static void test_task1_rild_barrier(const char *tmp, const char *wait_bin)
{
    // 1. resolve_rild_ready_paths
    {
        BridgeConfig cfg{};
        char pri[256], mir[256];
        resolve_rild_ready_paths(cfg, pri, sizeof(pri), mir, sizeof(mir));
        assert(strcmp(pri, "/dev/unix/socket/dijun/.dijun_rild.ready") == 0);
        assert(strcmp(mir, "/dev/.dijun_rild.ready") == 0);

        cfg.sock_path = "/tmp/custom_dir/ril.v1";
        resolve_rild_ready_paths(cfg, pri, sizeof(pri), mir, sizeof(mir));
        assert(strcmp(pri, "/tmp/custom_dir/.dijun_rild.ready") == 0);
        assert(mir[0] == '\0');

        cfg.rild_ready_file = "/tmp/explicit/rild.ready";
        resolve_rild_ready_paths(cfg, pri, sizeof(pri), mir, sizeof(mir));
        assert(strcmp(pri, "/tmp/explicit/rild.ready") == 0);
        assert(mir[0] == '\0');
    }

    // 2. write_rild_ready_marker & clear_rild_ready_marker (atomic 0644, dir refuse, symlink replace)
    {
        char f1[512], dir_trap[512], victim[512], link_p[512], content[512];
        snprintf(f1, sizeof(f1), "%s/t1/sub/.dijun_rild.ready", tmp);
        assert(write_rild_ready_marker(f1, 12345, "aidl_bound") == 0);
        struct stat st {};
        assert(lstat(f1, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644);
        assert(read_file_str(f1, content, sizeof(content)));
        assert(strstr(content, "ready=1\n") != nullptr);
        assert(strstr(content, "boot_ms=12345\n") != nullptr);
        assert(strstr(content, "modem=1\n") != nullptr);
        assert(strstr(content, "network=1\n") != nullptr);
        assert(strstr(content, "status=aidl_bound\n") != nullptr);
        clear_rild_ready_marker(f1);
        assert(lstat(f1, &st) != 0);

        // Refuse directory overwrite & directory unlink
        snprintf(dir_trap, sizeof(dir_trap), "%s/t1/dir_trap", tmp);
        ensure_dir_p(dir_trap);
        assert(write_rild_ready_marker(dir_trap, 100, "aidl_bound") == -EISDIR);
        clear_rild_ready_marker(dir_trap);
        assert(lstat(dir_trap, &st) == 0 && S_ISDIR(st.st_mode));

        // Symlink replacement MUST NOT follow symlink to clobber victim!
        snprintf(victim, sizeof(victim), "%s/t1/victim.txt", tmp);
        snprintf(link_p, sizeof(link_p), "%s/t1/symlink_ready", tmp);
        write_file_str(victim, "ORIGINAL_SAFE\n", 0644);
        assert(symlink(victim, link_p) == 0);
        assert(write_rild_ready_marker(link_p, 777, "aidl_bound") == 0);
        assert(lstat(link_p, &st) == 0 && S_ISREG(st.st_mode));
        assert(read_file_str(victim, content, sizeof(content)));
        assert(strcmp(content, "ORIGINAL_SAFE\n") == 0);
    }

    // 3. dijun_sidecar_wait --wait-rild subprocess tests
    assert(wait_bin && access(wait_bin, X_OK) == 0);
    {
        char sr[512], shared_p[640], dev_p[640], out[1024], content[512];
        snprintf(sr, sizeof(sr), "%s/t1_wait_ok", tmp);
        snprintf(shared_p, sizeof(shared_p), "%s/dev/unix/socket/dijun/.dijun_rild.ready", sr);
        snprintf(dev_p, sizeof(dev_p), "%s/dev/.dijun_rild.ready", sr);
        ensure_dir_p(sr);
        char dev_dir[640];
        snprintf(dev_dir, sizeof(dev_dir), "%s/dev", sr);
        ensure_dir_p(dev_dir);

        DelayedWriterCtx dw{};
        snprintf(dw.path, sizeof(dw.path), "%s", shared_p);
        dw.delay_ms = 120;
        pthread_t th;
        assert(pthread_create(&th, nullptr, delayed_rild_writer, &dw) == 0);

        char *argv[] = {
            const_cast<char *>(wait_bin),
            const_cast<char *>("--sysroot"), sr,
            const_cast<char *>("--wait-rild"),
            const_cast<char *>("--timeout-ms"), const_cast<char *>("2000"),
            nullptr
        };
        int rc = run_proc_capture(wait_bin, argv, out, sizeof(out));
        pthread_join(th, nullptr);
        assert(rc == 0);
        assert(strstr(out, "DIJUN_RILD_WAIT_DONE status=ready") != nullptr);
        struct stat st {};
        assert(lstat(dev_p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644);
        assert(read_file_str(dev_p, content, sizeof(content)));
        assert(strstr(content, "boot_ms=13310\n") != nullptr);
    }

    // 4. Spoof defense: symlink, directory, 0-byte file MUST be rejected and time out with rc=0 + WARN
    {
        char sr[512], shared_p[640], real_f[640], out[1024];
        snprintf(sr, sizeof(sr), "%s/t1_wait_spoof", tmp);
        snprintf(shared_p, sizeof(shared_p), "%s/dev/unix/socket/dijun/.dijun_rild.ready", sr);
        snprintf(real_f, sizeof(real_f), "%s/real.txt", sr);
        write_file_str(real_f, "ready=1\n", 0644);
        char sock_d[640];
        snprintf(sock_d, sizeof(sock_d), "%s/dev/unix/socket/dijun", sr);
        ensure_dir_p(sock_d);
        assert(symlink(real_f, shared_p) == 0);

        char *argv[] = {
            const_cast<char *>(wait_bin),
            const_cast<char *>("--sysroot"), sr,
            const_cast<char *>("--wait-rild"),
            const_cast<char *>("--timeout-ms"), const_cast<char *>("120"),
            nullptr
        };
        int rc = run_proc_capture(wait_bin, argv, out, sizeof(out));
        assert(rc == 0);
        assert(strstr(out, "WARN wait-rild timeout") != nullptr);
        assert(strstr(out, "status=timeout") != nullptr);

        // Directory spoof at fallback path + empty 0-byte file at primary
        (void)unlink(shared_p);
        write_file_str(shared_p, "", 0644); // 0 bytes -> invalid!
        char dev_p[640];
        snprintf(dev_p, sizeof(dev_p), "%s/dev/.dijun_rild.ready", sr);
        ensure_dir_p(dev_p); // directory -> invalid!
        rc = run_proc_capture(wait_bin, argv, out, sizeof(out));
        assert(rc == 0);
        assert(strstr(out, "status=timeout") != nullptr);
    }

    // 5. Mirror destination symlink trap MUST NOT overwrite victim
    {
        char sr[512], shared_p[640], dev_p[640], victim[640], out[1024], content[256];
        snprintf(sr, sizeof(sr), "%s/t1_mirror_trap", tmp);
        snprintf(shared_p, sizeof(shared_p), "%s/dev/unix/socket/dijun/.dijun_rild.ready", sr);
        snprintf(dev_p, sizeof(dev_p), "%s/dev/.dijun_rild.ready", sr);
        snprintf(victim, sizeof(victim), "%s/victim.txt", sr);
        write_file_str(shared_p, "ready=1\nboot_ms=500\n", 0644);
        write_file_str(victim, "KEEP_INTACT\n", 0644);
        assert(symlink(victim, dev_p) == 0);

        char *argv[] = {
            const_cast<char *>(wait_bin),
            const_cast<char *>("--sysroot"), sr,
            const_cast<char *>("--wait-rild"),
            const_cast<char *>("--timeout-ms"), const_cast<char *>("200"),
            nullptr
        };
        int rc = run_proc_capture(wait_bin, argv, out, sizeof(out));
        assert(rc == 0);
        assert(strstr(out, "refuse mirror over non-regular") != nullptr);
        assert(read_file_str(victim, content, sizeof(content)));
        assert(strcmp(content, "KEEP_INTACT\n") == 0);
    }

    printf("  [PASS] TASK1_RILD_BARRIER\n");
}

// ============================================================================
// Task 2: dijun_ril_vendor.c 10 non-NULL ABI response checks
// ============================================================================
struct VendorCapture {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    int calls = 0;
    int32_t slot = -1;
    int32_t err = -999;
    bool non_null = false;
    size_t len = 0;
    uint8_t copy[128]{};
    // Extra dereference checks captured inside callback while stack buffer is alive!
    bool ptr_field_non_null = false;
    char captured_str[64]{};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        calls = 0;
        slot = -1;
        err = -999;
        non_null = false;
        len = 0;
        memset(copy, 0, sizeof(copy));
        ptr_field_non_null = false;
        captured_str[0] = '\0';
        pthread_mutex_unlock(&mu);
    }

    bool Wait(int timeout_ms = 1000)
    {
        struct timespec ts {};
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&mu);
        while (calls == 0) {
            if (pthread_cond_timedwait(&cv, &mu, &ts) == ETIMEDOUT) break;
        }
        bool ok = (calls > 0);
        pthread_mutex_unlock(&mu);
        return ok;
    }
};

static VendorCapture g_vcap;

static void record_vcap(int32_t slot, struct ReportInfo info, const uint8_t *data, size_t len, int domain)
{
    pthread_mutex_lock(&g_vcap.mu);
    g_vcap.calls++;
    g_vcap.slot = slot;
    g_vcap.err = static_cast<int32_t>(info.error);
    g_vcap.non_null = (data != nullptr);
    g_vcap.len = len;
    if (data && len > 0) {
        size_t n = (len < sizeof(g_vcap.copy)) ? len : sizeof(g_vcap.copy);
        memcpy(g_vcap.copy, data, n);
    }
    // Validate nested pointers while callback frame is still valid!
    if (domain == 1 && data && len == sizeof(HRilVoiceRadioInfo)) {
        const auto *vri = reinterpret_cast<const HRilVoiceRadioInfo *>(data);
        g_vcap.ptr_field_non_null = (vri->sysModeName != nullptr && vri->actName != nullptr);
    } else if (domain == 2 && data && len == sizeof(HRilServiceCenterAddress)) {
        const auto *sc = reinterpret_cast<const HRilServiceCenterAddress *>(data);
        g_vcap.ptr_field_non_null = (sc->address != nullptr);
        if (sc->address) snprintf(g_vcap.captured_str, sizeof(g_vcap.captured_str), "%s", sc->address);
    } else if (domain == 2 && data && len == sizeof(HRilSmsResponse)) {
        const auto *sr = reinterpret_cast<const HRilSmsResponse *>(data);
        g_vcap.ptr_field_non_null = (sr->pdu != nullptr);
    } else if (domain == 3 && data && len == sizeof(HRilNrSsbIdInfo)) {
        const auto *ssb = reinterpret_cast<const HRilNrSsbIdInfo *>(data);
        g_vcap.ptr_field_non_null = (ssb->sCellSsbList != nullptr);
    }
    pthread_cond_broadcast(&g_vcap.cv);
    pthread_mutex_unlock(&g_vcap.mu);
}

static void cb_modem(int32_t s, struct ReportInfo ri, const uint8_t *d, size_t l) { record_vcap(s, ri, d, l, 1); }
static void cb_sms(int32_t s, struct ReportInfo ri, const uint8_t *d, size_t l)   { record_vcap(s, ri, d, l, 2); }
static void cb_net(int32_t s, struct ReportInfo ri, const uint8_t *d, size_t l)   { record_vcap(s, ri, d, l, 3); }
static void cb_sim(int32_t s, struct ReportInfo ri, const uint8_t *d, size_t l)   { record_vcap(s, ri, d, l, 4); }
static void cb_call(int32_t s, struct ReportInfo ri, const uint8_t *d, size_t l)  { record_vcap(s, ri, d, l, 5); }
static void cb_data(int32_t s, struct ReportInfo ri, const uint8_t *d, size_t l)  { record_vcap(s, ri, d, l, 6); }

static void srv_reply_raw(int cfd, int32_t hril_err, int32_t scalar_val, bool send_scalar)
{
    struct dijun_sc_hdr40 rq {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE];
    int fds[DIJUN_SC_MAX_FDS];
    for (int &fd : fds) fd = -1;
    struct pollfd pfd {cfd, POLLIN, 0};
    assert(poll(&pfd, 1, 1000) > 0);
    assert(dijun_sc_recv(cfd, &rq, rbuf, sizeof(rbuf), fds, nullptr) == 0);
    struct dijun_ril_req_base rb {};
    assert(rq.payload_len >= sizeof(rb));
    memcpy(&rb, rbuf, sizeof(rb));

    struct dijun_sc_hdr40 rh {};
    rh.magic = DIJUN_SC_MAGIC;
    rh.version = 1;
    rh.subsys = DIJUN_SC_SUBSYS_RIL;
    rh.opcode = rq.opcode;
    rh.flags = DIJUN_SC_FLAG_RESP;
    rh.seq_id = rq.seq_id;

    if (send_scalar) {
        struct dijun_ril_scalar_msg sm {};
        sm.base = {rb.slot_id, rb.ril_serial, rb.ril_request, hril_err};
        sm.value0 = scalar_val;
        rh.payload_len = sizeof(sm);
        assert(dijun_sc_send(cfd, &rh, &sm, nullptr, 0) == 0);
    } else {
        struct dijun_ril_resp_base eb {rb.slot_id, rb.ril_serial, rb.ril_request, hril_err};
        rh.payload_len = sizeof(eb);
        assert(dijun_sc_send(cfd, &rh, &eb, nullptr, 0) == 0);
    }
}

static void test_task2_ril_vendor_abi(const char *tmp)
{
    char sock_p[256];
    snprintf(sock_p, sizeof(sock_p), "%s/t2_ril.sock", tmp);
    (void)unlink(sock_p);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    assert(lfd >= 0);
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_p);
    assert(bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
    assert(listen(lfd, 8) == 0);

    setenv("DIJUN_RIL_SOCKET", sock_p, 1);
    unsetenv("DIJUN_RIL_AT_DEV");

    HRilReport rep{};
    rep.OnModemReport = cb_modem;
    rep.OnSmsReport = cb_sms;
    rep.OnNetworkReport = cb_net;
    rep.OnSimReport = cb_sim;
    rep.OnCallReport = cb_call;
    rep.OnDataReport = cb_data;

    const HRilOps *ops = RilInitOps(&rep);
    assert(ops != nullptr);

    // Trigger lazy connect via first request
    g_vcap.Reset();
    ReqDataInfo r0{101, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&r0);
    struct pollfd apfd {lfd, POLLIN, 0};
    assert(poll(&apfd, 1, 1000) > 0);
    int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
    assert(cfd >= 0);

    // 1a. GET_NR_OPTION_MODE error -> 4B non-NULL, val=0 (never stale 3), err preserved
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 3, true);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);
    int32_t nr_val = -1;
    memcpy(&nr_val, g_vcap.copy, sizeof(nr_val));
    assert(nr_val == 0);

    // 1b. GET_NR_OPTION_MODE out-of-range value 9 -> 4B non-NULL, HRIL_ERR_INVALID_RESPONSE
    g_vcap.Reset();
    ReqDataInfo r1{102, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&r1);
    srv_reply_raw(cfd, 0, 9, true);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_RESPONSE);

    // 1c. GET_NR_OPTION_MODE short msg -> 4B non-NULL
    g_vcap.Reset();
    ReqDataInfo r2{103, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&r2);
    srv_reply_raw(cfd, HRIL_ERR_RADIO_NOT_AVAILABLE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_RADIO_NOT_AVAILABLE);

    // 1d. GET_NR_OPTION_MODE invalid slot 5 -> 4B non-NULL
    g_vcap.Reset();
    ReqDataInfo r_bad_slot{104, 431, 5, 0};
    ops->networkOps->GetNrOptionMode(&r_bad_slot);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    // 2. GET_RADIO_STATE error + short msg + invalid slot -> 4B non-NULL
    g_vcap.Reset();
    ReqDataInfo r_rs1{105, 502, 0, 0};
    ops->modemOps->GetRadioState(&r_rs1);
    srv_reply_raw(cfd, HRIL_ERR_RADIO_NOT_AVAILABLE, 1, true);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_RADIO_NOT_AVAILABLE);

    g_vcap.Reset();
    ReqDataInfo r_rs2{106, 502, 0, 0};
    ops->modemOps->GetRadioState(&r_rs2);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_rs_bad{107, 502, 5, 0};
    ops->modemOps->GetRadioState(&r_rs_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    // 3. GET_VOICE_RADIO_TECH error + short msg + invalid slot -> 48B non-NULL with valid strings
    g_vcap.Reset();
    ReqDataInfo r_vt1{108, 504, 0, 0};
    ops->modemOps->GetVoiceRadioTechnology(&r_vt1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, true);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 48 && g_vcap.ptr_field_non_null &&
           g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_vt2{109, 504, 0, 0};
    ops->modemOps->GetVoiceRadioTechnology(&r_vt2);
    srv_reply_raw(cfd, HRIL_ERR_RADIO_NOT_AVAILABLE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 48 && g_vcap.ptr_field_non_null);

    g_vcap.Reset();
    ReqDataInfo r_vt_bad{110, 504, 5, 0};
    ops->modemOps->GetVoiceRadioTechnology(&r_vt_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 48 && g_vcap.ptr_field_non_null);

    // 4. GET_SMSC_ADDR error + invalid slot -> 16B non-NULL & address="" (never NULL!)
    g_vcap.Reset();
    ReqDataInfo r_sc1{111, 305, 0, 0};
    ops->smsOps->GetSmscAddr(&r_sc1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.ptr_field_non_null &&
           strcmp(g_vcap.captured_str, "") == 0 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_sc_bad{112, 305, 5, 0};
    ops->smsOps->GetSmscAddr(&r_sc_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.ptr_field_non_null &&
           strcmp(g_vcap.captured_str, "") == 0);

    // 5. GET_NR_SSB_ID error + invalid slot -> 56B non-NULL with valid sCellSsbList
    g_vcap.Reset();
    ReqDataInfo r_ssb1{113, 434, 0, 0};
    ops->networkOps->GetNrSsbId(&r_ssb1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 56 && g_vcap.ptr_field_non_null);

    g_vcap.Reset();
    ReqDataInfo r_ssb_bad{114, 434, 5, 0};
    ops->networkOps->GetNrSsbId(&r_ssb_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 56 && g_vcap.ptr_field_non_null);

    // 6. GET_SIM_LOCK_STATUS error + short + invalid slot -> 4B non-NULL
    g_vcap.Reset();
    HRilSimLockInfo sl_req{};
    char fac[] = "SC";
    sl_req.fac = fac;
    sl_req.mode = 2;
    ReqDataInfo r_sl1{115, 204, 0, 0};
    ops->simOps->GetSimLockStatus(&r_sl1, &sl_req, sizeof(sl_req));
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 1, true);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_sl_bad{116, 204, 5, 0};
    ops->simOps->GetSimLockStatus(&r_sl_bad, &sl_req, sizeof(sl_req));
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4);

    // 7. GET_MUTE error + short + invalid slot -> 4B non-NULL
    g_vcap.Reset();
    ReqDataInfo r_mu1{117, 120, 0, 0};
    ops->callOps->GetMute(&r_mu1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_mu_bad{118, 120, 5, 0};
    ops->callOps->GetMute(&r_mu_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4);

    // 8. SEND_GSM_SMS / SEND_CDMA_SMS error + invalid param -> 24B non-NULL with pdu != NULL
    g_vcap.Reset();
    const char *sms_args[2] = {"", "001100"};
    ReqDataInfo r_sms1{119, 301, 0, 0};
    ops->smsOps->SendGsmSms(&r_sms1, sms_args, 2);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 24 && g_vcap.ptr_field_non_null);

    g_vcap.Reset();
    ReqDataInfo r_sms_bad{120, 301, 5, 0};
    ops->smsOps->SendGsmSms(&r_sms_bad, sms_args, 2);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 24 && g_vcap.ptr_field_non_null);

    g_vcap.Reset();
    ReqDataInfo r_csms_bad{121, 302, 5, 0};
    ops->smsOps->SendCdmaSms(&r_csms_bad, "00", 2);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 24 && g_vcap.ptr_field_non_null);

    // 9. GET_CB_CONFIG (20B) & GET_CDMA_CB_CONFIG (12B) error + invalid slot
    g_vcap.Reset();
    ReqDataInfo r_cb1{122, 307, 0, 0};
    ops->smsOps->GetCBConfig(&r_cb1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 20 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_ccb1{123, 309, 0, 0};
    ops->smsOps->GetCdmaCBConfig(&r_ccb1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 12 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    // 10. GET_IMSI error + short + invalid slot -> non-NULL "" (len 0)
    g_vcap.Reset();
    ReqDataInfo r_imsi1{124, 202, 0, 0};
    ops->simOps->GetSimImsi(&r_imsi1);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 0 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_imsi_bad{125, 202, 5, 0};
    ops->simOps->GetSimImsi(&r_imsi_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 0 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    // 11..17. Round-2 Adversarial Scan Fixes: GET_SIM_IO (16B), GetPrimarySlot (4B),
    // GetRadioProtocol (20B), GetPhysicalChannelConfig (16B), GetRrcConnectionState (4B),
    // GetCallFailReason (4B), GetCallPreferenceMode (4B)
    g_vcap.Reset();
    HRilSimIO sio_req{};
    sio_req.command = 0xb0;
    sio_req.fileid = 0x2fe2;
    ReqDataInfo r_sio1{126, 203, 0, 0};
    ops->simOps->GetSimIO(&r_sio1, &sio_req, sizeof(sio_req));
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_sio_bad{127, 203, 5, 0};
    ops->simOps->GetSimIO(&r_sio_bad, &sio_req, sizeof(sio_req));
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_ps_bad{128, 224, 5, 0};
    ops->simOps->GetPrimarySlot(&r_ps_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_rp_bad{129, 222, 5, 0};
    ops->simOps->GetRadioProtocol(&r_rp_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 20 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_phy_bad{130, 419, 5, 0};
    ops->networkOps->GetPhysicalChannelConfig(&r_phy_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_rrc_vsim{131, 435, 5, 0};
    ops->networkOps->GetRrcConnectionState(&r_rrc_vsim);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_SUCCESS);

    g_vcap.Reset();
    ReqDataInfo r_cfr_bad{132, 118, 5, 0};
    ops->callOps->GetCallFailReason(&r_cfr_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_cpm_bad{133, 127, 5, 0};
    ops->callOps->GetCallPreferenceMode(&r_cpm_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    // 18..22. Review-Round Fixes for remaining STRICT_NONNULL handlers in libhril.z.so:
    // UnlockPin (8B), GetNetworkSearchInformation (4B sentinel), GetNeighboringCellInfoList (16B),
    // GetCurrentCellInfo (16B), SetRadioProtocol (20B)
    g_vcap.Reset();
    ReqDataInfo r_up_ok{134, 206, 0, 0};
    ops->simOps->UnlockPin(&r_up_ok, "1234");
    srv_reply_raw(cfd, HRIL_ERR_SUCCESS, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 8 && g_vcap.err == HRIL_ERR_SUCCESS);
    {
        int32_t ls[2] = {-9, -9};
        memcpy(ls, g_vcap.copy, sizeof(ls));
        assert(ls[0] == 0);
    }

    g_vcap.Reset();
    ReqDataInfo r_up_err{135, 206, 0, 0};
    ops->simOps->UnlockPin(&r_up_err, "0000");
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 8 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);
    {
        int32_t ls[2] = {0, 0};
        memcpy(ls, g_vcap.copy, sizeof(ls));
        assert(ls[0] == -1);
    }

    g_vcap.Reset();
    ReqDataInfo r_up_bad{136, 206, 5, 0};
    ops->simOps->UnlockPin(&r_up_bad, "1234");
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 8 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_ns_err{137, 405, 0, 0};
    ops->networkOps->GetNetworkSearchInformation(&r_ns_err);
    srv_reply_raw(cfd, HRIL_ERR_GENERIC_FAILURE, 0, false);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_GENERIC_FAILURE);

    g_vcap.Reset();
    ReqDataInfo r_ns_bad{138, 405, 5, 0};
    ops->networkOps->GetNetworkSearchInformation(&r_ns_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 4 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    g_vcap.Reset();
    ReqDataInfo r_nc_bad{139, 412, 5, 0};
    ops->networkOps->GetNeighboringCellInfoList(&r_nc_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);
    {
        const void *cp = nullptr;
        memcpy(&cp, g_vcap.copy + 8, sizeof(cp));
        assert(cp != nullptr);
    }

    g_vcap.Reset();
    ReqDataInfo r_cc_bad{140, 413, 5, 0};
    ops->networkOps->GetCurrentCellInfo(&r_cc_bad);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 16 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);
    {
        const void *cp = nullptr;
        memcpy(&cp, g_vcap.copy + 8, sizeof(cp));
        assert(cp != nullptr);
    }

    g_vcap.Reset();
    HRilRadioProtocol srp_in{};
    ReqDataInfo r_srp_bad{141, 223, 5, 0};
    ops->simOps->SetRadioProtocol(&r_srp_bad, &srp_in);
    assert(g_vcap.Wait() && g_vcap.non_null && g_vcap.len == 20 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER);

    close(cfd);
    close(lfd);
    DijunRilVendorShutdown();
    (void)unlink(sock_p);
    unsetenv("DIJUN_RIL_SOCKET");
    printf("  [PASS] TASK2_RIL_VENDOR_10_ABI_FIXES\n");
}

// ============================================================================
// Task 4: pd_jeita_guard_core policy matrix + dijun_data_seed + control_bridge
// ============================================================================
static void setup_w39_sysroot(const char *sr)
{
    char p[640];
    auto wf = [&](const char *rel, const char *val) {
        snprintf(p, sizeof(p), "%s%s", sr, rel);
        write_file_str(p, val, 0644);
    };
    wf("/sys/class/power_supply/battery/capacity", "85\n");
    wf("/sys/class/power_supply/battery/temp", "280\n");
    wf("/sys/class/power_supply/battery/voltage_now", "4150000\n");
    wf("/sys/class/power_supply/usb/online", "1\n");
    wf("/sys/class/power_supply/wireless/online", "0\n");
    wf("/sys/class/xm_power/charger/smart_charge/smart_chg", "0\n");
    wf("/sys/class/xm_power/charger/charge_interface/input_suspend", "0\n");
    wf("/sys/class/xm_power/charger/charge_interface/charge_enable", "1\n");
    wf("/sys/class/xm_power/charger/charge_interface/iin_limit", "0\n");
    wf("/sys/class/xm_power/charger/charge_interface/ichg_limit", "0\n");
    wf(W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
}

struct MockCtrlIpcSrv {
    int lfd = -1;
    char sock_path[256]{};
    std::atomic<bool> stop{false};
    pthread_t th{};
    int req_cnt = 0;
    char payloads[4][512]{};

    static void *thread_fn(void *arg)
    {
        auto *self = static_cast<MockCtrlIpcSrv *>(arg);
        while (!self->stop.load(std::memory_order_acquire)) {
            struct pollfd pfd {self->lfd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0) continue;
            int cfd = accept4(self->lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            uint8_t rh[DIJUN_IPC_HDR_BYTES];
            if (read(cfd, rh, sizeof(rh)) == static_cast<ssize_t>(sizeof(rh))) {
                dijun_ipc_hdr_t h{};
                if (dijun_ipc_decode_hdr(rh, &h) == 0 && h.payload_len < 512) {
                    char buf[512]{};
                    size_t got = 0;
                    while (got < h.payload_len) {
                        ssize_t r = read(cfd, buf + got, h.payload_len - got);
                        if (r <= 0) break;
                        got += static_cast<size_t>(r);
                    }
                    buf[got] = '\0';
                    if (self->req_cnt < 4) {
                        snprintf(self->payloads[self->req_cnt], sizeof(self->payloads[0]), "%s", buf);
                        self->req_cnt++;
                    }
                    const char *ok_json = "{\"ok\":true}";
                    dijun_ipc_hdr_t resp{};
                    resp.magic = DIJUN_IPC_MAGIC;
                    resp.version = DIJUN_IPC_VERSION;
                    resp.opcode = h.opcode;
                    resp.flags = 0U;
                    resp.payload_len = static_cast<uint32_t>(strlen(ok_json));
                    resp.status = 0;
                    uint8_t out_h[DIJUN_IPC_HDR_BYTES];
                    dijun_ipc_encode_hdr(out_h, &resp);
                    (void)!write(cfd, out_h, sizeof(out_h));
                    (void)!write(cfd, ok_json, resp.payload_len);
                }
            }
            close(cfd);
        }
        return nullptr;
    }

    void Start(const char *path)
    {
        snprintf(sock_path, sizeof(sock_path), "%s", path);
        (void)unlink(sock_path);
        lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        assert(lfd >= 0);
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
        assert(bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
        assert(listen(lfd, 8) == 0);
        assert(pthread_create(&th, nullptr, thread_fn, this) == 0);
    }

    void Stop()
    {
        stop.store(true, std::memory_order_release);
        pthread_join(th, nullptr);
        if (lfd >= 0) close(lfd);
        (void)unlink(sock_path);
    }
};

static void test_task4_charging_policy(const char *tmp, const char *seed_bin)
{
    char sr[512], p_conf[640], p_cfg[640], p_unatt[640], p_dp[640];
    snprintf(sr, sizeof(sr), "%s/t4_chg", tmp);
    setup_w39_sysroot(sr);
    snprintf(p_conf, sizeof(p_conf), "%s/data/vendor/dijun/charging_policy.conf", sr);
    snprintf(p_cfg, sizeof(p_cfg), "%s/data/vendor/dijun/charge_policy.cfg", sr);
    snprintf(p_unatt, sizeof(p_unatt), "%s/data/vendor/dijun/unattended_mode", sr);
    snprintf(p_dp, sizeof(p_dp), "%s/sys/class/drm/card0-DP-1/status", sr);

    w39_guard_config_t cfg{};
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx{};
    assert(w39_guard_init(&ctx, &cfg) == W39_OK);
    w39_guard_snapshot_t snap{};

    const char *seed_conf_100 =
        "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\n"
        "power_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n";
    const char *seed_cfg_100 =
        "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\npolicy_source=seed\n";
    const char *seed_conf_80 =
        "charge_limit_pct=80\nbypass_80_enabled=1\npps_full_unlock=1\nsmart_fv=0\n"
        "power_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n";
    const char *leg_conf_100 =
        "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\n"
        "power_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\n";
    const char *leg_cfg_100 =
        "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\n";
    const char *user_conf_100 =
        "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\n"
        "power_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=user\n";
    const char *user_cfg_100 =
        "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\npolicy_source=user\n";

    // Case 1: policy_source=seed (100/0) + daily -> 100%
    write_file_str(p_conf, seed_conf_100);
    write_file_str(p_cfg, seed_cfg_100);
    write_file_str(p_unatt, "0\n");
    write_file_str(p_dp, "disconnected\n");
    assert(w39_guard_step(&ctx, 20000, 20000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 100 && !snap.eff_bypass_armed);

    // Case 2: policy_source=seed (100/0) + unattended=1 -> 80% bypass!
    write_file_str(p_unatt, "1\n");
    assert(w39_guard_step(&ctx, 22000, 22000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 80 && snap.eff_bypass_armed && snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON);

    // Case 3: policy_source=seed (100/0) + daily + dp_on=1 -> 80% bypass!
    write_file_str(p_unatt, "0\n");
    write_file_str(p_dp, "connected\n");
    assert(w39_guard_step(&ctx, 24000, 24000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 80 && snap.eff_bypass_armed && snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON);

    // Case 4: policy_source=seed (80/1) + daily + dp=0 -> restores 100% (never stuck at 80%)!
    write_file_str(p_conf, seed_conf_80);
    write_file_str(p_dp, "disconnected\n");
    assert(w39_guard_step(&ctx, 26000, 26000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 100 && !snap.eff_bypass_armed);

    // Case 5: Legacy untagged R2 126B + 64B factory seed files + unattended=1 -> 80% bypass!
    write_file_str(p_conf, leg_conf_100);
    write_file_str(p_cfg, leg_cfg_100);
    write_file_str(p_unatt, "1\n");
    assert(w39_guard_step(&ctx, 28000, 28000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 80 && snap.eff_bypass_armed && snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON);

    // Case 6: Legacy untagged R2 126B + 64B factory seed files + dp_on=1 -> 80% bypass!
    write_file_str(p_unatt, "0\n");
    write_file_str(p_dp, "connected\n");
    assert(w39_guard_step(&ctx, 30000, 30000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 80 && snap.eff_bypass_armed);

    // Case 7: policy_source=user (100/0) + unattended=1 + dp_on=1 -> strictly respects user 100%!
    write_file_str(p_conf, user_conf_100);
    write_file_str(p_cfg, user_cfg_100);
    write_file_str(p_unatt, "1\n");
    write_file_str(p_dp, "connected\n");
    assert(w39_guard_step(&ctx, 32000, 32000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 100 && !snap.eff_bypass_armed && snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_OFF);

    // Case 8: policy_source=user (85/1) + daily -> strictly respects user 85%!
    write_file_str(p_conf, "charge_limit_pct=85\nbypass_80_enabled=1\npolicy_source=user\n");
    write_file_str(p_cfg, "cap_pct=85\nauto_bypass=1\npolicy_source=user\n");
    write_file_str(p_unatt, "0\n");
    write_file_str(p_dp, "disconnected\n");
    assert(w39_guard_step(&ctx, 34000, 34000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 85 && snap.eff_bypass_armed);

    // Case 9: Mixed conf=seed(100/0) + cfg=user(85/1) -> user wins!
    write_file_str(p_conf, seed_conf_100);
    write_file_str(p_cfg, "cap_pct=85\nauto_bypass=1\npolicy_source=user\n");
    assert(w39_guard_step(&ctx, 36000, 36000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 85 && snap.eff_bypass_armed);

    // Case 10: Mixed conf=user(100/0) + cfg=seed(80/1) + unattended=1 -> user wins!
    write_file_str(p_conf, user_conf_100);
    write_file_str(p_cfg, "cap_pct=80\nauto_bypass=1\npolicy_source=seed\n");
    write_file_str(p_unatt, "1\n");
    assert(w39_guard_step(&ctx, 38000, 38000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 100 && !snap.eff_bypass_armed);

    // Case 11: Mixed conf=seed(power_cap_w=90, reverse_10w_enabled=0) + cfg=user(power_tier=67, ui_normalize=1) -> user beats seed!
    write_file_str(p_conf, seed_conf_100);
    write_file_str(p_cfg, "cap_pct=85\nauto_bypass=1\nui_normalize=1\npower_tier=67\nrevchg=0\npolicy_source=user\n");
    write_file_str(p_unatt, "0\n");
    write_file_str(p_dp, "disconnected\n");
    assert(w39_guard_step(&ctx, 40000, 40000ULL, &snap) == W39_OK);
    assert(snap.eff_cap_pct == 85 && snap.eff_power_tier_w == 67 && snap.eff_ui_normalize);

    w39_guard_destroy(&ctx);

    // Test dijun_data_seed binary: fresh seed + legacy in-place upgrade + user preservation
    assert(seed_bin && access(seed_bin, X_OK) == 0);
    {
        char sr_s[512], out[512], buf[512], c1[640], c2[640];
        snprintf(sr_s, sizeof(sr_s), "%s/t4_seed_fresh", tmp);
        ensure_dir_p(sr_s);
        char *argv_fresh[] = {
            const_cast<char *>(seed_bin),
            const_cast<char *>("--sysroot"), sr_s,
            const_cast<char *>("--unattended"), const_cast<char *>("0"),
            nullptr
        };
        assert(run_proc_capture(seed_bin, argv_fresh, out, sizeof(out)) == 0);
        snprintf(c1, sizeof(c1), "%s/data/vendor/dijun/charging_policy.conf", sr_s);
        snprintf(c2, sizeof(c2), "%s/data/vendor/dijun/charge_policy.cfg", sr_s);
        assert(read_file_str(c1, buf, sizeof(buf)) && strstr(buf, "policy_source=seed\n") != nullptr);
        assert(read_file_str(c2, buf, sizeof(buf)) && strstr(buf, "policy_source=seed\n") != nullptr);

        // Legacy pre-Mod10 126B + 64B upgrade
        write_file_str(c1, leg_conf_100);
        write_file_str(c2, leg_cfg_100);
        assert(run_proc_capture(seed_bin, argv_fresh, out, sizeof(out)) == 0);
        assert(strstr(out, "upgraded=2") != nullptr);
        assert(read_file_str(c1, buf, sizeof(buf)) && strstr(buf, "policy_source=seed\n") != nullptr);
        assert(read_file_str(c2, buf, sizeof(buf)) && strstr(buf, "policy_source=seed\n") != nullptr);

        // User-customized file MUST NOT be overwritten
        write_file_str(c1, user_conf_100);
        assert(run_proc_capture(seed_bin, argv_fresh, out, sizeof(out)) == 0);
        assert(read_file_str(c1, buf, sizeof(buf)) && strstr(buf, "policy_source=user\n") != nullptr);

        // Large (>6 KiB) public_persist_parameters: last-line-wins & beats stale unattended_mode!
        char sr_lg[512], pp_lg[640], um_lg[640], c1_lg[640];
        snprintf(sr_lg, sizeof(sr_lg), "%s/t4_seed_large_pp", tmp);
        snprintf(pp_lg, sizeof(pp_lg), "%s/data/service/el1/startup/parameters/public_persist_parameters", sr_lg);
        snprintf(um_lg, sizeof(um_lg), "%s/data/vendor/dijun/unattended_mode", sr_lg);
        snprintf(c1_lg, sizeof(c1_lg), "%s/data/vendor/dijun/charging_policy.conf", sr_lg);
        {
            char big[8192];
            size_t pos = 0;
            pos += static_cast<size_t>(snprintf(big + pos, sizeof(big) - pos, "persist.dijun.unattended_mode=\"1\"\n"));
            while (pos < 6000) {
                pos += static_cast<size_t>(snprintf(big + pos, sizeof(big) - pos,
                                                    "persist.other.padding.key.%zu=\"value_padding_0123456789\"\n", pos));
            }
            pos += static_cast<size_t>(snprintf(big + pos, sizeof(big) - pos, "persist.dijun.unattended_mode=\"0\"\n"));
            write_file_str(pp_lg, big);
            write_file_str(um_lg, "1\n");
        }
        char *argv_auto[] = {
            const_cast<char *>(seed_bin),
            const_cast<char *>("--sysroot"), sr_lg,
            nullptr
        };
        assert(run_proc_capture(seed_bin, argv_auto, out, sizeof(out)) == 0);
        assert(read_file_str(c1_lg, buf, sizeof(buf)) && strstr(buf, "charge_limit_pct=100\n") != nullptr);

        // Now flip last line past 6 KiB to "1" -> fresh sysroot must seed unattended 80%!
        (void)unlink(c1_lg);
        {
            char big2[8192];
            size_t pos = 0;
            while (pos < 6000) {
                pos += static_cast<size_t>(snprintf(big2 + pos, sizeof(big2) - pos,
                                                    "persist.other.padding.key.%zu=\"value_padding_0123456789\"\n", pos));
            }
            pos += static_cast<size_t>(snprintf(big2 + pos, sizeof(big2) - pos, "persist.dijun.unattended_mode=\"1\"\n"));
            write_file_str(pp_lg, big2);
            write_file_str(um_lg, "0\n");
        }
        assert(run_proc_capture(seed_bin, argv_auto, out, sizeof(out)) == 0);
        assert(read_file_str(c1_lg, buf, sizeof(buf)) && strstr(buf, "charge_limit_pct=80\n") != nullptr);
    }

    // Test control_bridge.c writes policy_source=user to BOTH charging_policy.conf and charge_policy.cfg
    {
        char ipc_sock[256];
        snprintf(ipc_sock, sizeof(ipc_sock), "%s/t4_ctrl.sock", tmp);
        MockCtrlIpcSrv srv;
        srv.Start(ipc_sock);
        ctrl_bridge_set_socket_path(ipc_sock);
        assert(ctrl_bridge_set_group2_charging(100U, 0U, 1U, 90U, 1U, 0U) == 0);
        srv.Stop();
        assert(srv.req_cnt == 2);
        assert(strncmp(srv.payloads[0], "charging_policy.conf\n", 21) == 0);
        assert(strstr(srv.payloads[0], "policy_source=user\n") != nullptr);
        assert(strncmp(srv.payloads[1], "charge_policy.cfg\n", 18) == 0);
        assert(strstr(srv.payloads[1], "policy_source=user\n") != nullptr);
    }

    printf("  [PASS] TASK4_DUAL_MODE_CHARGING_POLICY\n");
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *wait_bin = (argc > 1) ? argv[1] : nullptr;
    const char *seed_bin = (argc > 2) ? argv[2] : nullptr;

    char tmpl[] = "/tmp/test_mod10_closure_XXXXXX";
    char *tmp = mkdtemp(tmpl);
    assert(tmp != nullptr);

    int fd_before = count_open_fds();
    test_task1_rild_barrier(tmp, wait_bin);
    test_task2_ril_vendor_abi(tmp);
    test_task4_charging_policy(tmp, seed_bin);
    int fd_after = count_open_fds();

    rm_tree_safe(tmp);
    (void)rmdir(tmp);

    assert(fd_before >= 0 && fd_after == fd_before);
    printf("TEST_MOD10_CLOSURE_HOST=PASS fd_delta=%d\n", fd_after - fd_before);
    return 0;
}
