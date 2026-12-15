/* SPDX-License-Identifier: Apache-2.0
 * Targeted Regression & Concurrency Suite for maybe_backfill_pdp_dns() Pure-IPv6 Path
 *
 * Runs under: Normal (-O2 -Wall -Wextra -Werror), ASan+UBSan+LSan, and TSan.
 * Zero private->public macro hacks: exercises AidlRadioV3Client solely through
 * public test entrypoints and an in-memory BinderNdkApi mock.
 *
 * Covers:
 *   1. Pre-fix failure reproduction: multi-PDN cache with IPv4 entry ahead of target
 *      pure-IPv6 entry (order dependence, IPv4 hijack -> empty after v6 filter,
 *      stale IPv4 DNS on incoming pure-IPv6 item blocking same-connection backfill).
 *   2. Exhaustive 24-permutation (4!) order invariance for a 4-item cache
 *      (IPv4, IMS IPv6, MMS IPv6, target pure-IPv6) and dual-stack same-connection
 *      cache extraction.
 *   3. Secondary-DNS-only backfill (empty/placeholder/IPv4 primary + valid IPv6 dns_sec)
 *      and verbatim preservation of existing carrier IPv6 DNS (primary or secondary-only).
 *   4. Strict rejection of cross-connection IPv6 DNS, CID/interface mismatch, cid<=0,
 *      empty/non-cellular/malformed net_port_name, mismatched pdu_session_id,
 *      inactive/IPv4-only/unknown-family cache entries, cross-SIM leak, plus
 *      identical duplicate acceptance (1/1) and bidirectional duplicate-CID conflict
 *      rejection across primary, secondary-only, and single-vs-dual DNS (6/6).
 *   5. Non-regression for MMS (via mms_cid_ and is_mms_apn_name), IPv4-only,
 *      dual-stack IPV4V6, CLAT 464XLAT start/stop handoff, same-SIM cross-interface
 *      CLAT switch (wwan1 -> wwan3) with full OS kill/waitpid & sysctl mock isolation,
 *      and SLAAC netdev reconcile.
 *   6. Boundary safety (null/inactive/invalid slot, non-NUL-terminated wire buffers,
 *      96-byte buffer cap), strict FD-count & pthread_create guards, and 8-thread
 *      TSan concurrency stress (including concurrent mms_cid_ updates) with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#include "../src/ril/dijun_ril_bridge.cpp"

namespace {

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (cond) {                                                                  \
            ++g_pass;                                                                \
        } else {                                                                     \
            ++g_fail;                                                                \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
        }                                                                            \
    } while (0)

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(d);
    return n;
}

static struct dijun_ril_pdp_item_wire make_pdp(int32_t cid, int32_t active,
                                               const char *type, const char *ifname,
                                               const char *addr, const char *dns1,
                                               const char *dns2 = "",
                                               const char *gw = "",
                                               const char *pcscf = "",
                                               int32_t pdu_sid = 0)
{
    struct dijun_ril_pdp_item_wire it {};
    it.cid = cid;
    it.active = active;
    it.mtu = 1500;
    it.pdu_session_id = pdu_sid;
    if (type) copy_str(it.type, sizeof(it.type), type);
    if (ifname) copy_str(it.net_port_name, sizeof(it.net_port_name), ifname);
    if (addr) copy_str(it.address, sizeof(it.address), addr);
    if (dns1) copy_str(it.dns, sizeof(it.dns), dns1);
    if (dns2) copy_str(it.dns_sec, sizeof(it.dns_sec), dns2);
    if (gw) copy_str(it.gateway, sizeof(it.gateway), gw);
    if (pcscf) copy_str(it.pcscf_prim, sizeof(it.pcscf_prim), pcscf);
    return it;
}

struct ClatEvent {
    int slot = -1;
    std::string ifname;
    std::string dns64;
    bool start = false;
};

struct ClatRecorder {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ClatEvent> events;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        events.clear();
        pthread_mutex_unlock(&mu);
    }

    std::vector<ClatEvent> Snapshot()
    {
        pthread_mutex_lock(&mu);
        auto cp = events;
        pthread_mutex_unlock(&mu);
        return cp;
    }
};

static int nftw_remove_cb(const char *fpath, const struct stat *, int, struct FTW *)
{
    return remove(fpath);
}

static bool remove_tree_safe(const std::string &dir)
{
    if (dir.empty() || dir == "/" || dir == ".") return false;
    return nftw(dir.c_str(), nftw_remove_cb, 16, FTW_DEPTH | FTW_PHYS) == 0;
}

static bool write_text_file(const std::string &path, const char *txt)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t len = strlen(txt);
    ssize_t wr = (len > 0) ? write(fd, txt, len) : 0;
    close(fd);
    return wr == static_cast<ssize_t>(len);
}

static std::string read_text_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[256]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return "";
    return std::string(buf, static_cast<size_t>(n));
}

static std::string make_isolated_mock_net_root(const char *prefix)
{
    const char *home = getenv("HOME");
    std::string base_dir = (home && home[0])
                               ? (std::string(home) + "/.cache/uniohos-tmp")
                               : std::string(".");
    if (home && home[0]) {
        std::string cache_dir = std::string(home) + "/.cache";
        if (mkdir(cache_dir.c_str(), 0700) != 0 && errno != EEXIST) return "";
    }
    if (mkdir(base_dir.c_str(), 0700) != 0 && errno != EEXIST) return "";
    std::string tpl = base_dir + "/" + prefix + "_XXXXXX";
    std::vector<char> tpl_buf(tpl.begin(), tpl.end());
    tpl_buf.push_back('\0');
    char *mdir = mkdtemp(tpl_buf.data());
    if (!mdir) return "";

    std::string root(mdir);
    auto mk = [&](const char *rel) -> bool {
        return mkdir((root + "/" + rel).c_str(), 0700) == 0;
    };
    bool ok = mk("sys") &&
              mk("sys/class") &&
              mk("sys/class/net") &&
              mk("proc") &&
              mk("proc/net") &&
              mk("proc/sys") &&
              mk("proc/sys/net") &&
              mk("proc/sys/net/ipv6") &&
              mk("proc/sys/net/ipv6/conf") &&
              write_text_file(root + "/proc/net/if_inet6", "") &&
              write_text_file(root + "/proc/net/ipv6_route", "") &&
              write_text_file(root + "/proc/net/route", "");

    const char *ifaces[] = {"wwan0", "wwan1", "wwan2", "wwan3", "ccmni0"};
    const char *knobs[] = {"disable_ipv6", "accept_ra", "proxy_ndp"};
    for (const char *ifn : ifaces) {
        if (!ok) break;
        std::string conf_dir = std::string("proc/sys/net/ipv6/conf/") + ifn;
        ok = mk(conf_dir.c_str());
        for (const char *k : knobs) {
            if (!ok) break;
            ok = write_text_file(root + "/" + conf_dir + "/" + k, "0\n");
        }
    }
    if (!ok) {
        (void)remove_tree_safe(root);
        return "";
    }
    return root;
}

static std::string g_default_mock_net_root;

using SetEnvFn = int (*)(const char *, const char *, int);
using GetEnvFn = const char *(*)(const char *);

static int host_setenv_adapter(const char *name, const char *value, int overwrite)
{
    return setenv(name, value, overwrite);
}

static const char *host_getenv_adapter(const char *name)
{
    return getenv(name);
}

static bool apply_isolated_mock_net_root_checked(const std::string &target_dir,
                                                 SetEnvFn set_fn = host_setenv_adapter,
                                                 GetEnvFn get_fn = host_getenv_adapter)
{
    if (target_dir.empty() || target_dir == "/" || target_dir == "." || !set_fn || !get_fn) {
        return false;
    }
    if (set_fn("DIJUN_RIL_MOCK_NET_ROOT", target_dir.c_str(), 1) != 0) {
        return false;
    }
    const char *readback = get_fn("DIJUN_RIL_MOCK_NET_ROOT");
    if (!readback || readback[0] == '\0' || target_dir != readback) {
        return false;
    }
    return true;
}

/* Creates an isolated mock net root and binds DIJUN_RIL_MOCK_NET_ROOT to it.
 * Fail-closed: if creation, setenv(), or getenv() readback verification fails,
 * immediately deletes the newly created temp directory, clears *out_root, and returns false. */
static bool setup_isolated_mock_net_root_checked(const char *prefix,
                                                 std::string *out_root,
                                                 SetEnvFn set_fn = host_setenv_adapter,
                                                 GetEnvFn get_fn = host_getenv_adapter)
{
    if (!out_root) return false;
    out_root->clear();
    std::string dir = make_isolated_mock_net_root(prefix);
    if (dir.empty()) {
        return false;
    }
    if (!apply_isolated_mock_net_root_checked(dir, set_fn, get_fn)) {
        (void)remove_tree_safe(dir);
        return false;
    }
    *out_root = dir;
    return true;
}

static bool is_mock_net_root_active_and_exact(const std::string &expected_dir)
{
    if (expected_dir.empty() || expected_dir == "/" || expected_dir == ".") return false;
    const char *cur = getenv("DIJUN_RIL_MOCK_NET_ROOT");
    return (cur && cur[0] != '\0' && expected_dir == cur);
}

namespace mock_root_neg {
static std::string last_target;
static int set_calls = 0;

static void reset()
{
    last_target.clear();
    set_calls = 0;
}

static int setenv_fail(const char *, const char *val, int)
{
    ++set_calls;
    last_target = val ? val : "";
    errno = ENOMEM;
    return -1;
}

static int setenv_ok_record(const char *, const char *val, int)
{
    ++set_calls;
    last_target = val ? val : "";
    return 0;
}

static const char *getenv_null(const char *) { return nullptr; }
static const char *getenv_empty(const char *) { return ""; }
static const char *getenv_mismatch_slash(const char *) { return "/"; }
static const char *getenv_mismatch_other(const char *) { return "/nonexistent/wrong_mock_root"; }
static const char *getenv_echo_last(const char *) { return last_target.c_str(); }

static bool path_exists(const std::string &p)
{
    struct stat st {};
    return !p.empty() && stat(p.c_str(), &st) == 0;
}
} /* namespace mock_root_neg */

static void test_suite0_mock_net_root_fail_closed_selfcheck()
{
    /* 0a. Reject empty/root/dot paths without touching setenv() */
    mock_root_neg::reset();
    CHECK(!apply_isolated_mock_net_root_checked("", mock_root_neg::setenv_ok_record, mock_root_neg::getenv_echo_last) &&
          !apply_isolated_mock_net_root_checked("/", mock_root_neg::setenv_ok_record, mock_root_neg::getenv_echo_last) &&
          !apply_isolated_mock_net_root_checked(".", mock_root_neg::setenv_ok_record, mock_root_neg::getenv_echo_last) &&
          mock_root_neg::set_calls == 0,
          "S0a: reject empty/root/dot mock net root without calling setenv (calls=%d)",
          mock_root_neg::set_calls);

    /* 0b. setenv() returning non-zero MUST fail-closed and delete the temp dir */
    mock_root_neg::reset();
    std::string out;
    bool ok_fail = setup_isolated_mock_net_root_checked(
        "dijun_v6dns_neg_setf", &out, mock_root_neg::setenv_fail, mock_root_neg::getenv_echo_last);
    CHECK(!ok_fail && out.empty() && mock_root_neg::set_calls == 1 &&
          !mock_root_neg::last_target.empty() && !mock_root_neg::path_exists(mock_root_neg::last_target),
          "S0b: setenv failure fails closed and removes temp dir (ok=%d exists=%d)",
          ok_fail ? 1 : 0, mock_root_neg::path_exists(mock_root_neg::last_target) ? 1 : 0);

    /* 0c. setenv()==0 but getenv() readback NULL / empty / "/" / mismatched path MUST fail-closed & clean up */
    struct ReadbackCase {
        const char *tag;
        GetEnvFn get_fn;
    };
    const ReadbackCase cases[] = {
        {"null", mock_root_neg::getenv_null},
        {"empty", mock_root_neg::getenv_empty},
        {"slash", mock_root_neg::getenv_mismatch_slash},
        {"wrong_path", mock_root_neg::getenv_mismatch_other},
    };
    for (const auto &rc : cases) {
        mock_root_neg::reset();
        std::string tmp_out;
        bool ok_rb = setup_isolated_mock_net_root_checked(
            "dijun_v6dns_neg_rb", &tmp_out, mock_root_neg::setenv_ok_record, rc.get_fn);
        CHECK(!ok_rb && tmp_out.empty() && mock_root_neg::set_calls == 1 &&
              !mock_root_neg::last_target.empty() && !mock_root_neg::path_exists(mock_root_neg::last_target),
              "S0c(%s): getenv readback mismatch fails closed and cleans up temp dir", rc.tag);
    }

    /* 0d. Real process env remains strictly bound to g_default_mock_net_root after negative self-checks */
    CHECK(is_mock_net_root_active_and_exact(g_default_mock_net_root) &&
          mock_root_neg::path_exists(g_default_mock_net_root + "/proc/sys/net/ipv6/conf/wwan1/proxy_ndp"),
          "S0d: real process DIJUN_RIL_MOCK_NET_ROOT stays strictly bound to isolated default root");
}

static int clat_hook_cb(void *ctx, int slot, const char *ifname, const char *dns64, bool start)
{
    auto *rec = static_cast<ClatRecorder *>(ctx);
    pthread_mutex_lock(&rec->mu);
    rec->events.push_back(ClatEvent{
        slot,
        ifname ? ifname : "",
        dns64 ? dns64 : "",
        start,
    });
    pthread_mutex_unlock(&rec->mu);
    /* Return safe active sentinel 1 (never a real OS PID > 1). */
    return start ? 1 : 0;
}

/* Adversarial mock hook returning synthetic PID 4242 on start to verify production
 * reconcile_clatd_for_pdp_item() clamps stored clat_pid_ and NEVER calls OS kill()/waitpid(). */
static int clat_hook_adversarial_pid_cb(void *ctx, int slot, const char *ifname, const char *dns64, bool start)
{
    (void)clat_hook_cb(ctx, slot, ifname, dns64, start);
    return start ? 4242 : 0;
}

static int clat_noop_seed_cb(void *, int, const char *, const char *, bool)
{
    return -1;
}

/* ============================================================================
 * Minimal In-Memory Mock BinderNdkApi + Parcel for driving real IRadioData
 * setupDataCallResponse (sets mms_cid_) and dataCallListChanged (sets cache)
 * without any private->public macro tricks.
 * ============================================================================ */
struct FakeParcel {
    std::vector<uint8_t> buf;
    size_t pos = 0;

    void write_raw(const void *p, size_t n)
    {
        if (pos + n > buf.size()) buf.resize(pos + n, 0);
        if (n > 0) memcpy(buf.data() + pos, p, n);
        pos += n;
    }

    bool read_raw(void *p, size_t n) const
    {
        if (pos + n > buf.size()) return false;
        if (n > 0) memcpy(p, buf.data() + pos, n);
        const_cast<FakeParcel *>(this)->pos += n;
        return true;
    }

    void write_i32(int32_t v) { write_raw(&v, sizeof(v)); }
    void write_i64(int64_t v) { write_raw(&v, sizeof(v)); }
    void write_bool(bool v)
    {
        uint8_t b = v ? 1u : 0u;
        write_raw(&b, 1u);
    }
    void write_str(const char *s)
    {
        if (!s) {
            write_i32(-1);
            return;
        }
        int32_t n = static_cast<int32_t>(strlen(s));
        write_i32(n);
        write_raw(s, static_cast<size_t>(n));
    }

    bool read_i32(int32_t *out) const { return read_raw(out, sizeof(*out)); }
    bool read_i64(int64_t *out) const { return read_raw(out, sizeof(*out)); }
    bool read_bool(bool *out) const
    {
        uint8_t b = 0;
        if (!read_raw(&b, 1u)) return false;
        *out = (b != 0u);
        return true;
    }
    bool read_str(std::string *out) const
    {
        int32_t n = -1;
        if (!read_i32(&n)) return false;
        if (n < 0) {
            *out = "";
            return true;
        }
        if (pos + static_cast<size_t>(n) > buf.size()) return false;
        out->assign(reinterpret_cast<const char *>(buf.data() + pos), static_cast<size_t>(n));
        const_cast<FakeParcel *>(this)->pos += static_cast<size_t>(n);
        return true;
    }
};

struct FakeClass {
    std::string desc;
    OnCreateFn on_create = nullptr;
    OnDestroyFn on_destroy = nullptr;
    OnTransactFn on_transact = nullptr;
};

struct FakeBinder {
    FakeClass *cls = nullptr;
    void *user_data = nullptr;
    std::string service_name;
};

struct FakeBinderEnv {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<FakeClass *> classes;
    std::vector<FakeBinder *> binders;
    FakeBinder *data_resp_binder[2] = {nullptr, nullptr};
    FakeBinder *data_ind_binder[2] = {nullptr, nullptr};
    int32_t last_setup_serial[2] = {0, 0};

    void Cleanup()
    {
        pthread_mutex_lock(&mu);
        for (FakeBinder *b : binders) delete b;
        binders.clear();
        for (FakeClass *c : classes) delete c;
        classes.clear();
        data_resp_binder[0] = data_resp_binder[1] = nullptr;
        data_ind_binder[0] = data_ind_binder[1] = nullptr;
        last_setup_serial[0] = last_setup_serial[1] = 0;
        pthread_mutex_unlock(&mu);
    }
};

static FakeBinderEnv g_fenv;

static AIBinder_Class *fake_define_class(const char *iface, OnCreateFn oc,
                                         OnDestroyFn od,
                                         OnTransactFn ot)
{
    auto *c = new FakeClass();
    c->desc = iface ? iface : "";
    c->on_create = oc;
    c->on_destroy = od;
    c->on_transact = ot;
    pthread_mutex_lock(&g_fenv.mu);
    g_fenv.classes.push_back(c);
    pthread_mutex_unlock(&g_fenv.mu);
    return reinterpret_cast<AIBinder_Class *>(c);
}

static AIBinder *fake_new_binder(const AIBinder_Class *cls, void *args)
{
    auto *c = const_cast<FakeClass *>(reinterpret_cast<const FakeClass *>(cls));
    auto *b = new FakeBinder();
    b->cls = c;
    b->user_data = (c && c->on_create) ? c->on_create(args) : args;
    pthread_mutex_lock(&g_fenv.mu);
    g_fenv.binders.push_back(b);
    if (c && c->desc == "android.hardware.radio.data.IRadioDataResponse") {
        if (!g_fenv.data_resp_binder[0]) g_fenv.data_resp_binder[0] = b;
        else if (!g_fenv.data_resp_binder[1]) g_fenv.data_resp_binder[1] = b;
    } else if (c && c->desc == "android.hardware.radio.data.IRadioDataIndication") {
        if (!g_fenv.data_ind_binder[0]) g_fenv.data_ind_binder[0] = b;
        else if (!g_fenv.data_ind_binder[1]) g_fenv.data_ind_binder[1] = b;
    }
    pthread_mutex_unlock(&g_fenv.mu);
    return reinterpret_cast<AIBinder *>(b);
}

static void *fake_get_user_data(AIBinder *b)
{
    auto *fb = reinterpret_cast<FakeBinder *>(b);
    return fb ? fb->user_data : nullptr;
}

static AIBinder *fake_check_service(const char *fq)
{
    if (!fq) return nullptr;
    if (strstr(fq, "IRadioModem/") || strstr(fq, "IRadioData/") || strstr(fq, "IRadioSim/")) {
        auto *b = new FakeBinder();
        b->service_name = fq;
        pthread_mutex_lock(&g_fenv.mu);
        g_fenv.binders.push_back(b);
        pthread_mutex_unlock(&g_fenv.mu);
        return reinterpret_cast<AIBinder *>(b);
    }
    return nullptr;
}

static bool fake_is_alive(const AIBinder *b) { return b != nullptr; }
static void fake_inc_strong(AIBinder *) {}
static void fake_dec_strong(AIBinder *) {}
static bool fake_assoc_class(AIBinder *b, const AIBinder_Class *cls)
{
    auto *fb = reinterpret_cast<FakeBinder *>(b);
    if (fb) fb->cls = const_cast<FakeClass *>(reinterpret_cast<const FakeClass *>(cls));
    return true;
}
static void fake_mark_vintf(AIBinder *) {}
static void fake_start_pool() {}
static binder_status_t fake_set_max_threads(uint32_t) { return 0; }

static binder_status_t fake_prepare_tx(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new FakeParcel());
    return 0;
}

static binder_status_t fake_transact(AIBinder *b, transaction_code_t code, AParcel **in,
                                     AParcel **out, binder_flags_t)
{
    auto *fb = reinterpret_cast<FakeBinder *>(b);
    auto *fp = (in && *in) ? reinterpret_cast<FakeParcel *>(*in) : nullptr;
    if (fb && fp && code == 13u && strstr(fb->service_name.c_str(), "IRadioData/")) {
        int slot = strstr(fb->service_name.c_str(), "slot2") ? 1 : 0;
        size_t saved = fp->pos;
        fp->pos = 0;
        int32_t ser = 0;
        if (fp->read_i32(&ser)) {
            pthread_mutex_lock(&g_fenv.mu);
            g_fenv.last_setup_serial[slot] = ser;
            pthread_mutex_unlock(&g_fenv.mu);
        }
        fp->pos = saved;
    }
    if (in && *in) {
        delete reinterpret_cast<FakeParcel *>(*in);
        *in = nullptr;
    }
    if (out) *out = nullptr;
    return 0;
}

static void fake_parcel_delete(AParcel *p) { delete reinterpret_cast<FakeParcel *>(p); }
static int32_t fake_get_pos(const AParcel *p)
{
    return static_cast<int32_t>(reinterpret_cast<const FakeParcel *>(p)->pos);
}
static binder_status_t fake_set_pos(const AParcel *p, int32_t pos)
{
    auto *fp = const_cast<FakeParcel *>(reinterpret_cast<const FakeParcel *>(p));
    if (pos < 0 || static_cast<size_t>(pos) > fp->buf.size()) return -EINVAL;
    fp->pos = static_cast<size_t>(pos);
    return 0;
}
static binder_status_t fake_write_i32(AParcel *p, int32_t v)
{
    reinterpret_cast<FakeParcel *>(p)->write_i32(v);
    return 0;
}
static binder_status_t fake_write_i64(AParcel *p, int64_t v)
{
    reinterpret_cast<FakeParcel *>(p)->write_i64(v);
    return 0;
}
static binder_status_t fake_write_bool(AParcel *p, bool v)
{
    reinterpret_cast<FakeParcel *>(p)->write_bool(v);
    return 0;
}
static binder_status_t fake_write_byte(AParcel *p, int8_t v)
{
    reinterpret_cast<FakeParcel *>(p)->write_raw(&v, 1u);
    return 0;
}
static binder_status_t fake_write_str(AParcel *p, const char *s, int32_t len)
{
    auto *fp = reinterpret_cast<FakeParcel *>(p);
    if (!s || len < 0) {
        fp->write_i32(-1);
    } else {
        fp->write_i32(len);
        fp->write_raw(s, static_cast<size_t>(len));
    }
    return 0;
}
static binder_status_t fake_write_binder(AParcel *p, AIBinder *b)
{
    uintptr_t u = reinterpret_cast<uintptr_t>(b);
    reinterpret_cast<FakeParcel *>(p)->write_raw(&u, sizeof(u));
    return 0;
}
static binder_status_t fake_read_i32(const AParcel *p, int32_t *v)
{
    return reinterpret_cast<const FakeParcel *>(p)->read_i32(v) ? 0 : -EINVAL;
}
static binder_status_t fake_read_i64(const AParcel *p, int64_t *v)
{
    return reinterpret_cast<const FakeParcel *>(p)->read_i64(v) ? 0 : -EINVAL;
}
static binder_status_t fake_read_bool(const AParcel *p, bool *v)
{
    return reinterpret_cast<const FakeParcel *>(p)->read_bool(v) ? 0 : -EINVAL;
}
static binder_status_t fake_read_str(const AParcel *p, void *data, ParcelStringAllocFn alloc)
{
    std::string s;
    if (!reinterpret_cast<const FakeParcel *>(p)->read_str(&s)) return -EINVAL;
    char *dst = nullptr;
    if (!alloc(data, static_cast<int32_t>(s.size() + 1u), &dst) || !dst) return -ENOMEM;
    memcpy(dst, s.c_str(), s.size() + 1u);
    return 0;
}

static BinderNdkApi make_fake_binder_api()
{
    BinderNdkApi api {};
    api.ok = true;
    api.checkService = fake_check_service;
    api.setMaxThreads = fake_set_max_threads;
    api.startThreadPool = fake_start_pool;
    api.defineClass = fake_define_class;
    api.newBinder = fake_new_binder;
    api.getUserData = fake_get_user_data;
    api.isAlive = fake_is_alive;
    api.incStrong = fake_inc_strong;
    api.decStrong = fake_dec_strong;
    api.associateClass = fake_assoc_class;
    api.markVintfStability = fake_mark_vintf;
    api.prepareTx = fake_prepare_tx;
    api.transact = fake_transact;
    api.parcelDelete = fake_parcel_delete;
    api.getDataPos = fake_get_pos;
    api.setDataPos = fake_set_pos;
    api.writeInt32 = fake_write_i32;
    api.writeInt64 = fake_write_i64;
    api.writeBool = fake_write_bool;
    api.writeByte = fake_write_byte;
    api.writeString = fake_write_str;
    api.writeStrongBinder = fake_write_binder;
    api.readInt32 = fake_read_i32;
    api.readInt64 = fake_read_i64;
    api.readBool = fake_read_bool;
    api.readString = fake_read_str;
    return api;
}

static void write_radio_resp_info(FakeParcel &p, int32_t serial, int32_t err)
{
    p.write_i32(1); /* nonNull */
    size_t start = p.pos;
    p.write_i32(0); /* size placeholder */
    p.write_i32(0); /* type=SOLICITED */
    p.write_i32(serial);
    p.write_i32(err);
    size_t end = p.pos;
    int32_t sz = static_cast<int32_t>(end - start);
    p.pos = start;
    p.write_i32(sz);
    p.pos = end;
}

static void write_setup_dc_parcel(FakeParcel &p, int32_t cause, int32_t cid, int32_t active,
                                  int32_t pdp_type, const char *ifname,
                                  const std::vector<const char *> &addrs,
                                  const std::vector<const char *> &dnses,
                                  const std::vector<const char *> &gws,
                                  const std::vector<const char *> &pcscfs = {},
                                  int32_t mtu4 = 1500, int32_t mtu6 = 1500)
{
    p.write_i32(1); /* nonNull */
    size_t start = p.pos;
    p.write_i32(0);
    p.write_i32(cause);
    p.write_i64(-1);
    p.write_i32(cid);
    p.write_i32(active);
    p.write_i32(pdp_type);
    p.write_str(ifname ? ifname : "");

    /* LinkAddress[] */
    p.write_i32(static_cast<int32_t>(addrs.size()));
    for (const char *a : addrs) {
        p.write_i32(1);
        size_t ls = p.pos;
        p.write_i32(0);
        p.write_str(a);
        size_t le = p.pos;
        int32_t lsz = static_cast<int32_t>(le - ls);
        p.pos = ls;
        p.write_i32(lsz);
        p.pos = le;
    }

    auto write_vec = [&](const std::vector<const char *> &v) {
        p.write_i32(static_cast<int32_t>(v.size()));
        for (const char *s : v) p.write_str(s);
    };
    write_vec(dnses);
    write_vec(gws);
    write_vec(pcscfs);
    p.write_i32(mtu4);
    p.write_i32(mtu6);

    size_t end = p.pos;
    int32_t sz = static_cast<int32_t>(end - start);
    p.pos = start;
    p.write_i32(sz);
    p.pos = end;
}

static void drain_fd_nonblock(int fd)
{
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    uint8_t sink[1024];
    while (recv(fd, sink, sizeof(sink), 0) > 0) {}
}

/* ============================================================================
 * Suite 1: Core Pure-IPv6 Bug Reproduction & Permutation Invariance
 * ============================================================================ */
static void test_suite1_pure_ipv6_repro_and_order()
{
    /* 1a. IPv4 connection at cache index 0 + target pure-IPv6 connection at index 1.
     * Pre-fix bug: loop grabbed index 0 IPv4 DNS, broke, then v6 filter stripped it -> BOTH EMPTY! */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32",
                                            "223.87.253.100", "223.87.253.253", "10.9.104.1"));
        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                            "2409:8062:2000:1::1", "2409:8062:2000:1::2", "fe80::1"));

        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "", "fe80::1");
        cli.TestBackfillAndReconcilePdp(0, &item);

        CHECK(strcmp(item.dns, "2409:8062:2000:1::1") == 0 &&
              strcmp(item.dns_sec, "2409:8062:2000:1::2") == 0,
              "S1a: pure-IPv6 backfills own IPv6 DNS even when IPv4 PDN sits first in cache "
              "(got dns='%s' dns_sec='%s')", item.dns, item.dns_sec);

        auto evs = clat.Snapshot();
        CHECK(evs.size() == 1u && evs[0].start && evs[0].ifname == "wwan1" &&
              evs[0].dns64 == "2409:8062:2000:1::1",
              "S1a-CLAT: clatd receives carrier IPv6 DNS64 on wwan1 (cnt=%zu dns64='%s')",
              evs.size(), evs.empty() ? "" : evs[0].dns64.c_str());
    }

    /* 1b. Exhaustive 24-permutation (4!) 4-entry cache (IPv4 + IMS IPv6 + MMS IPv6 + target IPv6):
     * EVERY permutation of cache insertion order MUST yield identical IPv6 DNS and CLAT DNS64. */
    {
        struct dijun_ril_pdp_item_wire entries[4] = {
            make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32", "223.87.253.100", "223.87.253.253"),
            make_pdp(5, 2, "IPV6", "wwan2", "2409:8000:1::2/64", "2409:8000:1::53", "", "", "2409:8000:1::10"),
            make_pdp(3, 2, "IPV6", "wwan3", "2409:8000:2::2/64", "2409:8000:2::53", "2409:8000:2::54"),
            make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:2000:1::1", "2409:8062:2000:1::2"),
        };
        int perm[4] = {0, 1, 2, 3};
        int perm_count = 0;
        int perm_ok = 0;
        do {
            BridgeHub hub;
            ClatRecorder clat;
            AidlRadioV3Client cli(&hub);
            cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
            for (int k = 0; k < 4; ++k) {
                cli.TestUpsertCachedPdp(0, entries[perm[k]]);
            }
            auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
            cli.TestBackfillAndReconcilePdp(0, &item);
            auto evs = clat.Snapshot();
            bool ok = (strcmp(item.dns, "2409:8062:2000:1::1") == 0 &&
                       strcmp(item.dns_sec, "2409:8062:2000:1::2") == 0 &&
                       evs.size() == 1u && evs[0].start && evs[0].ifname == "wwan1" &&
                       evs[0].dns64 == "2409:8062:2000:1::1");
            if (ok) ++perm_ok;
            CHECK(ok,
                  "S1b(perm=%d [%d,%d,%d,%d]): 24-perm cache invariant "
                  "(got dns='%s' dns_sec='%s' clat_cnt=%zu dns64='%s')",
                  perm_count, perm[0], perm[1], perm[2], perm[3], item.dns, item.dns_sec,
                  evs.size(), evs.empty() ? "" : evs[0].dns64.c_str());
            ++perm_count;
        } while (std::next_permutation(perm, perm + 4));
        CHECK(perm_count == 24 && perm_ok == 24,
              "S1b-SUMMARY: 24/24 permutations passed (count=%d ok=%d)", perm_count, perm_ok);
        printf("[INFO] S1b 24-permutation matrix: %d/%d passed\n", perm_ok, perm_count);
    }

    /* 1c. Incoming pure-IPv6 item carries ONLY stale IPv4 DNS / link-local placeholders,
     * while cache holds same-connection valid IPv6 DNS. */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32", "223.87.253.100"));
        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                            "2409:8062:2000:1::1", "2409:8062:2000:1::2"));

        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                             "0.0.0.0 10.0.0.53", "fe80::1 114.114.114.114");
        cli.TestBackfillAndReconcilePdp(0, &item);
        CHECK(strcmp(item.dns, "2409:8062:2000:1::1") == 0 &&
              strcmp(item.dns_sec, "2409:8062:2000:1::2") == 0,
              "S1c: stale IPv4-only DNS on pure-IPv6 does not block same-connection v6 backfill "
              "(got dns='%s' dns_sec='%s')", item.dns, item.dns_sec);
    }

    /* 1d. Cached same-(cid, ifname) entry is dual-stack with mixed IPv4+IPv6 DNS:
     * pure-IPv6 backfill extracts ONLY global IPv6 DNS tokens with zero IPv4 leak. */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV4V6", "wwan1",
                                            "10.10.0.2/32 2409:8900::2/64",
                                            "223.87.253.100 2409:8062:2000:1::1",
                                            "223.87.253.253 2409:8062:2000:1::2"));
        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
        cli.TestBackfillAndReconcilePdp(0, &item);
        CHECK(strcmp(item.dns, "2409:8062:2000:1::1") == 0 &&
              strcmp(item.dns_sec, "2409:8062:2000:1::2") == 0 &&
              !has_ipv4_token(item.dns) && !has_ipv4_token(item.dns_sec),
              "S1d: dual-stack same-conn cache extracts only global IPv6 DNS (got '%s' / '%s')",
              item.dns, item.dns_sec);
    }
}

/* ============================================================================
 * Suite 2: Secondary-DNS-Only & Existing Carrier DNS Preservation
 * ============================================================================ */
static void test_suite2_secondary_dns_and_preservation()
{
    /* 2a. Cache entry has empty / placeholder / IPv4-only primary DNS, valid IPv6 in dns_sec ONLY */
    const char *prim_cases[3] = {"", "0.0.0.0 :: fe80::1", "223.87.253.100"};
    const char *sec_cases[3] = {"2409:8062:2000:1::2", "2409:8062:2000:1::2/128", "2409:8062:2000:1::2%wwan1"};
    for (int i = 0; i < 3; ++i) {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(1, 2, "IP", "wwan0", "10.0.0.2/32", "223.87.253.100"));
        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                            prim_cases[i], sec_cases[i]));

        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
        cli.TestBackfillAndReconcilePdp(0, &item);
        CHECK(strcmp(item.dns, "2409:8062:2000:1::2") == 0 && item.dns_sec[0] == '\0',
              "S2a(%d): secondary-only IPv6 DNS in cache promoted cleanly (got '%s' / '%s')",
              i, item.dns, item.dns_sec);
    }

    /* 2b. Existing valid carrier IPv6 DNS on incoming item MUST be preserved untouched */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                            "2409:8062:1111::1", "2409:8062:1111::2"));

        /* Primary carrier IPv6 present, secondary empty -> MUST NOT inject cached dns_sec */
        auto it1 = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:9999::1", "");
        cli.TestBackfillAndReconcilePdp(0, &it1);
        CHECK(strcmp(it1.dns, "2409:8062:9999::1") == 0 && it1.dns_sec[0] == '\0',
              "S2b-1: existing carrier primary IPv6 preserved without cache injection (got '%s' / '%s')",
              it1.dns, it1.dns_sec);

        /* Incoming secondary-only carrier IPv6 (with IPv4/placeholder primary) -> promoted & preserved */
        auto it2 = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "10.0.0.53", "2409:8062:9999::2");
        cli.TestBackfillAndReconcilePdp(0, &it2);
        CHECK(strcmp(it2.dns, "2409:8062:9999::2") == 0 && it2.dns_sec[0] == '\0',
              "S2b-2: incoming carrier secondary-only IPv6 promoted & preserved (got '%s' / '%s')",
              it2.dns, it2.dns_sec);

        /* Mixed carrier IPv4+IPv6 in both fields -> IPv4 stripped, both carrier IPv6 preserved */
        auto it3 = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                            "10.0.0.53 2409:8062:9999::1", "fe80::1 2409:8062:9999::2");
        cli.TestBackfillAndReconcilePdp(0, &it3);
        CHECK(strcmp(it3.dns, "2409:8062:9999::1") == 0 &&
              strcmp(it3.dns_sec, "2409:8062:9999::2") == 0,
              "S2b-3: mixed carrier DNS keeps both IPv6 verbatim (got '%s' / '%s')",
              it3.dns, it3.dns_sec);
    }
}

/* ============================================================================
 * Suite 3: Strict Negative Tests (Cross-Conn, Mismatch, Uncertain, Family, SIM)
 * ============================================================================ */
static void test_suite3_negative_rejections()
{
    /* 3a. Cross-connection IPv6 DNS (e.g. IMS on cid=5/wwan2) MUST NOT leak to cid=2/wwan1 */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(5, 2, "IPV6", "wwan2", "2409:8000:1::2/64",
                                            "2409:8000:1::53", "2409:8000:1::54", "fe80::1",
                                            "2409:8000:1::10"));
        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
        cli.TestBackfillAndReconcilePdp(0, &item);
        CHECK(item.dns[0] == '\0' && item.dns_sec[0] == '\0',
              "S3a: cross-connection IMS IPv6 DNS rejected (got '%s' / '%s')",
              item.dns, item.dns_sec);
        auto evs = clat.Snapshot();
        CHECK(evs.size() == 1u && evs[0].start && evs[0].dns64.empty(),
              "S3a-CLAT: clatd does NOT receive another connection's DNS64 (got '%s')",
              evs.empty() ? "<none>" : evs[0].dns64.c_str());
    }

    /* 3b. Same CID, DIFFERENT interface -> REJECT */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan0", "2409:8900::2/64", "2409:8062::1"));
        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
        cli.TestBackfillAndReconcilePdp(0, &item);
        CHECK(item.dns[0] == '\0' && item.dns_sec[0] == '\0',
              "S3b: same cid different ifname rejected (got '%s')", item.dns);
    }

    /* 3c. Different CID, SAME interface -> REJECT */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
        cli.TestUpsertCachedPdp(0, make_pdp(1, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062::1"));
        auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
        cli.TestBackfillAndReconcilePdp(0, &item);
        CHECK(item.dns[0] == '\0' && item.dns_sec[0] == '\0',
              "S3c: different cid same ifname rejected (got '%s')", item.dns);
    }

    /* 3d. Uncertain identity: cid<=0, empty ifname, non-cellular/garbage ifname, pdu_session_id conflict */
    {
        struct Case {
            const char *name;
            int32_t c_cid;
            const char *c_if;
            int32_t c_pdu;
            int32_t i_cid;
            const char *i_if;
            int32_t i_pdu;
        } cases[] = {
            {"cid=0", 0, "wwan1", 0, 0, "wwan1", 0},
            {"cid=-1", -1, "wwan1", 0, -1, "wwan1", 0},
            {"item-empty-if", 2, "wwan1", 0, 2, "", 0},
            {"cache-empty-if", 2, "", 0, 2, "wwan1", 0},
            {"both-empty-if", 2, "", 0, 2, "", 0},
            {"non-cellular-wlan0", 2, "wlan0", 0, 2, "wlan0", 0},
            {"placeholder-none", 2, "none", 0, 2, "none", 0},
            {"trailing-space-if", 2, "wwan1 ", 0, 2, "wwan1 ", 0},
            {"pdu-session-conflict", 2, "wwan1", 7, 2, "wwan1", 8},
        };
        for (const auto &tc : cases) {
            BridgeHub hub;
            ClatRecorder clat;
            AidlRadioV3Client cli(&hub);
            cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
            cli.TestUpsertCachedPdp(0, make_pdp(tc.c_cid, 2, "IPV6", tc.c_if,
                                                "2409:8900::2/64", "2409:8062::1", "", "", "", tc.c_pdu));
            auto item = make_pdp(tc.i_cid, 2, "IPV6", tc.i_if,
                                 "2409:8900::2/64", "", "", "", "", tc.i_pdu);
            cli.TestBackfillAndReconcilePdp(0, &item);
            CHECK(item.dns[0] == '\0' && item.dns_sec[0] == '\0',
                  "S3d(%s): uncertain identity rejected (got '%s')", tc.name, item.dns);
        }
    }

    /* 3e. Incompatible address family / inactive / invalid IPv6 DNS on same (cid, ifname) */
    {
        struct Case {
            const char *name;
            struct dijun_ril_pdp_item_wire cached;
        } cases[] = {
            {"dormant-active=1", make_pdp(2, 1, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062::1")},
            {"ipv4-only-addr", make_pdp(2, 2, "IP", "wwan1", "10.0.0.2/32", "2409:8062::1")},
            {"ipv4-addr-with-v6-type", make_pdp(2, 2, "IPV6", "wwan1", "10.0.0.2/32", "2409:8062::1")},
            {"v6-addr-with-IP-type", make_pdp(2, 2, "IP", "wwan1", "2409:8900::2/64", "2409:8062::1")},
            {"empty-addr-and-type", make_pdp(2, 2, "", "wwan1", "", "2409:8062::1")},
            {"unstructured-type", make_pdp(2, 2, "UNSTRUCTURED", "wwan1", "", "2409:8062::1")},
            {"non-global-v6-dns", make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                           ":: ::1 fe80::1 ff02::1", "114.114.114.114")},
        };
        for (const auto &tc : cases) {
            BridgeHub hub;
            ClatRecorder clat;
            AidlRadioV3Client cli(&hub);
            cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
            cli.TestUpsertCachedPdp(0, tc.cached);
            auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
            cli.TestBackfillAndReconcilePdp(0, &item);
            CHECK(item.dns[0] == '\0' && item.dns_sec[0] == '\0',
                  "S3e(%s): incompatible cache entry rejected (got '%s')", tc.name, item.dns);
        }
    }

    /* 3f. Cross-SIM isolation (slot 0 cache MUST NOT leak to slot 1 even with same cid & ifname) */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:0::1"));
        auto item1 = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::3/64", "", "");
        cli.TestBackfillAndReconcilePdp(1, &item1);
        CHECK(item1.dns[0] == '\0' && item1.dns_sec[0] == '\0',
              "S3f: slot 0 cache never leaks to slot 1 (got '%s')", item1.dns);
    }

    /* 3g. Duplicate (cid, ifname) cache entries fed via dataCallListChanged:
     *   - Identical duplicate entries (1/1): ACCEPT and propagate IPv6 DNS + CLAT DNS64.
     *   - Conflicting duplicate entries across primary, secondary-only, and single-vs-dual DNS
     *     in both orderings (6/6): REJECT backfill and pass empty DNS64 to clatd. */
    {
        struct DupCase {
            const char *name;
            std::vector<const char *> dns_a;
            std::vector<const char *> dns_b;
            bool expect_accept;
            const char *expect_dns1;
            const char *expect_dns2;
        };
        const std::vector<DupCase> dup_cases = {
            /* Positive 1/1: identical duplicate entries */
            {"identical-dup-dual-dns",
             {"2409:8062:2000:1::1", "2409:8062:2000:1::2"},
             {"2409:8062:2000:1::1", "2409:8062:2000:1::2"},
             true, "2409:8062:2000:1::1", "2409:8062:2000:1::2"},
            /* Negative 1-2: primary DNS conflict (both orders) */
            {"primary-conflict-ab",
             {"2409:8062:2000:1::1"},
             {"2409:8062:2000:1::9"},
             false, "", ""},
            {"primary-conflict-ba",
             {"2409:8062:2000:1::9"},
             {"2409:8062:2000:1::1"},
             false, "", ""},
            /* Negative 3-4: secondary-only DNS conflict (both orders) */
            {"secondary-only-conflict-ab",
             {"2409:8062:2000:1::1", "2409:8062:2000:1::2"},
             {"2409:8062:2000:1::1", "2409:8062:2000:1::3"},
             false, "", ""},
            {"secondary-only-conflict-ba",
             {"2409:8062:2000:1::1", "2409:8062:2000:1::3"},
             {"2409:8062:2000:1::1", "2409:8062:2000:1::2"},
             false, "", ""},
            /* Negative 5-6: single-primary vs dual-DNS conflict (both orders) */
            {"single-vs-dual-conflict-ab",
             {"2409:8062:2000:1::1"},
             {"2409:8062:2000:1::1", "2409:8062:2000:1::2"},
             false, "", ""},
            {"dual-vs-single-conflict-ba",
             {"2409:8062:2000:1::1", "2409:8062:2000:1::2"},
             {"2409:8062:2000:1::1"},
             false, "", ""},
        };

        int dup_pos_ok = 0;
        int dup_neg_ok = 0;
        for (const auto &tc : dup_cases) {
            g_fenv.Cleanup();
            BridgeHub hub;
            ClatRecorder clat;
            AidlRadioV3Client cli(&hub);
            cli.TestSetClatSpawnHook(clat_noop_seed_cb, nullptr);
            cli.TestInstallMockBinderApi(make_fake_binder_api());
            const bool probed = (cli.TryProbe() && g_fenv.data_ind_binder[0] != nullptr);
            CHECK(probed, "S3g(%s): TryProbe bound IRadioDataIndication", tc.name);

            if (probed && g_fenv.data_ind_binder[0]->cls &&
                g_fenv.data_ind_binder[0]->cls->on_transact) {
                FakeParcel ind;
                ind.write_i32(0); /* UNSOLICITED */
                ind.write_i32(2); /* count = 2 duplicate entries with identical (cid=2, wwan1) */
                write_setup_dc_parcel(ind, 0, 2, 2, 1, "wwan1", {"2409:8900::2/64"},
                                      tc.dns_a, {"fe80::1"});
                write_setup_dc_parcel(ind, 0, 2, 2, 1, "wwan1", {"2409:8900::2/64"},
                                      tc.dns_b, {"fe80::1"});
                ind.pos = 0;
                g_fenv.data_ind_binder[0]->cls->on_transact(
                    reinterpret_cast<AIBinder *>(g_fenv.data_ind_binder[0]), 1u,
                    reinterpret_cast<const AParcel *>(&ind), nullptr);

                cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
                auto item = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
                cli.TestBackfillAndReconcilePdp(0, &item);
                auto evs = clat.Snapshot();
                const bool dns_match =
                    (strcmp(item.dns, tc.expect_dns1) == 0 &&
                     strcmp(item.dns_sec, tc.expect_dns2) == 0);
                const bool clat_match =
                    (evs.size() == 1u && evs[0].start && evs[0].ifname == "wwan1" &&
                     evs[0].dns64 == tc.expect_dns1);
                const bool ok = dns_match && clat_match;
                if (ok) {
                    if (tc.expect_accept) ++dup_pos_ok;
                    else ++dup_neg_ok;
                }
                CHECK(ok,
                      "S3g(%s): duplicate-CID %s (got dns='%s' dns_sec='%s' clat_cnt=%zu dns64='%s')",
                      tc.name, tc.expect_accept ? "accept" : "reject",
                      item.dns, item.dns_sec, evs.size(),
                      evs.empty() ? "" : evs[0].dns64.c_str());
            }
            g_fenv.Cleanup();
        }
        CHECK(dup_pos_ok == 1 && dup_neg_ok == 6,
              "S3g-SUMMARY: duplicate-CID matrix pos=%d/1 neg=%d/6", dup_pos_ok, dup_neg_ok);
        printf("[INFO] S3g duplicate-CID matrix: identical=%d/1 conflicts_rejected=%d/6\n",
               dup_pos_ok, dup_neg_ok);
    }
}

/* ============================================================================
 * Suite 4: MMS, IPv4-Only, Dual-Stack, CLAT Handoff & SLAAC Reconcile
 * ============================================================================ */
static bool test_suite4_mms_ipv4_dualstack_clat()
{
    /* 4a. Real MMS activation sets mms_cid_=3 on pure-IPv6 wwan2:
     *   - MMS MUST NOT start clatd
     *   - MMS backfills ONLY its own IPv6 DNS even with IPv4 default PDN first in cache
     *   - Internet pure-IPv6 PDN MUST NOT borrow MMS's IPv6 DNS */
    {
        g_fenv.Cleanup();
        BridgeHub hub;
        int sv[2] = {-1, -1};
        CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "S4a: socketpair");
        if (sv[0] >= 0) {
            CHECK(hub.AddClient(sv[0]), "S4a: hub.AddClient");
            ClatRecorder clat;
            AidlRadioV3Client cli(&hub);
            cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
            cli.TestInstallMockBinderApi(make_fake_binder_api());
            CHECK(cli.TryProbe() && g_fenv.data_resp_binder[0] != nullptr,
                  "S4a: TryProbe bound IRadioDataResponse");

            /* Seed IPv4 default PDN FIRST (index 0) BEFORE activating MMS so cache order is [IPv4, MMS] */
            cli.TestUpsertCachedPdp(0, make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32", "223.87.253.100"));

            /* Dispatch ACTIVATE_PDP for MMS APN "cmwap" so pending slot marks is_mms_pdp=true */
            struct dijun_ril_activate_pdp_req req {};
            req.base = {0, 77, 1, 0};
            req.cid = 0;
            req.rat = 14;
            copy_str(req.apn, sizeof(req.apn), "cmwap");
            copy_str(req.protocol, sizeof(req.protocol), "IPV6");
            struct dijun_sc_hdr40 hdr {};
            hdr.magic = DIJUN_SC_MAGIC;
            hdr.subsys = DIJUN_SC_SUBSYS_RIL;
            hdr.opcode = DIJUN_RIL_OP_ACTIVATE_PDP;
            hdr.seq_id = 1;
            hdr.payload_len = sizeof(req);
            (void)cli.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req));

            int32_t ser = g_fenv.last_setup_serial[0];
            CHECK(ser > 0, "S4a: captured setupDataCall serial=%d", ser);
            if (ser > 0 && g_fenv.data_resp_binder[0] && g_fenv.data_resp_binder[0]->cls) {
                FakeParcel resp;
                write_radio_resp_info(resp, ser, 0);
                write_setup_dc_parcel(resp, 0, 3, 2, 1, "wwan2", {"2409:8900:55::2/64"},
                                      {"2409:8062:55::53"}, {"fe80::1"});
                resp.pos = 0;
                g_fenv.data_resp_binder[0]->cls->on_transact(
                    reinterpret_cast<AIBinder *>(g_fenv.data_resp_binder[0]), 12u,
                    reinterpret_cast<const AParcel *>(&resp), nullptr);
            }
            drain_fd_nonblock(sv[1]);

            /* Now cache order is [cid=1 IPv4 wwan0, cid=3 MMS pure-IPv6 wwan2] with mms_cid_[0]==3 */
            clat.Reset();

            /* Reconcile MMS pure-IPv6 (cid=3, wwan2) with empty DNS -> backfills OWN DNS, ZERO CLAT! */
            auto mms_it = make_pdp(3, 2, "IPV6", "wwan2", "2409:8900:55::2/64", "", "");
            cli.TestBackfillAndReconcilePdp(0, &mms_it);
            CHECK(strcmp(mms_it.dns, "2409:8062:55::53") == 0 && mms_it.dns_sec[0] == '\0',
                  "S4a-1: pure-IPv6 MMS backfills its own DNS (got '%s' / '%s')",
                  mms_it.dns, mms_it.dns_sec);
            CHECK(clat.Snapshot().empty(),
                  "S4a-2: pure-IPv6 MMS (mms_cid_=3) MUST NOT spawn clatd (events=%zu)",
                  clat.Snapshot().size());

            /* Unrelated pure-IPv6 internet PDN (cid=2, wwan1) MUST NOT borrow MMS's IPv6 DNS */
            auto inet_it = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
            cli.TestBackfillAndReconcilePdp(0, &inet_it);
            CHECK(inet_it.dns[0] == '\0' && inet_it.dns_sec[0] == '\0',
                  "S4a-3: internet pure-IPv6 does not borrow MMS IPv6 DNS (got '%s')", inet_it.dns);

            /* APN-named MMS guard with existing carrier IPv6 DNS -> preserves DNS, zero CLAT */
            clat.Reset();
            auto mms_apn_it = make_pdp(9, 2, "IPV6", "cmwap", "2409:8900:55::9/64", "2409:8062:55::99", "");
            cli.TestBackfillAndReconcilePdp(0, &mms_apn_it);
            CHECK(strcmp(mms_apn_it.dns, "2409:8062:55::99") == 0 && clat.Snapshot().empty(),
                  "S4a-4: is_mms_apn_name guard preserves carrier v6 DNS and skips clatd");

            hub.CloseClient(sv[0]);
            close(sv[1]);
        }
        g_fenv.Cleanup();
    }

    /* 4b. IPv4-only non-regression (carrier DNS, empty fallback, MMS IPv4 borrow) */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        auto v4_carrier = make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32",
                                   "223.87.253.100", "223.87.253.253", "10.9.104.1");
        cli.TestBackfillAndReconcilePdp(0, &v4_carrier);
        CHECK(strcmp(v4_carrier.dns, "223.87.253.100") == 0 &&
              strcmp(v4_carrier.dns_sec, "223.87.253.253") == 0,
              "S4b-1: IPv4 carrier DNS preserved (got '%s' / '%s')",
              v4_carrier.dns, v4_carrier.dns_sec);

        auto v4_empty = make_pdp(2, 2, "IP", "wwan1", "10.9.104.3/32", "", "", "10.9.104.1");
        cli.TestBackfillAndReconcilePdp(0, &v4_empty);
        CHECK(strcmp(v4_empty.dns, "114.114.114.114") == 0 &&
              strcmp(v4_empty.dns_sec, "223.5.5.5") == 0,
              "S4b-2: IPv4 empty DNS falls back to 114/223 (got '%s' / '%s')",
              v4_empty.dns, v4_empty.dns_sec);

        /* IPv4 MMS PDN with empty DNS can still borrow active IPv4 default PDN DNS */
        cli.TestUpsertCachedPdp(0, v4_carrier);
        auto v4_mms = make_pdp(3, 2, "IP", "wwan2", "10.9.200.2/32", "", "", "10.9.200.1");
        cli.TestBackfillAndReconcilePdp(0, &v4_mms);
        CHECK(strcmp(v4_mms.dns, "223.87.253.100") == 0 &&
              strcmp(v4_mms.dns_sec, "223.87.253.253") == 0,
              "S4b-3: IPv4 MMS non-regression borrows active IPv4 DNS (got '%s' / '%s')",
              v4_mms.dns, v4_mms.dns_sec);
        CHECK(clat.Snapshot().empty(), "S4b-4: IPv4 paths never start clatd");
    }

    /* 4c. Dual-stack non-regression & CLAT start -> stop handoff on wwan1 */
    {
        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        /* Pure-IPv6 starts clatd on wwan1 */
        auto v6_it = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:2000:1::1", "");
        cli.TestBackfillAndReconcilePdp(0, &v6_it);

        /* Transition wwan1 to dual-stack -> must STOP clatd on wwan1 and preserve carrier DNS */
        auto ds_it = make_pdp(2, 2, "IPV4V6", "wwan1", "10.9.104.2/32 2409:8900::2/64",
                              "", "2409:8062:2000:1::2", "10.9.104.1");
        cli.TestBackfillAndReconcilePdp(0, &ds_it);
        CHECK(strcmp(ds_it.dns, "2409:8062:2000:1::2") == 0 && ds_it.dns_sec[0] == '\0',
              "S4c-1: dual-stack secondary carrier DNS promoted & preserved (got '%s' / '%s')",
              ds_it.dns, ds_it.dns_sec);

        auto evs = clat.Snapshot();
        CHECK(evs.size() == 2u && evs[0].start && evs[0].ifname == "wwan1" &&
              evs[0].dns64 == "2409:8062:2000:1::1" &&
              !evs[1].start && evs[1].ifname == "wwan1",
              "S4c-2: CLAT cleanly starts for pure-IPv6 then stops on dual-stack upgrade (cnt=%zu)",
              evs.size());

        /* Dual-stack empty DNS with empty cache -> 114/223 fallback */
        auto ds_empty = make_pdp(4, 2, "IPV4V6", "wwan3", "10.9.104.5/32 2409:8900::5/64", "", "");
        cli.TestBackfillAndReconcilePdp(0, &ds_empty);
        CHECK(strcmp(ds_empty.dns, "114.114.114.114") == 0 &&
              strcmp(ds_empty.dns_sec, "223.5.5.5") == 0,
              "S4c-3: dual-stack empty DNS falls back cleanly (got '%s' / '%s')",
              ds_empty.dns, ds_empty.dns_sec);
    }

    /* 4d. SLAAC netdev reconcile with mixed [IPv4 wwan0, pure-IPv6 wwan1] preserves pure-IPv6 DNS */
    {
        std::string mdir = make_isolated_mock_net_root("dijun_v6dns_slaac");
        CHECK(!mdir.empty(), "S4d: mkdtemp mock net root");
        if (mdir.empty()) {
            return false;
        }
        auto mk = [&](const char *rel) -> bool {
            return mkdir((mdir + "/" + rel).c_str(), 0700) == 0;
        };
        auto wf = [&](const char *rel, const char *txt) -> bool {
            return write_text_file(mdir + "/" + rel, txt);
        };
        bool prep_ok = mk("sys/class/net/wwan0") &&
                       mk("sys/class/net/wwan1") &&
                       wf("sys/class/net/wwan0/flags", "0x81\n") &&
                       wf("sys/class/net/wwan0/mtu", "1500\n") &&
                       wf("sys/class/net/wwan0/ipv4_addr", "10.9.104.2\n") &&
                       wf("sys/class/net/wwan1/flags", "0x81\n") &&
                       wf("sys/class/net/wwan1/mtu", "1500\n") &&
                       wf("proc/net/if_inet6", "24098900000000010000000000000002 05 40 00 00 wwan1\n") &&
                       wf("proc/net/ipv6_route",
                          "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                          "fe800000000000000000000000000001 00000100 00000001 00000000 00000003 wwan1\n");
        CHECK(prep_ok, "S4d: prepare isolated SLAAC mock files");
        if (!prep_ok) {
            (void)remove_tree_safe(mdir);
            return false;
        }
        bool switched = apply_isolated_mock_net_root_checked(mdir);
        CHECK(switched, "S4d: switch DIJUN_RIL_MOCK_NET_ROOT to isolated SLAAC mock dir and verify readback");
        if (!switched) {
            (void)remove_tree_safe(mdir);
            return false;
        }

        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

        cli.TestUpsertCachedPdp(0, make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32", "223.87.253.100"));
        cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900:0:1::2/64",
                                            "2409:8062:2000:1::1", "2409:8062:2000:1::2"));

        /* Incoming item on wwan1 starts with empty addr & empty DNS; kernel SLAAC provides v6 addr */
        auto slaac_it = make_pdp(2, 2, "IPV6", "wwan1", "", "", "");
        cli.TestBackfillAndReconcilePdp(0, &slaac_it);
        CHECK(strcmp(slaac_it.type, "IPV6") == 0 &&
              has_ipv6_token(slaac_it.address) && !has_ipv4_token(slaac_it.address) &&
              strcmp(slaac_it.dns, "2409:8062:2000:1::1") == 0 &&
              strcmp(slaac_it.dns_sec, "2409:8062:2000:1::2") == 0,
              "S4d: SLAAC-discovered pure-IPv6 on wwan1 backfills own IPv6 DNS despite wwan0 IPv4 "
              "(type='%s' addr='%s' dns='%s' dns2='%s')",
              slaac_it.type, slaac_it.address, slaac_it.dns, slaac_it.dns_sec);
        CHECK(read_text_file(mdir + "/proc/sys/net/ipv6/conf/wwan1/proxy_ndp") == "1\n",
              "S4d-ISOLATION: proxy_ndp write landed inside isolated mock root");

        /* Restore default isolated mock root (NEVER unsetenv to host /proc/sys/net/ipv6)
         * and fail closed before continuing to S4e / Suite 5 / Suite 6 if restore fails. */
        bool restored = apply_isolated_mock_net_root_checked(g_default_mock_net_root);
        CHECK(restored, "S4d: restore DIJUN_RIL_MOCK_NET_ROOT to default isolated root and verify readback");
        CHECK(remove_tree_safe(mdir), "S4d: cleanup isolated mock root");
        if (!restored) {
            return false;
        }
    }

    /* 4e. Same-SIM cross-interface CLAT switch (wwan1 -> wwan3) with adversarial hook PID 4242:
     *   - Old CLAT on wwan1 MUST be stopped via mock hook (start=false), NEVER via OS kill()/waitpid().
     *   - Stored clat_pid_ MUST remain safe sentinel 1 (never 4242).
     *   - All IPv6 proxy_ndp sysctl writes MUST stay inside isolated mock root. */
    {
        AidlRadioV3Client::TestResetClatOsKillCalls();
        std::string w1_knob = g_default_mock_net_root + "/proc/sys/net/ipv6/conf/wwan1/proxy_ndp";
        std::string w3_knob = g_default_mock_net_root + "/proc/sys/net/ipv6/conf/wwan3/proxy_ndp";
        CHECK(write_text_file(w1_knob, "0\n") && write_text_file(w3_knob, "0\n"),
              "S4e: reset isolated proxy_ndp placeholders");

        BridgeHub hub;
        ClatRecorder clat;
        AidlRadioV3Client cli(&hub);
        cli.TestSetClatSpawnHook(clat_hook_adversarial_pid_cb, &clat);

        auto it_w1 = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:2000:1::1", "");
        cli.TestBackfillAndReconcilePdp(0, &it_w1);
        CHECK(cli.TestGetClatPid(0) == 1 && AidlRadioV3Client::TestGetClatOsKillCalls() == 0,
              "S4e-1: start wwan1 clamps hook PID 4242 -> sentinel 1 with 0 OS kills (pid=%d kills=%d)",
              static_cast<int>(cli.TestGetClatPid(0)), AidlRadioV3Client::TestGetClatOsKillCalls());
        CHECK(read_text_file(w1_knob) == "1\n" && read_text_file(w3_knob) == "0\n",
              "S4e-2: wwan1 proxy_ndp written only inside isolated mock root");

        /* Re-reconcile same wwan1 -> idempotent, zero extra hook events */
        auto it_w1_again = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:2000:1::1", "");
        cli.TestBackfillAndReconcilePdp(0, &it_w1_again);
        CHECK(clat.Snapshot().size() == 1u && AidlRadioV3Client::TestGetClatOsKillCalls() == 0,
              "S4e-3: same-interface re-reconcile is idempotent (evs=%zu kills=%d)",
              clat.Snapshot().size(), AidlRadioV3Client::TestGetClatOsKillCalls());

        /* Switch same slot 0 from wwan1 -> wwan3 */
        auto it_w3 = make_pdp(4, 2, "IPV6", "wwan3", "2409:8900:3::4/64", "2409:8062:3000:1::1", "");
        cli.TestBackfillAndReconcilePdp(0, &it_w3);
        auto evs = clat.Snapshot();
        CHECK(evs.size() == 3u &&
              evs[0].start && evs[0].slot == 0 && evs[0].ifname == "wwan1" &&
              evs[0].dns64 == "2409:8062:2000:1::1" &&
              !evs[1].start && evs[1].slot == 0 && evs[1].ifname == "wwan1" && evs[1].dns64.empty() &&
              evs[2].start && evs[2].slot == 0 && evs[2].ifname == "wwan3" &&
              evs[2].dns64 == "2409:8062:3000:1::1",
              "S4e-4: cross-interface wwan1->wwan3 stops old CLAT via mock stop hook then starts wwan3 (cnt=%zu)",
              evs.size());
        CHECK(cli.TestGetClatPid(0) == 1 && AidlRadioV3Client::TestGetClatOsKillCalls() == 0,
              "S4e-5: cross-interface switch keeps sentinel PID 1 and ZERO OS kill()/waitpid() (pid=%d kills=%d)",
              static_cast<int>(cli.TestGetClatPid(0)), AidlRadioV3Client::TestGetClatOsKillCalls());
        CHECK(read_text_file(w3_knob) == "1\n",
              "S4e-6: wwan3 proxy_ndp written inside isolated mock root");

        /* Stop active wwan3 via dual-stack upgrade -> mock stop hook fires, PID returns to -1, 0 OS kills */
        auto it_w3_ds = make_pdp(4, 2, "IPV4V6", "wwan3", "10.9.104.5/32 2409:8900:3::4/64",
                                 "2409:8062:3000:1::1", "");
        cli.TestBackfillAndReconcilePdp(0, &it_w3_ds);
        evs = clat.Snapshot();
        CHECK(evs.size() == 4u && !evs[3].start && evs[3].slot == 0 && evs[3].ifname == "wwan3" &&
              cli.TestGetClatPid(0) == -1 && AidlRadioV3Client::TestGetClatOsKillCalls() == 0,
              "S4e-7: dual-stack teardown stops wwan3 via mock hook with 0 OS kills (cnt=%zu pid=%d kills=%d)",
              evs.size(), static_cast<int>(cli.TestGetClatPid(0)),
              AidlRadioV3Client::TestGetClatOsKillCalls());
    }
    return true;
}

/* ============================================================================
 * Suite 5: Boundary & Defensive Safety
 * ============================================================================ */
static void test_suite5_bounds_and_safety()
{
    BridgeHub hub;
    ClatRecorder clat;
    AidlRadioV3Client cli(&hub);
    cli.TestSetClatSpawnHook(clat_hook_cb, &clat);

    /* 5a. nullptr, inactive states, out-of-range slot */
    cli.TestBackfillAndReconcilePdp(0, nullptr);
    auto inact = make_pdp(2, 1, "IPV6", "wwan1", "2409:8900::2/64", "10.0.0.1", "2409:8062::1");
    cli.TestBackfillAndReconcilePdp(0, &inact);
    CHECK(strcmp(inact.dns, "10.0.0.1") == 0 && strcmp(inact.dns_sec, "2409:8062::1") == 0,
          "S5a-1: active!=2 early return leaves item untouched");

    cli.TestUpsertCachedPdp(0, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "2409:8062:0::1"));
    auto slot_neg = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
    cli.TestBackfillAndReconcilePdp(-1, &slot_neg); /* clamps to slot 0 */
    CHECK(strcmp(slot_neg.dns, "2409:8062:0::1") == 0,
          "S5a-2: slot=-1 clamped cleanly to slot 0 (got '%s')", slot_neg.dns);
    auto slot_big = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
    cli.TestBackfillAndReconcilePdp(INT_MAX, &slot_big); /* clamps to slot 0 */
    CHECK(strcmp(slot_big.dns, "2409:8062:0::1") == 0,
          "S5a-3: slot=INT_MAX clamped cleanly without OOB (got '%s')", slot_big.dns);

    /* 5b. Non-NUL-terminated buffers on both item and cached other -> zero ASan/UBSan OOB */
    {
        BridgeHub hub2;
        ClatRecorder clat2;
        AidlRadioV3Client cli2(&hub2);
        cli2.TestSetClatSpawnHook(clat_hook_cb, &clat2);

        struct dijun_ril_pdp_item_wire bad_cached {};
        bad_cached.cid = 2;
        bad_cached.active = 2;
        memset(bad_cached.type, 'V', sizeof(bad_cached.type));
        memset(bad_cached.net_port_name, 'w', sizeof(bad_cached.net_port_name));
        memset(bad_cached.address, '2', sizeof(bad_cached.address));
        memset(bad_cached.dns, 'a', sizeof(bad_cached.dns));
        memset(bad_cached.dns_sec, 'b', sizeof(bad_cached.dns_sec));
        cli2.TestUpsertCachedPdp(0, bad_cached);

        /* Also put a valid 15-char interface "wwan12345678901" in cache and pass unterminated 16-byte item */
        cli2.TestUpsertCachedPdp(0, make_pdp(7, 2, "IPV6", "wwan12345678901",
                                             "2409:8900::7/64", "2409:8062::7"));
        auto unterminated_item = make_pdp(7, 2, "IPV6", "", "2409:8900::7/64", "", "");
        memcpy(unterminated_item.net_port_name, "wwan12345678901X", sizeof(unterminated_item.net_port_name));
        cli2.TestBackfillAndReconcilePdp(0, &unterminated_item);
        CHECK(unterminated_item.dns[0] == '\0' && unterminated_item.dns_sec[0] == '\0' &&
              unterminated_item.net_port_name[sizeof(unterminated_item.net_port_name) - 1u] == '\0',
              "S5b: unterminated 16-byte net_port_name rejected instead of matching truncated 15-char name");
    }

    /* 5c. Long multi-token IPv6 DNS near 96-byte buffer cap -> bounded, NUL-terminated, no partial IP */
    {
        BridgeHub hub3;
        ClatRecorder clat3;
        AidlRadioV3Client cli3(&hub3);
        cli3.TestSetClatSpawnHook(clat_hook_cb, &clat3);
        const char *long_v6 = "2409:8062:2000:1::1 2409:8062:2000:1::2 2409:8062:2000:1::3 2409:8062:2000:1::4";
        cli3.TestUpsertCachedPdp(0, make_pdp(4, 2, "IPV6", "ccmni0", "2409:8900::4/64", long_v6, ""));
        auto it = make_pdp(4, 2, "IPV6", "ccmni0", "2409:8900::4/64", "", "");
        cli3.TestBackfillAndReconcilePdp(0, &it);
        bool all_valid = (it.dns[0] != '\0');
        scan_ip_tokens(it.dns, [&](const char *tok, size_t len) -> bool {
            if (!is_global_ipv6_token(tok, len)) all_valid = false;
            return false;
        });
        CHECK(all_valid && strlen(it.dns) < sizeof(it.dns),
              "S5c: long IPv6 DNS list bounded with valid whole tokens only (len=%zu dns='%s')",
              strlen(it.dns), it.dns);
    }
}

/* ============================================================================
 * Suite 6: 8-Thread TSan Concurrency Stress (Cache + Backfill + mms_cid_ writes)
 * ============================================================================ */
struct StressCtx {
    AidlRadioV3Client *cli = nullptr;
    int client_fd = -1;
    std::atomic<bool> stop{false};
    std::atomic<int> violations{0};
};

struct WorkerArg {
    StressCtx *ctx = nullptr;
    int tid = 0;
};

static void *stress_worker(void *arg)
{
    auto *wa = static_cast<WorkerArg *>(arg);
    StressCtx *c = wa->ctx;
    for (int i = 0; i < 300 && !c->stop.load(std::memory_order_acquire); ++i) {
        int slot = (wa->tid + i) & 1;
        int role = wa->tid & 3;
        if (role == 0) {
            /* Alternate cache order and active/inactive updates across both slots */
            if ((i & 1) == 0) {
                c->cli->TestUpsertCachedPdp(slot, make_pdp(1, 2, "IP", "wwan0", "10.9.104.2/32", "223.87.253.100"));
                c->cli->TestUpsertCachedPdp(slot, make_pdp(5, 2, "IPV6", "wwan2", "2409:8000:1::2/64", "2409:8000:1::53"));
                c->cli->TestUpsertCachedPdp(slot, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                                           slot == 0 ? "2409:8062:0::1" : "2409:8062:1::1",
                                                           slot == 0 ? "2409:8062:0::2" : "2409:8062:1::2"));
            } else {
                c->cli->TestUpsertCachedPdp(slot, make_pdp(1, 0, "IP", "wwan0", "", ""));
                c->cli->TestUpsertCachedPdp(slot, make_pdp(5, 2, "IPV6", "wwan2", "2409:8000:1::2/64", "2409:8000:1::53"));
                c->cli->TestUpsertCachedPdp(slot, make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64",
                                                           "", slot == 0 ? "2409:8062:0::2" : "2409:8062:1::2"));
            }
        } else if (role == 1) {
            /* Target pure-IPv6 cid=2/wwan1: must NEVER get IPv4 DNS, IMS DNS, or wrong-slot DNS */
            auto it = make_pdp(2, 2, "IPV6", "wwan1", "2409:8900::2/64", "", "");
            c->cli->TestBackfillAndReconcilePdp(slot, &it);
            const char *ok_p = (slot == 0) ? "2409:8062:0::1" : "2409:8062:1::1";
            const char *ok_s = (slot == 0) ? "2409:8062:0::2" : "2409:8062:1::2";
            bool ok = (it.dns[0] == '\0' && it.dns_sec[0] == '\0') ||
                      (strcmp(it.dns, ok_p) == 0 && strcmp(it.dns_sec, ok_s) == 0) ||
                      (strcmp(it.dns, ok_s) == 0 && it.dns_sec[0] == '\0');
            if (!ok) c->violations.fetch_add(1, std::memory_order_relaxed);
        } else if (role == 2) {
            /* Unrelated pure-IPv6 cid=4/wwan3 (never in cache): MUST ALWAYS stay empty */
            auto it = make_pdp(4, 2, "IPV6", "wwan3", "2409:8900::4/64", "", "");
            c->cli->TestBackfillAndReconcilePdp(slot, &it);
            if (it.dns[0] != '\0' || it.dns_sec[0] != '\0') {
                c->violations.fetch_add(1, std::memory_order_relaxed);
            }
        } else {
            /* Exercise mms_cid_ writes concurrently via real ACTIVATE_PDP(cmwap) + on_data_resp(12u) */
            if (slot == 0 && c->client_fd >= 0 && g_fenv.data_resp_binder[0] &&
                g_fenv.data_resp_binder[0]->cls && g_fenv.data_resp_binder[0]->cls->on_transact) {
                struct dijun_ril_activate_pdp_req req {};
                req.base = {0, 200 + i, 1, 0};
                req.rat = 14;
                copy_str(req.apn, sizeof(req.apn), "cmwap");
                copy_str(req.protocol, sizeof(req.protocol), "IPV6");
                struct dijun_sc_hdr40 hdr {};
                hdr.magic = DIJUN_SC_MAGIC;
                hdr.subsys = DIJUN_SC_SUBSYS_RIL;
                hdr.opcode = DIJUN_RIL_OP_ACTIVATE_PDP;
                hdr.seq_id = static_cast<uint32_t>(10 + i);
                hdr.payload_len = sizeof(req);
                (void)c->cli->Dispatch(c->client_fd, hdr, reinterpret_cast<const uint8_t *>(&req));
                pthread_mutex_lock(&g_fenv.mu);
                int32_t ser = g_fenv.last_setup_serial[0];
                pthread_mutex_unlock(&g_fenv.mu);
                if (ser > 0) {
                    FakeParcel resp;
                    write_radio_resp_info(resp, ser, 0);
                    write_setup_dc_parcel(resp, 0, 3, 2, 1, "wwan2", {"2409:8900:55::2/64"},
                                          {"2409:8062:55::53"}, {"fe80::1"});
                    resp.pos = 0;
                    g_fenv.data_resp_binder[0]->cls->on_transact(
                        reinterpret_cast<AIBinder *>(g_fenv.data_resp_binder[0]), 12u,
                        reinterpret_cast<const AParcel *>(&resp), nullptr);
                }
            } else {
                c->cli->TestReconcileCachedSlaacPdns();
            }
        }
    }
    return nullptr;
}

static void test_suite6_tsan_concurrency_stress()
{
    g_fenv.Cleanup();
    BridgeHub hub;
    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "S6: socketpair");
    if (sv[0] < 0) return;
    CHECK(hub.AddClient(sv[0]), "S6: hub.AddClient");
    /* Make peer non-blocking and drain periodically so SendResp never blocks */
    int fl0 = fcntl(sv[0], F_GETFL, 0);
    if (fl0 >= 0) fcntl(sv[0], F_SETFL, fl0 | O_NONBLOCK);

    ClatRecorder clat;
    AidlRadioV3Client cli(&hub);
    cli.TestSetClatSpawnHook(clat_hook_cb, &clat);
    cli.TestInstallMockBinderApi(make_fake_binder_api());
    CHECK(cli.TryProbe(), "S6: TryProbe");

    StressCtx ctx;
    ctx.cli = &cli;
    ctx.client_fd = sv[0];

    pthread_t th[8]{};
    bool th_started[8]{};
    WorkerArg args[8]{};
    for (int t = 0; t < 8; ++t) {
        args[t] = WorkerArg{&ctx, t};
        int rc = pthread_create(&th[t], nullptr, stress_worker, &args[t]);
        CHECK(rc == 0, "S6: spawn t=%d rc=%d", t, rc);
        if (rc == 0) {
            th_started[t] = true;
        }
    }
    for (int t = 0; t < 8; ++t) {
        drain_fd_nonblock(sv[1]);
        if (th_started[t]) {
            pthread_join(th[t], nullptr);
        }
    }
    drain_fd_nonblock(sv[1]);
    CHECK(ctx.violations.load() == 0, "S6: 8-thread concurrency stress zero DNS invariant violations (got=%d)",
          ctx.violations.load());
    CHECK(AidlRadioV3Client::TestGetClatOsKillCalls() == 0,
          "S6: 8-thread concurrent cross-interface churn invokes ZERO real OS kill()/waitpid() (got=%d)",
          AidlRadioV3Client::TestGetClatOsKillCalls());

    hub.CloseClient(sv[0]);
    close(sv[1]);
    g_fenv.Cleanup();
}

} /* namespace */

int main()
{
    AidlRadioV3Client::TestResetClatOsKillCalls();
    bool iso_ok = setup_isolated_mock_net_root_checked("dijun_v6dns_netroot", &g_default_mock_net_root);
    CHECK(iso_ok && is_mock_net_root_active_and_exact(g_default_mock_net_root),
          "main: created and verified isolated DIJUN_RIL_MOCK_NET_ROOT under ~/.cache/uniohos-tmp");
    if (!iso_ok || !is_mock_net_root_active_and_exact(g_default_mock_net_root)) {
        if (!g_default_mock_net_root.empty()) {
            (void)remove_tree_safe(g_default_mock_net_root);
            g_default_mock_net_root.clear();
        }
        printf("[SUMMARY] test_pdp_ipv6_dns_backfill pass=%d fail=%d fd_delta=-1\n", g_pass, g_fail);
        return 1;
    }

    int fd_before = count_open_fds();
    CHECK(fd_before >= 0, "count_open_fds() before suites succeeded (before=%d)", fd_before);

    test_suite0_mock_net_root_fail_closed_selfcheck();
    test_suite1_pure_ipv6_repro_and_order();
    test_suite2_secondary_dns_and_preservation();
    test_suite3_negative_rejections();
    if (!test_suite4_mms_ipv4_dualstack_clat()) {
        (void)remove_tree_safe(g_default_mock_net_root);
        g_default_mock_net_root.clear();
        printf("[SUMMARY] test_pdp_ipv6_dns_backfill pass=%d fail=%d fd_delta=-1\n", g_pass, g_fail);
        return 1;
    }
    test_suite5_bounds_and_safety();
    test_suite6_tsan_concurrency_stress();

    CHECK(AidlRadioV3Client::TestGetClatOsKillCalls() == 0,
          "main: zero real OS kill()/waitpid() across all suites (got=%d)",
          AidlRadioV3Client::TestGetClatOsKillCalls());
    CHECK(remove_tree_safe(g_default_mock_net_root),
          "main: cleaned up isolated mock net root safely");

    int fd_after = count_open_fds();
    CHECK(fd_after >= 0, "count_open_fds() after suites succeeded (after=%d)", fd_after);
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_before >= 0 && fd_after >= 0 && fd_delta == 0,
          "fd_delta == 0 (before=%d after=%d delta=%d)", fd_before, fd_after, fd_delta);

    printf("[SUMMARY] test_pdp_ipv6_dns_backfill pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
