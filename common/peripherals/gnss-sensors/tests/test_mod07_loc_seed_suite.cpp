// SPDX-License-Identifier: Apache-2.0
//
// test_mod07_loc_seed_suite.cpp -- Comprehensive 3-mode host test suite for
// MOD07-W1 (07.1):
//   1. dijun_loc_el2_seed: 8-dir whitelist, filename filter, non-whitelisted DB
//      zero -wal/-shm & unchanged mtime, path traversal rejection.
//   2. fork() privilege drop strict order (setgroups(0)->setresgid->setresuid),
//      Fail-Closed on error / uid==0 / gid==0 / (uid_t)-1, zero zombies.
//   3. Historical root:root .db-wal/.db-shm/.db-journal lchown recovery +
//      symlink & hardlink rejection (O_NOFOLLOW).
//   4. Idempotent re-run: ZERO RW open, unchanged mtime, user switch='0' preserved,
//      old partial whitelist upgraded, KEYWORD & KEY column schemas.
//   5. Empty /data delayed table creation (--watch-sec / --poll-ms) via API & CLI.
//   6. SQLITE_BUSY concurrent exclusive lock backoff & WAL checkpoint busy retry.
//   7. bt_wifi_white_list.conf idempotent skip, exact content mismatch atomic
//      update (fixes st_size >= len bug), fchown(1021,1021), symlink & Fail-Closed.
//   8. SET_AGNSS_SERVER validation, TSan concurrent cache stress, real host
//      dijun_gnss_bridge offline non-zero ACK (-ENOTCONN), Sidecar reconnect
//      automatic replay, disconnect backoff, atomic 0666 socket (zero chmod),
//      fast idle SIGTERM wakeup (zero 5s seed poll).
//   9. vendor_gnss_adapter.c pre-enable AGNSS cache, reconnect replay, bounds
//      validation, invalid coord drop, non-finite field sanitization, non-PII
//      structured diag logs, TSan enable/disable/setAgnssServer stress.
//  10. GCJ-02 <-> WGS-84 round-trip residual < 1.0 mm across China & dense grid.
//  11. Backward compatibility with test_w49g_t1_loc_sens_ir_suite.cpp L871-975.
//  12. Strict fd_delta == 0 check.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <mutex>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "dijun_gnss_proto.h"
#include "dijun_loc_el2_seed.h"
#include "dijun_nlp_resolver.h"

extern "C" {
#define DIJUN_GNSS_BRIDGE_NO_MAIN
#include "dijun_gnss_bridge.c"
#undef DIJUN_GNSS_BRIDGE_NO_MAIN
}

namespace {

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            ++g_pass;                                                         \
        } else {                                                              \
            ++g_fail;                                                         \
            std::fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (msg));    \
        }                                                                     \
    } while (0)

using FnSqlOpenV2 = int (*)(const char *, void **, int, const char *);
using FnSqlExec   = int (*)(void *, const char *,
                            int (*)(void *, int, char **, char **),
                            void *, char **);
using FnSqlClose  = int (*)(void *);

static int CountOpenFds()
{
    DIR *dp = ::opendir("/proc/self/fd");
    if (!dp) return -1;
    int self_fd = ::dirfd(dp);
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        int fd = std::atoi(de->d_name);
        if (fd != self_fd) ++cnt;
    }
    ::closedir(dp);
    return cnt;
}

static bool MkdirP(const std::string &path)
{
    if (path.empty()) return false;
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1) {
            if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
        }
    }
    if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
    return true;
}

static bool WriteText(const std::string &path, const std::string &data)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < data.size()) {
        ssize_t w = ::write(fd, data.data() + off, data.size() - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        off += static_cast<size_t>(w);
    }
    return ::close(fd) == 0;
}

static std::string ReadText(const std::string &path)
{
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return "";
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

static bool PathExistsNoFollow(const std::string &path)
{
    struct stat st;
    return ::lstat(path.c_str(), &st) == 0;
}

static bool BackdateMtime(const std::string &path, time_t sec_ago)
{
    struct timespec now;
    if (::clock_gettime(CLOCK_REALTIME, &now) != 0) return false;
    struct timespec ts[2];
    ts[0].tv_sec = now.tv_sec - sec_ago;
    ts[0].tv_nsec = 123456000L;
    ts[1] = ts[0];
    return ::utimensat(AT_FDCWD, path.c_str(), ts, AT_SYMLINK_NOFOLLOW) == 0;
}

static bool SameMtime(const struct stat &a, const struct stat &b)
{
    return a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

static int CaptureFirstColCb(void *user, int ncols, char **vals, char **cols)
{
    (void)cols;
    auto *out = static_cast<std::string *>(user);
    if (ncols > 0 && vals && vals[0] && out->empty()) {
        *out = vals[0];
    }
    return 0;
}

struct SqliteHost {
    void *dl = nullptr;
    FnSqlOpenV2 open_v2 = nullptr;
    FnSqlExec exec = nullptr;
    FnSqlClose close = nullptr;

    bool Init()
    {
        dl = ::dlopen("/usr/lib/libsqlite3.so", RTLD_NOW | RTLD_LOCAL);
        if (!dl) dl = ::dlopen("libsqlite3.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!dl) dl = ::dlopen("/usr/lib/x86_64-linux-gnu/libsqlite3.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!dl) return false;
        open_v2 = reinterpret_cast<FnSqlOpenV2>(::dlsym(dl, "sqlite3_open_v2"));
        exec = reinterpret_cast<FnSqlExec>(::dlsym(dl, "sqlite3_exec"));
        close = reinterpret_cast<FnSqlClose>(::dlsym(dl, "sqlite3_close"));
        return open_v2 && exec && close;
    }

    ~SqliteHost()
    {
        if (dl) ::dlclose(dl);
    }

    bool ExecFile(const std::string &dbp, const char *sql, int flags = 6) const
    {
        void *db = nullptr;
        if (open_v2(dbp.c_str(), &db, flags, nullptr) != 0 || !db) {
            if (db) close(db);
            return false;
        }
        int rc = exec(db, sql, nullptr, nullptr, nullptr);
        close(db);
        return rc == 0;
    }

    std::string QueryOne(const std::string &dbp, const char *sql) const
    {
        void *db = nullptr;
        std::string val;
        if (open_v2(dbp.c_str(), &db, 1 /* READONLY */, nullptr) == 0 && db) {
            (void)exec(db, sql, &CaptureFirstColCb, &val, nullptr);
            close(db);
        }
        return val;
    }
};

static double HaversineMm(double lat1, double lon1, double lat2, double lon2)
{
    constexpr double kEarthR = 6371000.0;
    constexpr double kDegToRad = 3.14159265358979323846 / 180.0;
    double dlat = (lat2 - lat1) * kDegToRad;
    double dlon = (lon2 - lon1) * kDegToRad;
    double s1 = std::sin(dlat * 0.5);
    double s2 = std::sin(dlon * 0.5);
    double a = s1 * s1 + std::cos(lat1 * kDegToRad) * std::cos(lat2 * kDegToRad) * s2 * s2;
    return 2.0 * kEarthR * std::asin(std::sqrt(a)) * 1000.0;
}

/* ==================== Mock syscall hooks for dijun_loc_el2_seed ==================== */

struct MockPrivState {
    uid_t fake_euid = 0;
    gid_t fake_egid = 0;
    uid_t fake_db_uid = 20004;
    gid_t fake_db_gid = 20004;
    uid_t fake_sidecar_uid = 0;
    gid_t fake_sidecar_gid = 0;
    uid_t fake_conf_uid = 0;
    gid_t fake_conf_gid = 0;
    int fail_setgroups = 0;
    int fail_setresgid = 0;
    int fail_setresuid = 0;
    int fail_fchown = 0;
    std::vector<std::string> lchown_calls;
    std::vector<std::pair<uid_t, gid_t>> fchown_calls;
};

static MockPrivState g_mock;

static uid_t MockGetEuid(void) { return g_mock.fake_euid; }
static gid_t MockGetEgid(void) { return g_mock.fake_egid; }

static bool EndsWith(const std::string &s, const char *sfx)
{
    size_t sl = std::strlen(sfx);
    return s.size() >= sl && s.compare(s.size() - sl, sl, sfx) == 0;
}

static int MockLstat(const char *path, struct stat *st)
{
    int rc = ::lstat(path, st);
    if (rc != 0) return rc;
    std::string p(path);
    if (S_ISREG(st->st_mode)) {
        if (EndsWith(p, "-wal") || EndsWith(p, "-shm") || EndsWith(p, "-journal")) {
            st->st_uid = g_mock.fake_sidecar_uid;
            st->st_gid = g_mock.fake_sidecar_gid;
        } else if (EndsWith(p, ".db")) {
            st->st_uid = g_mock.fake_db_uid;
            st->st_gid = g_mock.fake_db_gid;
        } else if (EndsWith(p, "bt_wifi_white_list.conf")) {
            st->st_uid = g_mock.fake_conf_uid;
            st->st_gid = g_mock.fake_conf_gid;
        }
    }
    return 0;
}

static int MockLchown(const char *path, uid_t uid, gid_t gid)
{
    char buf[1024];
    std::snprintf(buf, sizeof(buf), "%s|%u:%u", path, static_cast<unsigned>(uid),
                  static_cast<unsigned>(gid));
    g_mock.lchown_calls.emplace_back(buf);
    return 0;
}

static int MockFchown(int fd, uid_t uid, gid_t gid)
{
    (void)fd;
    if (g_mock.fail_fchown) {
        errno = EPERM;
        return -1;
    }
    g_mock.fchown_calls.emplace_back(uid, gid);
    return 0;
}

static int MockSetGroups(size_t size, const gid_t *list)
{
    (void)list;
    if (g_mock.fail_setgroups || size != 0u) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int MockSetResGid(gid_t rgid, gid_t egid, gid_t sgid)
{
    if (g_mock.fail_setresgid || rgid != egid || egid != sgid) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int MockSetResUid(uid_t ruid, uid_t euid, uid_t suid)
{
    if (g_mock.fail_setresuid || ruid != euid || euid != suid) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

/* ==================== Wire helpers ==================== */

static int SendWire(int fd, uint16_t type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr;
    hdr.magic = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type = type;
    hdr.payload_len = plen;
    hdr.reserved = 0u;
    if (send_all(fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (plen > 0u && payload && send_all(fd, payload, plen) != 0) return -1;
    return 0;
}

static int RecvWire(int fd, DijunGnssFrameHdr *hdr, std::vector<uint8_t> *body, int timeout_ms)
{
    if (recv_exact(fd, hdr, sizeof(*hdr), timeout_ms) != 0) return -1;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->version != DIJUN_GNSS_WIRE_VERSION ||
        hdr->payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
        return -1;
    }
    body->resize(hdr->payload_len);
    if (hdr->payload_len > 0u) {
        if (recv_exact(fd, body->data(), hdr->payload_len, timeout_ms) != 0) return -1;
    }
    return 0;
}

static int ConnectUnixWait(const std::string &path, int max_wait_ms)
{
    auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un addr;
        if (path.size() >= sizeof(addr.sun_path)) {
            ::close(fd);
            return -1;
        }
        std::memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path.c_str());
        if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) == 0) {
            return fd;
        }
        ::close(fd);
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - t0)
                           .count();
        if (elapsed >= max_wait_ms) return -1;
        ::usleep(10000);
    }
}

static int ListenUnix(const std::string &path)
{
    ::unlink(path.c_str());
    int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un addr;
    if (path.size() >= sizeof(addr.sun_path)) {
        ::close(lfd);
        return -1;
    }
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path.c_str());
    if (::bind(lfd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0 ||
        ::listen(lfd, 8) != 0) {
        ::close(lfd);
        return -1;
    }
    return lfd;
}

static int AcceptWait(int lfd, int timeout_ms)
{
    struct pollfd pfd { lfd, POLLIN, 0 };
    int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc <= 0 || (pfd.revents & POLLIN) == 0) return -1;
    return ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
}

static void WaitReap(pid_t pid, int *out_status = nullptr)
{
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0) {
        if (errno == EINTR) continue;
        break;
    }
    if (out_status) *out_status = st;
}

/* ==================== Adapter callback capture ==================== */

struct AdapterCapture {
    std::mutex mu;
    std::vector<OhosGnssLocation> locs;
    std::vector<uint16_t> statuses;
    uint32_t caps = 0;
};

static std::mutex g_ad_cap_mu;
static AdapterCapture *g_ad_cap = nullptr;

static void OnAdLoc(OhosGnssLocation *loc)
{
    if (!loc) return;
    std::lock_guard<std::mutex> glk(g_ad_cap_mu);
    if (!g_ad_cap) return;
    std::lock_guard<std::mutex> lk(g_ad_cap->mu);
    g_ad_cap->locs.push_back(*loc);
}

static void OnAdStatus(uint16_t *st)
{
    if (!st) return;
    std::lock_guard<std::mutex> glk(g_ad_cap_mu);
    if (!g_ad_cap) return;
    std::lock_guard<std::mutex> lk(g_ad_cap->mu);
    g_ad_cap->statuses.push_back(*st);
}

static void OnAdCaps(uint32_t caps)
{
    std::lock_guard<std::mutex> glk(g_ad_cap_mu);
    if (!g_ad_cap) return;
    std::lock_guard<std::mutex> lk(g_ad_cap->mu);
    g_ad_cap->caps = caps;
}

static void DummyNiCb(void *n) { (void)n; }

static const char *kDdlEl1 =
    "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEY TEXT UNIQUE, VALUE TEXT);";
static const char *kDdlEl1Keyword =
    "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEYWORD TEXT UNIQUE, VALUE TEXT);";
static const char *kDdlEl2 =
    "CREATE TABLE USER_SETTINGSDATA_100 (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEY TEXT UNIQUE, VALUE TEXT);"
    "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEY TEXT UNIQUE, VALUE TEXT);";

} // namespace

int main(int argc, char **argv)
{
    if (argc < 5) {
        std::fprintf(stderr,
                     "Usage: %s <work_dir> <mock_sqlite_so> <host_seed_bin> <host_bridge_bin> <host_adapter_so>\n",
                     argv[0]);
        return 2;
    }
    if (argc < 6) {
        std::fprintf(stderr, "Missing <host_adapter_so>\n");
        return 2;
    }
    const std::string work = argv[1];
    const std::string mock_sql_so = argv[2];
    const std::string seed_bin = argv[3];
    const std::string bridge_bin = argv[4];
    const std::string adapter_so = argv[5];

    ::signal(SIGPIPE, SIG_IGN);
    ::setenv("DIJUN_SQLITE_LIB_PATH", mock_sql_so.c_str(), 1);
    MkdirP(work);

    const int init_fds = CountOpenFds();
    CHECK(init_fds > 0, "initial /proc/self/fd count readable");

    {
        SqliteHost sql;
        CHECK(sql.Init(), "dlopen host libsqlite3");

        /* =====================================================================
         * T1: Exact 8-directory whitelist + filename filter + non-whitelisted DBs
         * ===================================================================== */
        {
            const char *good_dirs[8] = {
                "/data/service/el1/public/database/settingsdata",
                "/data/service/el1/public/database/com.ohos.settingsdata",
                "/data/app/el1/0/database/com.ohos.settingsdata",
                "/data/app/el1/public/database/com.ohos.settingsdata",
                "/data/app/el1/100/database/com.ohos.settingsdata",
                "/data/service/el2/100/database/settingsdata",
                "/data/service/el2/100/database/com.ohos.settingsdata",
                "/data/app/el2/100/database/com.ohos.settingsdata",
            };
            for (const char *d : good_dirs) {
                CHECK(dijun_loc_seed_is_whitelisted_dir(d) == 1, d);
            }
            const char *bad_dirs[] = {
                nullptr, "", "/",
                "/data/service/el1/public/database",
                "/data/service/el2/100/database",
                "/data/service/el1/public/database/pasteboard_service",
                "/data/service/el1/public/database/other_sa",
                "/data/app/el1/100/database/com.other.app",
                "/data/app/el2/100/database/com.ohos.settingsdata/../other",
                "/data/service/el1/public/database/settingsdata_extra",
            };
            for (const char *d : bad_dirs) {
                CHECK(dijun_loc_seed_is_whitelisted_dir(d) == 0, "reject non-whitelisted dir");
            }

            CHECK(dijun_loc_seed_is_whitelisted_db_name("settingsdata.db") == 1, "accept settingsdata.db");
            CHECK(dijun_loc_seed_is_whitelisted_db_name("settingsdata_100.db") == 1, "accept settingsdata_100.db");
            CHECK(dijun_loc_seed_is_whitelisted_db_name("settingsdata_el2.db") == 1, "accept settingsdata_el2.db");
            CHECK(dijun_loc_seed_is_whitelisted_db_name("settingsdata_slave.db") == 1, "accept settingsdata_slave.db");
            CHECK(dijun_loc_seed_is_whitelisted_db_name("global_settings.db") == 1, "accept global_settings.db");

            const char *bad_names[] = {
                nullptr, "", ".db", ".settingsdata.db",
                "unrelated.db", "other_app.db", "kvstore.db",
                "settingsdata_bak.db", "settingsdata.bak.db", "settingsdata-bak.db",
                "settingsdata_backup.db", "settingsdata_tmp.db", "settingsdata.tmp.db",
                "settingsdata-tmp.db", "settingsdata_temp.db", "settingsdata_old.db",
                "settingsdata_corrupt.db", "settingsdata.db-wal", "settingsdata.db-shm",
                "../settingsdata.db", "settingsdata..db", "settingsdata'x.db",
                "settingsdata;drop.db", "settingsdata foo.db",
            };
            for (const char *n : bad_names) {
                CHECK(dijun_loc_seed_is_whitelisted_db_name(n) == 0, "reject bad db filename");
            }

            /* Path traversal sysroot rejected */
            DijunLocSeedStats tst;
            CHECK(dijun_loc_seed_scan_stats((work + "/../escape").c_str(), 1, 1, &tst) == -EINVAL,
                  "reject .. in sysroot");

            std::string r = work + "/t1_root";
            std::vector<std::string> all8_dbs;
            for (int i = 0; i < 8; ++i) {
                std::string d = r + good_dirs[i] + "/rdb";
                MkdirP(d);
                std::string p = d + "/settingsdata.db";
                CHECK(sql.ExecFile(p, (i < 5) ? kDdlEl1 : kDdlEl2), "create whitelisted db");
                all8_dbs.push_back(p);
            }
            /* Also add settingsdata_slave.db in user 0 el1 */
            std::string slave_db = r + "/data/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata_slave.db";
            CHECK(sql.ExecFile(slave_db, kDdlEl2), "create user0 slave db");

            /* Non-whitelisted DBs (outside 8 dirs, inside 8 dirs with bad names, and depth > 3) */
            std::vector<std::string> untouched_dbs = {
                r + "/data/service/el1/public/database/other_sa/other.db",
                r + "/data/service/el1/public/database/pasteboard_service/settingsdata.db",
                r + "/data/service/el2/100/database/app_domain_verify/settingsdata.db",
                r + "/data/app/el2/100/database/com.other.app/rdb/settingsdata.db",
                r + "/data/service/el1/public/database/settingsdata/rdb/unrelated.db",
                r + "/data/service/el1/public/database/settingsdata/rdb/settingsdata_bak.db",
                r + "/data/service/el1/public/database/settingsdata/rdb/settingsdata.tmp.db",
                r + "/data/service/el1/public/database/settingsdata/a/b/c/d/settingsdata.db",
            };
            std::vector<struct stat> before_stats;
            for (const auto &p : untouched_dbs) {
                MkdirP(p.substr(0, p.rfind('/')));
                CHECK(sql.ExecFile(p, "PRAGMA journal_mode=WAL; CREATE TABLE SETTINGSDATA (KEY TEXT, VALUE TEXT); PRAGMA wal_checkpoint(TRUNCATE);"),
                      "create untouched wal db");
                ::unlink((p + "-wal").c_str());
                ::unlink((p + "-shm").c_str());
                CHECK(BackdateMtime(p, 200), "backdate untouched db");
                struct stat st;
                CHECK(::lstat(p.c_str(), &st) == 0, "stat untouched before");
                before_stats.push_back(st);
            }

            DijunLocSeedStats st;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 1, &st) == 0, "T1 scan ok");
            CHECK(st.el1_seeded == 6 && st.el2_seeded == 3,
                  "T1 seeded all 8 exact dirs (5 el1 + user0 slave = 6, 3 el2)");

            for (size_t i = 0; i < untouched_dbs.size(); ++i) {
                const auto &p = untouched_dbs[i];
                CHECK(!PathExistsNoFollow(p + "-wal"), "non-whitelisted DB zero -wal created");
                CHECK(!PathExistsNoFollow(p + "-shm"), "non-whitelisted DB zero -shm created");
                struct stat after;
                CHECK(::lstat(p.c_str(), &after) == 0 && SameMtime(before_stats[i], after),
                      "non-whitelisted DB mtime unchanged");
                CHECK(sql.QueryOne(p, "SELECT VALUE FROM SETTINGSDATA;").empty(),
                      "non-whitelisted DB zero rows inserted");
            }
        }

        /* =====================================================================
         * T2: fork() privilege drop order + Fail-Closed on failure & uid/gid==0
         * ===================================================================== */
        {
            std::string r = work + "/t2_priv";
            std::string d = r + "/data/app/el1/0/database/com.ohos.settingsdata/rdb";
            MkdirP(d);
            std::string dbp = d + "/settingsdata.db";
            CHECK(sql.ExecFile(dbp, kDdlEl1Keyword), "create t2 db (KEYWORD schema)");

            auto make_ops = []() {
                DijunLocSeedOps ops;
                std::memset(&ops, 0, sizeof(ops));
                ops.geteuid_fn = MockGetEuid;
                ops.getegid_fn = MockGetEgid;
                ops.lstat_fn = MockLstat;
                ops.lchown_fn = MockLchown;
                ops.fchown_fn = MockFchown;
                ops.setgroups_fn = MockSetGroups;
                ops.setresgid_fn = MockSetResGid;
                ops.setresuid_fn = MockSetResUid;
                return ops;
            };

            /* 2a. Valid drop order: setgroups(0) -> setresgid(20004) -> setresuid(20004) */
            g_mock = MockPrivState{};
            g_mock.fake_euid = 0;
            g_mock.fake_egid = 0;
            g_mock.fake_db_uid = 20004;
            g_mock.fake_db_gid = 20004;
            DijunLocSeedOps ops = make_ops();
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2a scan ok");
            CHECK(st.drop_priv_ok == 1 && st.drop_priv_failed == 0 && st.last_drop_steps == 3,
                  "T2a drop_priv_ok=1 steps=3");
            CHECK(std::string(st.last_drop_order) ==
                      "setgroups(0)->setresgid(20004)->setresuid(20004)",
                  "T2a exact drop order setgroups->setresgid->setresuid");
            CHECK(st.el1_seeded == 1 && st.rw_opens == 1, "T2a seeded KEYWORD table");

            /* 2b. Fail setgroups -> Fail-Closed */
            g_mock.fail_setgroups = 1;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2b returns 0 with 0 seeded");
            CHECK(st.drop_priv_failed == 1 && st.ro_opens == 0 && st.rw_opens == 0 && st.el1_seeded == 0,
                  "T2b setgroups failure fails closed");

            /* 2c. Fail setresgid -> Fail-Closed */
            g_mock.fail_setgroups = 0;
            g_mock.fail_setresgid = 1;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2c returns 0");
            CHECK(st.drop_priv_failed == 1 && st.ro_opens == 0 && st.rw_opens == 0 && st.el1_seeded == 0,
                  "T2c setresgid failure fails closed");

            /* 2d. Fail setresuid -> Fail-Closed */
            g_mock.fail_setresgid = 0;
            g_mock.fail_setresuid = 1;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2d returns 0");
            CHECK(st.drop_priv_failed == 1 && st.ro_opens == 0 && st.rw_opens == 0 && st.el1_seeded == 0,
                  "T2d setresuid failure fails closed");

            /* 2e. uid==0 leak guard -> Fail-Closed */
            g_mock.fail_setresuid = 0;
            g_mock.fake_db_uid = 0;
            g_mock.fake_db_gid = 20004;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2e returns 0");
            CHECK(st.drop_priv_failed == 1 && st.ro_opens == 0 && st.rw_opens == 0 &&
                      std::string(st.last_drop_order).find("reject(root_target=0:20004)") == 0,
                  "T2e uid==0 target fails closed");

            /* 2f. gid==0 leak guard -> Fail-Closed */
            g_mock.fake_db_uid = 20004;
            g_mock.fake_db_gid = 0;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2f returns 0");
            CHECK(st.drop_priv_failed == 1 && st.ro_opens == 0 && st.rw_opens == 0,
                  "T2f gid==0 target fails closed");

            /* 2g. (uid_t)-1 guard -> Fail-Closed */
            g_mock.fake_db_uid = static_cast<uid_t>(-1);
            g_mock.fake_db_gid = 20004;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T2g returns 0");
            CHECK(st.drop_priv_failed == 1 && st.ro_opens == 0 && st.rw_opens == 0,
                  "T2g (uid_t)-1 target fails closed");

            dijun_loc_seed_set_ops(nullptr);
            int wst = 0;
            pid_t z = ::waitpid(-1, &wst, WNOHANG);
            CHECK(z == -1 && errno == ECHILD, "T2 zero zombie child processes");
        }

        /* =====================================================================
         * T3: Historical root:root sidecar lchown recovery + symlink/hardlink rejection
         * ===================================================================== */
        {
            std::string r = work + "/t3_heal";
            std::string d = r + "/data/service/el1/public/database/settingsdata/rdb";
            MkdirP(d);
            std::string dbp = d + "/settingsdata.db";
            CHECK(sql.ExecFile(dbp, kDdlEl1), "create t3 db");
            CHECK(WriteText(dbp + "-wal", "wal_bytes"), "create fake root wal");
            CHECK(WriteText(dbp + "-shm", "shm_bytes"), "create fake root shm");
            CHECK(WriteText(dbp + "-journal", "jrn_bytes"), "create fake root journal");

            g_mock = MockPrivState{};
            g_mock.fake_euid = 0;
            g_mock.fake_egid = 0;
            g_mock.fake_db_uid = 3012;
            g_mock.fake_db_gid = 3012;
            g_mock.fake_sidecar_uid = 0;
            g_mock.fake_sidecar_gid = 0;

            DijunLocSeedOps ops;
            std::memset(&ops, 0, sizeof(ops));
            ops.geteuid_fn = MockGetEuid;
            ops.getegid_fn = MockGetEgid;
            ops.lstat_fn = MockLstat;
            ops.lchown_fn = MockLchown;
            ops.setgroups_fn = MockSetGroups;
            ops.setresgid_fn = MockSetResGid;
            ops.setresuid_fn = MockSetResUid;
            dijun_loc_seed_set_ops(&ops);

            /* Pre + post repair both see mocked 0:0 if file persists, so check >= 3 and exact target uid:gid */
            DijunLocSeedStats st;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T3a scan ok");
            bool saw_wal = false, saw_shm = false, saw_jrn = false;
            for (const auto &c : g_mock.lchown_calls) {
                if (c == dbp + "-wal|3012:3012") saw_wal = true;
                if (c == dbp + "-shm|3012:3012") saw_shm = true;
                if (c == dbp + "-journal|3012:3012") saw_jrn = true;
            }
            CHECK(saw_wal && saw_shm && saw_jrn && st.sidecar_repaired >= 3,
                  "T3a repaired root:root -wal, -shm, -journal to 3012:3012");

            /* T3b: Symlink & hardlink sidecar + symlink DB + symlink subdir attack */
            ::unlink((dbp + "-wal").c_str());
            ::unlink((dbp + "-shm").c_str());
            ::unlink((dbp + "-journal").c_str());
            std::string victim = work + "/t3_victim.txt";
            CHECK(WriteText(victim, "SAFE_VICTIM"), "create victim");
            std::string hard_src = work + "/t3_hard_src.txt";
            CHECK(WriteText(hard_src, "HARD_SRC"), "create hardlink src");
            CHECK(::symlink(victim.c_str(), (dbp + "-wal").c_str()) == 0, "symlink -wal");
            CHECK(::link(hard_src.c_str(), (dbp + "-shm").c_str()) == 0, "hardlink -shm");
            CHECK(::symlink(victim.c_str(), (d + "/settingsdata_evil.db").c_str()) == 0, "symlink db");
            std::string ext_dir = work + "/t3_ext_dir";
            MkdirP(ext_dir);
            CHECK(sql.ExecFile(ext_dir + "/settingsdata.db", kDdlEl1), "create external db");
            CHECK(::symlink(ext_dir.c_str(), (d + "/sub_link").c_str()) == 0, "symlink subdir");

            g_mock.lchown_calls.clear();
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T3b scan ok");
            CHECK(g_mock.lchown_calls.empty(), "T3b ZERO lchown on symlink/hardlink sidecars");
            CHECK(st.symlinks_rejected >= 3, "T3b rejected symlink -wal, symlink db, symlink subdir");
            CHECK(st.hardlinks_rejected >= 1, "T3b rejected hardlink -shm");
            CHECK(ReadText(victim) == "SAFE_VICTIM", "T3b victim file untouched");
            CHECK(sql.QueryOne(ext_dir + "/settingsdata.db", "SELECT VALUE FROM SETTINGSDATA;").empty(),
                  "T3b external symlinked dir DB untouched");

            /* T3c: Symlink in intermediate whitelisted root path rejected via O_NOFOLLOW */
            std::string r_sym = work + "/t3_symroot";
            MkdirP(r_sym + "/data/service/el1/public/database");
            CHECK(::symlink(ext_dir.c_str(),
                            (r_sym + "/data/service/el1/public/database/settingsdata").c_str()) == 0,
                  "symlink whitelisted root");
            CHECK(dijun_loc_seed_scan_stats(r_sym.c_str(), 1, 0, &st) == 0, "T3c scan ok");
            CHECK(st.symlinks_rejected >= 1 && st.el1_seeded == 0, "T3c rejected symlinked root");
            CHECK(sql.QueryOne(ext_dir + "/settingsdata.db", "SELECT VALUE FROM SETTINGSDATA;").empty(),
                  "T3c external DB still untouched");

            /* T3d: Never chown sidecars when DB has partial root owner (uid==0 or gid==0) */
            ::unlink((dbp + "-wal").c_str());
            CHECK(WriteText(dbp + "-wal", "wal_nonroot"), "create nonroot wal");
            g_mock.lchown_calls.clear();
            g_mock.fake_db_uid = 0;
            g_mock.fake_db_gid = 3012;
            g_mock.fake_sidecar_uid = 3012;
            g_mock.fake_sidecar_gid = 3012;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 1, 0, &st) == 0, "T3d scan ok");
            CHECK(g_mock.lchown_calls.empty(), "T3d ZERO lchown to uid==0 when db_uid==0,db_gid!=0");

            dijun_loc_seed_set_ops(nullptr);
        }

        /* =====================================================================
         * T4: Idempotent re-run -> ZERO RW open, exact mtime unchanged
         * ===================================================================== */
        {
            std::string r = work + "/t4_idem";
            std::string d = r + "/data/service/el2/100/database/settingsdata/rdb";
            MkdirP(d);
            std::string dbp = d + "/settingsdata_el2.db";
            CHECK(sql.ExecFile(dbp,
                               "PRAGMA journal_mode=WAL;"
                               "CREATE TABLE USER_SETTINGSDATA_100 (ID INTEGER PRIMARY KEY, KEY TEXT UNIQUE, VALUE TEXT);"
                               "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEY TEXT UNIQUE, VALUE TEXT);"),
                  "T4 create WAL db");

            DijunLocSeedStats st1;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st1) == 0, "T4 run1 ok");
            CHECK(st1.el2_seeded == 1 && st1.rw_opens == 1 && st1.tables_written == 2 &&
                      st1.checkpoint_ok == 1,
                  "T4 run1 seeded both tables + WAL checkpoint truncated");
            struct stat wst;
            if (::lstat((dbp + "-wal").c_str(), &wst) == 0) {
                CHECK(wst.st_size == 0, "T4 run1 -wal truncated to 0 bytes");
            }

            CHECK(BackdateMtime(dbp, 150), "T4 backdate mtime");
            struct stat m_before;
            CHECK(::lstat(dbp.c_str(), &m_before) == 0, "T4 stat before run2");

            DijunLocSeedStats st2;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st2) == 0, "T4 run2 ok");
            struct stat m_after;
            CHECK(::lstat(dbp.c_str(), &m_after) == 0 && SameMtime(m_before, m_after),
                  "T4 run2 mtime strictly unchanged");
            CHECK(st2.el2_seeded == 1 && st2.ro_opens == 1 && st2.rw_opens == 0 &&
                      st2.ro_already_ready == 1,
                  "T4 run2 idempotent ZERO RW open");

            /* User sets switch='0' -> re-run stays RO and keeps '0' */
            CHECK(sql.ExecFile(dbp,
                               "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='0' WHERE KEY='location_switch_enable';"
                               "PRAGMA wal_checkpoint(TRUNCATE);",
                               2),
                  "T4 set user switch=0");
            CHECK(BackdateMtime(dbp, 180), "T4 backdate before run3");
            CHECK(::lstat(dbp.c_str(), &m_before) == 0, "T4 stat before run3");
            DijunLocSeedStats st3;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st3) == 0, "T4 run3 ok");
            CHECK(::lstat(dbp.c_str(), &m_after) == 0 && SameMtime(m_before, m_after),
                  "T4 run3 mtime unchanged when switch=0");
            CHECK(st3.rw_opens == 0 && st3.el2_seeded == 1, "T4 run3 ZERO RW open with switch=0");
            CHECK(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "0",
                  "T4 preserved user switch='0'");

            /* Old partial whitelist gets upgraded while keeping switch='0' */
            CHECK(sql.ExecFile(dbp,
                               "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='{\"ble\":[]}' WHERE KEY='location_kit_api_control_white_list';",
                               2),
                  "T4 downgrade whitelist");
            DijunLocSeedStats st4;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st4) == 0, "T4 run4 ok");
            CHECK(st4.rw_opens == 1 && st4.tables_written == 1 && st4.el2_seeded == 1,
                  "T4 run4 upgraded only degraded table");
            CHECK(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_kit_api_control_white_list';")
                      .find("com.huawei.hmsapp.totemweather") != std::string::npos,
                  "T4 upgraded whitelist contains totemweather");
            CHECK(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "0",
                  "T4 upgrade preserved switch='0'");

            /* DB with no target tables stays RO */
            std::string empty_db = d + "/settingsdata_empty.db";
            CHECK(sql.ExecFile(empty_db, "CREATE TABLE OTHER (K TEXT, V TEXT);"), "T4 empty schema db");
            CHECK(BackdateMtime(empty_db, 190), "T4 backdate empty db");
            CHECK(::lstat(empty_db.c_str(), &m_before) == 0, "T4 stat empty before");
            DijunLocSeedStats st5;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st5) == 0, "T4 run5 ok");
            CHECK(::lstat(empty_db.c_str(), &m_after) == 0 && SameMtime(m_before, m_after),
                  "T4 empty-schema db mtime unchanged");
            CHECK(st5.rw_opens == 0 && st5.el2_seeded == 1, "T4 empty-schema db zero RW open");
        }

        /* =====================================================================
         * T5: Empty /data delayed table creation (--watch-sec / --poll-ms)
         * ===================================================================== */
        {
            std::string r = work + "/t5_watch";
            MkdirP(r + "/data/vendor/gnss");
            MkdirP(r + "/data/service/el2/public");
            std::string status_f = r + "/data/vendor/gnss/el2_rdb_seed.status";

            /* Spawn separate process to simulate delayed unlock DB creation (TSan fork-safe) */
            pid_t maker = ::fork();
            CHECK(maker >= 0, "T5 fork delayed creator");
            if (maker == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
                ::usleep(180000);
                std::string d1 = r + "/data/service/el1/public/database/settingsdata/rdb";
                std::string d2 = r + "/data/service/el2/100/database/settingsdata/rdb";
                MkdirP(d1);
                MkdirP(d2);
                std::string tmp1 = d1 + "/.init_el1.tmp";
                std::string tmp2 = d2 + "/.init_el2.tmp";
                SqliteHost csql;
                if (csql.Init()) {
                    (void)csql.ExecFile(tmp1, kDdlEl1);
                    (void)csql.ExecFile(tmp2, kDdlEl2);
                    (void)::rename(tmp1.c_str(), (d1 + "/settingsdata.db").c_str());
                    (void)::rename(tmp2.c_str(), (d2 + "/settingsdata_el2.db").c_str());
                }
                ::_exit(0);
            }

            /* Run actual compiled dijun_loc_el2_seed CLI binary */
            auto t0 = std::chrono::steady_clock::now();
            pid_t sp = ::fork();
            CHECK(sp >= 0, "T5 fork seed_bin");
            if (sp == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
                ::execl(seed_bin.c_str(), seed_bin.c_str(),
                        "--watch-sec", "4",
                        "--poll-ms", "40",
                        "--sysroot", r.c_str(),
                        "--status-file", status_f.c_str(),
                        static_cast<char *>(nullptr));
                ::_exit(127);
            }
            int st_sp = 0;
            WaitReap(sp, &st_sp);
            WaitReap(maker);
            auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
            CHECK(WIFEXITED(st_sp) && WEXITSTATUS(st_sp) == 0, "T5 seed_bin exited 0");
            CHECK(dt_ms < 3000, "T5 exited early once el2 DB appeared (did not stall 4s)");
            std::string s_txt = ReadText(status_f);
            CHECK(s_txt.find("el1_seeded=1") != std::string::npos &&
                      s_txt.find("el2_seeded=1") != std::string::npos &&
                      s_txt.find("status=DONE") != std::string::npos,
                  "T5 status file reports el1=1 el2=1 DONE");
            CHECK(sql.QueryOne(r + "/data/service/el2/100/database/settingsdata/rdb/settingsdata_el2.db",
                               "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "1",
                  "T5 delayed el2 DB seeded");
            CHECK(sql.QueryOne(r + "/data/service/el1/public/database/settingsdata/rdb/settingsdata.db",
                               "SELECT VALUE FROM SETTINGSDATA WHERE KEY='location_kit_api_control_white_list';")
                      .find("com.huawei.hmsapp.compass") != std::string::npos,
                  "T5 delayed el1 DB also seeded (regression guard for old el1_scanned bug)");

            /* Bad CLI args -> exit 2 */
            pid_t bad = ::fork();
            if (bad == 0) {
                ::execl(seed_bin.c_str(), seed_bin.c_str(), "--watch-sec", "-1",
                        static_cast<char *>(nullptr));
                ::_exit(127);
            }
            int st_bad = 0;
            WaitReap(bad, &st_bad);
            CHECK(WIFEXITED(st_bad) && WEXITSTATUS(st_bad) == 2, "T5 negative --watch-sec rejected rc=2");
        }

        /* =====================================================================
         * T6: SQLITE_BUSY concurrent exclusive lock backoff & WAL reader busy
         * ===================================================================== */
        {
            std::string r = work + "/t6_busy";
            std::string d = r + "/data/service/el2/100/database/settingsdata/rdb";
            MkdirP(d);
            std::string dbp = d + "/settingsdata.db";
            CHECK(sql.ExecFile(dbp, kDdlEl2), "T6 create db");

            int ready_p[2] = { -1, -1 };
            CHECK(::pipe2(ready_p, O_CLOEXEC) == 0, "T6 pipe");
            pid_t locker = ::fork();
            CHECK(locker >= 0, "T6 fork locker");
            if (locker == 0) {
                ::close(ready_p[0]);
                SqliteHost lsql;
                if (lsql.Init()) {
                    void *ldb = nullptr;
                    if (lsql.open_v2(dbp.c_str(), &ldb, 2, nullptr) == 0 && ldb) {
                        (void)lsql.exec(ldb, "BEGIN EXCLUSIVE;", nullptr, nullptr, nullptr);
                        uint8_t b = 1;
                        ssize_t w = ::write(ready_p[1], &b, 1);
                        (void)w;
                        ::usleep(180000);
                        (void)lsql.exec(ldb, "COMMIT;", nullptr, nullptr, nullptr);
                        lsql.close(ldb);
                    }
                }
                ::close(ready_p[1]);
                ::_exit(0);
            }
            ::close(ready_p[1]);
            uint8_t b = 0;
            CHECK(::read(ready_p[0], &b, 1) == 1, "T6 locker acquired EXCLUSIVE lock");
            ::close(ready_p[0]);

            DijunLocSeedOps ops;
            std::memset(&ops, 0, sizeof(ops));
            ops.busy_timeout_ms = 40;
            ops.retry_base_ms = 60;
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st) == 0, "T6 scan ok after lock release");
            WaitReap(locker);
            CHECK(st.busy_retries >= 1 && st.el2_seeded == 1,
                  "T6 retried on SQLITE_BUSY and recovered cleanly");
            CHECK(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "1",
                  "T6 row committed after backoff");

            /* 6b: WAL reader snapshot keeps wal_checkpoint(TRUNCATE) busy -> retries & stays valid */
            std::string db_wal = d + "/settingsdata_walbusy.db";
            CHECK(sql.ExecFile(db_wal,
                               "PRAGMA journal_mode=WAL;"
                               "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEY TEXT UNIQUE, VALUE TEXT);"
                               "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES('init','1');"),
                  "T6b create wal db");
            int rp2[2] = { -1, -1 };
            int stop_p[2] = { -1, -1 };
            CHECK(::pipe2(rp2, O_CLOEXEC) == 0 && ::pipe2(stop_p, O_CLOEXEC) == 0, "T6b pipes");
            pid_t reader = ::fork();
            if (reader == 0) {
                ::close(rp2[0]);
                ::close(stop_p[1]);
                SqliteHost rsql;
                if (rsql.Init()) {
                    void *rdb = nullptr;
                    if (rsql.open_v2(db_wal.c_str(), &rdb, 1, nullptr) == 0 && rdb) {
                        std::string dummy;
                        (void)rsql.exec(rdb, "BEGIN; SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100;",
                                        &CaptureFirstColCb, &dummy, nullptr);
                        uint8_t ok = 1;
                        ssize_t w = ::write(rp2[1], &ok, 1);
                        (void)w;
                        uint8_t s = 0;
                        ssize_t rr = ::read(stop_p[0], &s, 1);
                        (void)rr;
                        (void)rsql.exec(rdb, "END;", nullptr, nullptr, nullptr);
                        rsql.close(rdb);
                    }
                }
                ::close(rp2[1]);
                ::close(stop_p[0]);
                ::_exit(0);
            }
            ::close(rp2[1]);
            ::close(stop_p[0]);
            CHECK(::read(rp2[0], &b, 1) == 1, "T6b reader holds WAL snapshot");
            ::close(rp2[0]);

            ops.busy_timeout_ms = 20;
            ops.retry_base_ms = 20;
            dijun_loc_seed_set_ops(&ops);
            DijunLocSeedStats st_wal;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st_wal) == 0, "T6b scan ok");
            uint8_t done = 1;
            ssize_t wr = ::write(stop_p[1], &done, 1);
            (void)wr;
            ::close(stop_p[1]);
            WaitReap(reader);
            dijun_loc_seed_set_ops(nullptr);
            CHECK(st_wal.checkpoint_busy == 1 && st_wal.busy_retries >= 3 && st_wal.el2_seeded == 2,
                  "T6b checkpoint hit busy=1, retried 3x, still committed cleanly");
        }

        /* =====================================================================
         * T7: bt_wifi_white_list.conf exact compare, atomic update, fchown 1021:1021
         * ===================================================================== */
        {
            std::string r = work + "/t7_conf";
            MkdirP(r + "/data/service/el2/public");
            std::string conf = r + "/data/service/el2/public/location/bt_wifi_white_list.conf";

            g_mock = MockPrivState{};
            g_mock.fake_euid = 0;
            g_mock.fake_egid = 0;
            g_mock.fake_conf_uid = 1021;
            g_mock.fake_conf_gid = 1021;
            DijunLocSeedOps ops;
            std::memset(&ops, 0, sizeof(ops));
            ops.geteuid_fn = MockGetEuid;
            ops.getegid_fn = MockGetEgid;
            ops.lstat_fn = MockLstat;
            ops.fchown_fn = MockFchown;
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st1;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 0, &st1) == 0, "T7a create conf");
            CHECK(st1.conf_written == 1 && st1.conf_skipped == 0 && st1.conf_failed == 0,
                  "T7a conf_written=1");
            bool got_1021 = false;
            for (const auto &ug : g_mock.fchown_calls) {
                if (ug.first == 1021u && ug.second == 1021u) got_1021 = true;
            }
            CHECK(got_1021, "T7a fchown(1021, 1021) invoked");
            CHECK(ReadText(conf) == DIJUN_LOC_WHITELIST_JSON, "T7a exact conf content");
            struct stat cst;
            CHECK(::lstat(conf.c_str(), &cst) == 0 && ((cst.st_mode & 0027) == 0),
                  "T7a conf mode has no group-write or world access (0640)");

            /* Second run -> identical -> skipped, mtime unchanged */
            CHECK(BackdateMtime(conf, 140), "T7b backdate conf");
            struct stat m1, m2;
            CHECK(::lstat(conf.c_str(), &m1) == 0, "T7b stat before");
            DijunLocSeedStats st2;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 0, &st2) == 0, "T7b skip conf");
            CHECK(::lstat(conf.c_str(), &m2) == 0 && SameMtime(m1, m2), "T7b mtime unchanged");
            CHECK(st2.conf_skipped == 1 && st2.conf_written == 0, "T7b conf_skipped=1");

            /* Longer bogus content (catches old st_size >= len bug!) */
            std::string bogus(sizeof(DIJUN_LOC_WHITELIST_JSON) + 32, 'X');
            CHECK(WriteText(conf, bogus), "T7c write longer bogus conf");
            DijunLocSeedStats st3;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 0, &st3) == 0, "T7c replace conf");
            CHECK(st3.conf_written == 1 && ReadText(conf) == DIJUN_LOC_WHITELIST_JSON,
                  "T7c atomically replaced longer bogus content");

            /* Same-length 1-byte difference also updated */
            std::string mutated = DIJUN_LOC_WHITELIST_JSON;
            mutated[2] = 'Z';
            CHECK(WriteText(conf, mutated), "T7d write 1-byte mutated conf");
            g_mock.fail_fchown = 1;
            DijunLocSeedStats st4;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 0, &st4) == 0, "T7d fchown fail");
            CHECK(st4.conf_failed == 1 && st4.conf_written == 0 && ReadText(conf) == mutated,
                  "T7d fchown failure fails closed without replacing destination");

            g_mock.fail_fchown = 0;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 0, &st4) == 0, "T7e recover update");
            CHECK(st4.conf_written == 1 && ReadText(conf) == DIJUN_LOC_WHITELIST_JSON,
                  "T7e 1-byte mutation atomically fixed");

            /* Symlink rejection */
            std::string vconf = work + "/t7_victim_conf";
            CHECK(WriteText(vconf, "UNTOUCHED"), "T7f victim");
            ::unlink(conf.c_str());
            CHECK(::symlink(vconf.c_str(), conf.c_str()) == 0, "T7f symlink conf");
            DijunLocSeedStats st5;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 0, &st5) == 0, "T7f scan");
            CHECK(st5.symlinks_rejected >= 1 && st5.conf_failed == 1 &&
                      ReadText(vconf) == "UNTOUCHED",
                  "T7f symlink bt_wifi_white_list.conf rejected");

            /* Check zero stray .tmp files */
            DIR *dp = ::opendir((r + "/data/service/el2/public/location").c_str());
            int tmp_cnt = 0;
            if (dp) {
                struct dirent *de = nullptr;
                while ((de = ::readdir(dp)) != nullptr) {
                    if (std::strstr(de->d_name, ".tmp.") != nullptr) ++tmp_cnt;
                }
                ::closedir(dp);
            }
            CHECK(tmp_cnt == 0, "T7 zero stray tmp files left behind");
            dijun_loc_seed_set_ops(nullptr);
        }

        /* =====================================================================
         * T11: Backward compatibility with test_w49g_t1_loc_sens_ir_suite.cpp L871-975
         * ===================================================================== */
        {
            std::string sroot = work + "/t11_w49g_compat";
            std::string el1_dir = sroot + "/data/service/el1/public/database/settingsdata";
            std::string el2_dir = sroot + "/data/service/el2/100/database/settingsdata";
            MkdirP(el1_dir);
            MkdirP(el2_dir);
            MkdirP(sroot + "/data/service/el2/public");
            std::string el1_db = el1_dir + "/settingsdata.db";
            std::string el2_db = el2_dir + "/settingsdata_100.db";
            CHECK(sql.ExecFile(el1_db, kDdlEl1), "T11 create el1 db");
            CHECK(sql.ExecFile(el2_db, kDdlEl2), "T11 create el2 db");

            int el1_cnt = 0, el2_cnt = 0;
            CHECK(dijun_loc_seed_scan_once(sroot.c_str(), &el1_cnt, &el2_cnt) == 0 &&
                      el1_cnt == 1 && el2_cnt == 1,
                  "T11 w49g L907 exact el1=1 el2=1");
            CHECK(sql.QueryOne(el1_db, "SELECT VALUE FROM SETTINGSDATA WHERE KEY='location_kit_api_control_white_list';")
                      .find("com.huawei.hmsapp.compass") != std::string::npos,
                  "T11 el1 whitelist ok");
            CHECK(sql.QueryOne(el2_db, "SELECT VALUE FROM USER_SETTINGSDATA_100 WHERE KEY='location_kit_api_control_white_list';")
                      .find("com.huawei.hmsapp.compass") != std::string::npos,
                  "T11 u100 whitelist ok");
            CHECK(sql.QueryOne(el2_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_kit_api_control_white_list';")
                      .find("com.huawei.hmsapp.totemweather") != std::string::npos,
                  "T11 sec100 whitelist ok");
            CHECK(sql.QueryOne(el2_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "1",
                  "T11 switch=1");
            CHECK(sql.ExecFile(el2_db, "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='0' WHERE KEY='location_switch_enable';", 2),
                  "T11 set switch=0");
            CHECK(dijun_loc_seed_scan_once(sroot.c_str(), &el1_cnt, &el2_cnt) == 0, "T11 re-run ok");
            CHECK(sql.QueryOne(el2_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "0",
                  "T11 switch=0 preserved");
            CHECK(ReadText(sroot + "/data/service/el2/public/location/bt_wifi_white_list.conf")
                      .find("com.huawei.hmsapp.compass") != std::string::npos,
                  "T11 bt_wifi_white_list.conf ok");

            std::string hap_root = work + "/t11_hap_sysroot";
            std::string hap_el1_pub = hap_root + "/data/app/el1/public/database/com.ohos.settingsdata/rdb";
            std::string hap_el1_100 = hap_root + "/data/app/el1/100/database/com.ohos.settingsdata/rdb";
            std::string hap_el2_100 = hap_root + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(hap_el1_pub);
            MkdirP(hap_el1_100);
            MkdirP(hap_el2_100);
            std::string hap_db_pub = hap_el1_pub + "/global_settings.db";
            std::string hap_db_100 = hap_el1_100 + "/settingsdata.db";
            std::string hap_db_el2 = hap_el2_100 + "/settingsdata_el2.db";
            CHECK(sql.ExecFile(hap_db_pub, kDdlEl1), "T11 global_settings.db");
            CHECK(sql.ExecFile(hap_db_100, kDdlEl1), "T11 settingsdata.db");
            CHECK(sql.ExecFile(hap_db_el2, kDdlEl2), "T11 settingsdata_el2.db");
            CHECK(dijun_loc_el2_has_candidate_db(hap_root.c_str()) == 1, "T11 has_candidate el2");
            int h1 = 0, h2 = 0;
            CHECK(dijun_loc_seed_scan_once(hap_root.c_str(), &h1, &h2) == 0 && h1 == 2 && h2 == 1,
                  "T11 w49g L967 exact hap_el1_cnt==2 && hap_el2_cnt==1 (incl global_settings.db)");
        }

        /* =====================================================================
         * T13a-d: Adversarial seeder regressions (run before T8 std::thread for
         *         strict TSan fork safety)
         * ===================================================================== */
        /* T13a: 0111 search-only intermediate dirs + 0111 rdb leaf post-drop (models OHOS 0711) */
        {
            std::string r = work + "/t13_0111";
            std::string dbdir = r + "/data/service/el2/100/database/settingsdata/rdb";
            std::string pubdir = r + "/data/service/el2/public";
            std::string locdir = pubdir + "/location";
            std::string statdir = r + "/data/vendor/gnss";
            MkdirP(dbdir);
            MkdirP(locdir);
            MkdirP(statdir);
            std::string dbp = dbdir + "/settingsdata.db";
            CHECK(sql.ExecFile(dbp, kDdlEl2), "T13a create db");

            std::string inter_el2 = r + "/data/service/el2";
            std::string inter_db = r + "/data/service/el2/100/database";
            CHECK(::chmod(inter_db.c_str(), 0111) == 0, "T13a chmod database 0111");
            CHECK(::chmod(inter_el2.c_str(), 0111) == 0, "T13a chmod el2 0111");
            CHECK(::chmod(pubdir.c_str(), 0111) == 0, "T13a chmod el2/public 0111");

            /* Also drop read bit on rdb leaf inside child after parent dir walk! */
            static std::string s_rdb_dir;
            s_rdb_dir = dbdir;
            auto lock_rdb_on_drop = [](size_t, const gid_t *) -> int {
                (void)::chmod(s_rdb_dir.c_str(), 0311);
                return 0;
            };
            auto noop_g = [](gid_t, gid_t, gid_t) -> int { return 0; };
            auto noop_u = [](uid_t, uid_t, uid_t) -> int { return 0; };
            DijunLocSeedOps ops;
            std::memset(&ops, 0, sizeof(ops));
            ops.setgroups_fn = lock_rdb_on_drop;
            ops.setresgid_fn = noop_g;
            ops.setresuid_fn = noop_u;
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st;
            int rc = dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st);
            dijun_loc_seed_set_ops(nullptr);
            (void)::chmod(dbdir.c_str(), 0755);
            (void)::chmod(pubdir.c_str(), 0755);
            (void)::chmod(inter_el2.c_str(), 0755);
            (void)::chmod(inter_db.c_str(), 0755);
            CHECK(rc == 0 && st.el2_seeded == 1 && st.rw_opens == 1 && st.tables_written == 2,
                  "T13a seeded DB cleanly through 0111 parents + 0311 rdb leaf via O_PATH");
            CHECK(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_switch_enable';") == "1",
                  "T13a switch_enable=1 committed under 0111 parents");
            CHECK(ReadText(locdir + "/bt_wifi_white_list.conf") == DIJUN_LOC_WHITELIST_JSON,
                  "T13a bt_wifi_white_list.conf written through 0111 /data/service/el2/public");
        }

        /* T13b: Case-sensitive instr() fixes LIKE vs strstr infinite-RW bug */
        {
            std::string r = work + "/t13_case";
            std::string d = r + "/data/service/el2/100/database/settingsdata";
            MkdirP(d);
            std::string dbp = d + "/settingsdata.db";
            CHECK(sql.ExecFile(
                      dbp,
                      "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEY TEXT UNIQUE, VALUE TEXT);"
                      "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ("
                      "'location_kit_api_control_white_list',"
                      "'{\"startscan\":[\"com.huawei.hmsapp.compass\",\"com.huawei.hmsapp.totemweather\",\"com.huawei.hmos.maps.app\"]}');"
                      "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('location_switch_enable','1');"),
                  "T13b create lowercase startscan db");
            DijunLocSeedStats s1, s2;
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &s1) == 0 &&
                      s1.rw_opens == 1 && s1.el2_seeded == 1,
                  "T13b run1 upgraded lowercase startscan");
            std::string v = sql.QueryOne(
                dbp,
                "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='location_kit_api_control_white_list';");
            CHECK(v.find("\"startScan\"") != std::string::npos,
                  "T13b exact-case \"startScan\" stored (no LIKE case-folding bypass)");
            CHECK(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &s2) == 0 &&
                      s2.rw_opens == 0 && s2.ro_already_ready == 1,
                  "T13b run2 strictly ZERO RW open after upgrade");
        }

        /* T13c: Single candidate DB unlinked mid-scan (-ENOENT) must NOT abort remaining DBs */
        {
            static std::string s_victim_path;
            static int s_did_unlink = 0;
            auto unlink_on_drop = [](size_t, const gid_t *) -> int {
                if (!s_did_unlink && !s_victim_path.empty()) {
                    (void)::unlink(s_victim_path.c_str());
                    s_did_unlink = 1;
                }
                return 0;
            };
            auto noop_gid = [](gid_t, gid_t, gid_t) -> int { return 0; };
            auto noop_uid = [](uid_t, uid_t, uid_t) -> int { return 0; };

            std::string r = work + "/t13_enoent";
            std::string d1 = r + "/data/service/el1/public/database/settingsdata";
            std::string d2 = r + "/data/service/el2/100/database/settingsdata";
            MkdirP(d1);
            MkdirP(d2);
            std::string db_v = d1 + "/settingsdata.db";
            std::string db_ok = d2 + "/settingsdata.db";
            CHECK(sql.ExecFile(db_v, kDdlEl1) && sql.ExecFile(db_ok, kDdlEl2), "T13c create dbs");

            s_victim_path = db_v;
            s_did_unlink = 0;
            DijunLocSeedOps ops;
            std::memset(&ops, 0, sizeof(ops));
            ops.setgroups_fn = unlink_on_drop;
            ops.setresgid_fn = noop_gid;
            ops.setresuid_fn = noop_uid;
            dijun_loc_seed_set_ops(&ops);
            DijunLocSeedStats st;
            int rc = dijun_loc_seed_scan_stats(r.c_str(), 1, 1, &st);
            dijun_loc_seed_set_ops(nullptr);
            CHECK(rc == 0 && st.candidates_seen == 2 && st.el1_seeded == 0 && st.el2_seeded == 1,
                  "T13c single-DB TOCTOU ENOENT skipped without aborting el2 DB");

            /* Confirm missing libsqlite.z.so STILL returns fatal -ENOENT */
            std::string old_sql = ::getenv("DIJUN_SQLITE_LIB_PATH") ? ::getenv("DIJUN_SQLITE_LIB_PATH") : "";
            ::setenv("DIJUN_SQLITE_LIB_PATH", (work + "/no_such_libsqlite.so").c_str(), 1);
            int frc = dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st);
            if (!old_sql.empty()) ::setenv("DIJUN_SQLITE_LIB_PATH", old_sql.c_str(), 1);
            CHECK(frc == -ENOENT, "T13c real missing libsqlite.z.so still returns fatal -ENOENT");
        }

        /* T13d: CLI normalizes strict umask 0077 -> dir 0755, conf 0640 (zero chmod!) */
        {
            std::string r = work + "/t13_umask";
            MkdirP(r + "/data/service/el2/public");
            MkdirP(r + "/data/vendor/gnss");
            pid_t sp = ::fork();
            CHECK(sp >= 0, "T13d fork seed_bin");
            if (sp == 0) {
                (void)::umask(0077);
                ::execl(seed_bin.c_str(), seed_bin.c_str(),
                        "--seed-once", "--sysroot", r.c_str(),
                        static_cast<char *>(nullptr));
                ::_exit(127);
            }
            int wst = 0;
            WaitReap(sp, &wst);
            CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "T13d seed_bin rc=0");
            struct stat dst, cst;
            std::string ldir = r + "/data/service/el2/public/location";
            std::string cfile = ldir + "/bt_wifi_white_list.conf";
            CHECK(::lstat(ldir.c_str(), &dst) == 0 && (dst.st_mode & 0777) == 0755,
                  "T13d location dir mode == 0755 even under inherited umask 0077");
            CHECK(::lstat(cfile.c_str(), &cst) == 0 && (cst.st_mode & 0777) == 0640,
                  "T13d conf mode == 0640 (group gps readable) under inherited umask 0077");
        }
    }

    /* =========================================================================
     * T8: SET_AGNSS_SERVER validation, TSan cache stress & real bridge e2e
     * ===================================================================== */
    {
        /* 8a. Validation unit tests */
        auto check_srv = [](uint16_t type, int32_t port, const char *host, bool fill_no_nul = false) -> int {
            DijunGnssWireAgnssServer s;
            std::memset(&s, 0, sizeof(s));
            s.agnss_type = type;
            s.port = port;
            if (fill_no_nul) {
                std::memset(s.host, 'a', sizeof(s.host));
            } else if (host) {
                std::snprintf(s.host, sizeof(s.host), "%s", host);
            }
            DijunGnssWireAgnssServer norm;
            return dijun_gnss_validate_agnss_server(&s, static_cast<uint32_t>(sizeof(s)), &norm);
        };
        CHECK(check_srv(1, 7275, "supl.bd-caict.com") == 0, "valid supl.bd-caict.com:7275");
        CHECK(check_srv(1, 7275, "supl.qxwz.com") == 0, "valid supl.qxwz.com:7275");
        CHECK(check_srv(2, 1, "127.0.0.1") == 0, "valid IPv4 port 1");
        CHECK(check_srv(4, 65535, "2001:db8::1") == 0, "valid IPv6 port 65535");
        CHECK(check_srv(1, 7275, "") == -EINVAL, "reject empty host");
        CHECK(check_srv(1, 7275, nullptr, true) == -EINVAL, "reject 128B non-NUL host");
        CHECK(check_srv(1, 0, "supl.bd-caict.com") == -EINVAL, "reject port 0");
        CHECK(check_srv(1, -7275, "supl.bd-caict.com") == -EINVAL, "reject negative port");
        CHECK(check_srv(1, 65536, "supl.bd-caict.com") == -EINVAL, "reject port 65536");
        CHECK(check_srv(0, 7275, "supl.bd-caict.com") == -EINVAL, "reject type 0");
        CHECK(check_srv(9, 7275, "supl.bd-caict.com") == -EINVAL, "reject type 9");
        CHECK(check_srv(1, 7275, "bad host.com") == -EINVAL, "reject whitespace in host");
        CHECK(check_srv(1, 7275, "supl.evil.com;id") == -EINVAL, "reject shell metachar");
        CHECK(check_srv(1, 7275, "../etc/passwd") == -EINVAL, "reject path traversal");
        CHECK(check_srv(1, 7275, "a..b.com") == -EINVAL, "reject empty label ..");
        CHECK(check_srv(1, 7275, "-bad.com") == -EINVAL, "reject leading hyphen");
        CHECK(check_srv(1, 7275, "bad-.com") == -EINVAL, "reject trailing hyphen");
        CHECK(check_srv(1, 7275, ".bad.com") == -EINVAL, "reject leading dot");
        CHECK(check_srv(1, 7275, "bad.com.") == -EINVAL, "reject trailing dot");
        CHECK(check_srv(1, 7275, "supl.bd-caict.com:7275") == -EINVAL, "reject host:port single colon");
        CHECK(check_srv(1, 7275, "2001:::1") == -EINVAL, "reject triple colon ipv6");
        CHECK(check_srv(1, 7275, "2001::db8::1") == -EINVAL, "reject multiple :: ipv6");
        DijunGnssWireAgnssServer dummy_s;
        std::memset(&dummy_s, 0, sizeof(dummy_s));
        CHECK(dijun_gnss_validate_agnss_server(&dummy_s, 4u, nullptr) == -EINVAL, "reject truncated payload");

        /* Backoff curve check: idle suspends (-1) for #10B deep sleep */
        CHECK(compute_sidecar_backoff_ms(0, 1) == 100, "active backoff[0]=100");
        CHECK(compute_sidecar_backoff_ms(99, 1) == 5000, "active backoff cap=5000");
        CHECK(compute_sidecar_backoff_ms(5, 0) == 30000, "idle backoff[5]=30000");
        CHECK(compute_sidecar_backoff_ms(6, 0) == -1, "idle backoff suspends for deep sleep");

        /* 8b. TSan 4-thread concurrent AgnssServerCache stress (run AFTER all forks? No, fork tests below use joined threads) */
        {
            DijunAgnssServerCache cache;
            CHECK(agnss_cache_init(&cache) == 0, "agnss_cache_init");
            std::vector<std::thread> ths;
            for (int t = 0; t < 4; ++t) {
                ths.emplace_back([&cache, t]() {
                    for (int i = 0; i < 200; ++i) {
                        DijunGnssWireAgnssServer s;
                        std::memset(&s, 0, sizeof(s));
                        s.agnss_type = 1u;
                        s.port = 7275 + (t % 2);
                        std::snprintf(s.host, sizeof(s.host), "%s",
                                      ((i + t) & 1) ? "supl.bd-caict.com" : "supl.qxwz.com");
                        uint64_t g = agnss_cache_store(&cache, &s, 1);
                        DijunGnssWireAgnssServer snap;
                        uint64_t sg = 0;
                        int pend = 0;
                        if (agnss_cache_snapshot(&cache, &snap, &sg, &pend)) {
                            if (i % 3 == 0) agnss_cache_mark_sent(&cache, sg, 1);
                            else agnss_cache_mark_pending(&cache, g);
                        }
                        (void)agnss_cache_is_pending(&cache);
                    }
                });
            }
            for (auto &th : ths) th.join();
            DijunGnssWireAgnssServer final_s;
            CHECK(agnss_cache_snapshot(&cache, &final_s, nullptr, nullptr) == 1, "cache holds valid server");
            CHECK(std::strcmp(final_s.host, "supl.bd-caict.com") == 0 ||
                      std::strcmp(final_s.host, "supl.qxwz.com") == 0,
                  "cache has untorn hostname after TSan stress");
            agnss_cache_destroy(&cache);
        }

        /* 8c. Real host dijun_gnss_bridge daemon test (offline ACK + reconnect replay + backoff) */
        std::string bdir = work + "/t8_bridge";
        MkdirP(bdir);
        std::string sock_in = bdir + "/in.sock";
        std::string sock_sc = bdir + "/sc.sock";
        std::string blog = bdir + "/bridge.log";
        std::string nlp_cfg = bdir + "/nlp_off.json";
        CHECK(WriteText(nlp_cfg, "{\"enabled\":false,\"allow_container_assist\":false,\"qepo_enabled\":false}\n"),
              "T8 write nlp_off.json");

        /* Create a sysroot with an unseeded DB to verify bridge does NOT touch it (5s loop removed!) */
        std::string b_sroot = bdir + "/sroot";
        std::string b_dbdir = b_sroot + "/data/service/el2/100/database/settingsdata/rdb";
        MkdirP(b_dbdir);
        {
            SqliteHost bsql;
            CHECK(bsql.Init(), "T8 init sqlite");
            CHECK(bsql.ExecFile(b_dbdir + "/settingsdata.db", kDdlEl2), "T8 create canary db");
        }
        CHECK(BackdateMtime(b_dbdir + "/settingsdata.db", 300), "T8 backdate canary db");
        struct stat canary_before;
        CHECK(::lstat((b_dbdir + "/settingsdata.db").c_str(), &canary_before) == 0, "T8 stat canary");

        pid_t bpid = ::fork();
        CHECK(bpid >= 0, "T8 fork dijun_gnss_bridge");
        if (bpid == 0) {
            (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
            ::setenv("DIJUN_GNSS_BRIDGE_LOG", blog.c_str(), 1);
            ::setenv("DIJUN_T5_SYSROOT", b_sroot.c_str(), 1);
            ::execl(bridge_bin.c_str(), bridge_bin.c_str(),
                    "--socket", sock_in.c_str(),
                    "--sidecar-sock", sock_sc.c_str(),
                    "--nmea-dev", (bdir + "/no_such_dev").c_str(),
                    "--nlp-config", nlp_cfg.c_str(),
                    "--allow-self-uid",
                    static_cast<char *>(nullptr));
            ::_exit(127);
        }

        int cfd = ConnectUnixWait(sock_in, 2000);
        CHECK(cfd >= 0, "T8 connected to dijun_gnss_bridge");
        struct stat sock_st;
        CHECK(::lstat(sock_in.c_str(), &sock_st) == 0 && (sock_st.st_mode & 0777) == 0666,
              "T8 socket created atomically with mode 0666 (zero chmod)");

        DijunGnssFrameHdr hdr;
        std::vector<uint8_t> body;

        /* Invalid SET_AGNSS_SERVER -> -EINVAL */
        DijunGnssWireAgnssServer bad_srv;
        std::memset(&bad_srv, 0, sizeof(bad_srv));
        bad_srv.agnss_type = 1;
        bad_srv.port = 0;
        CHECK(SendWire(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &bad_srv, sizeof(bad_srv)) == 0,
              "T8 send bad agnss");
        CHECK(RecvWire(cfd, &hdr, &body, 1000) == 0 && hdr.msg_type == DIJUN_GNSS_EVT_AGPS_ACK &&
                  body.size() == sizeof(DijunGnssWireAgpsAck),
              "T8 recv bad agnss ack");
        DijunGnssWireAgpsAck ack;
        std::memcpy(&ack, body.data(), sizeof(ack));
        CHECK(ack.cmd_opcode == DIJUN_GNSS_CMD_SET_AGNSS_SERVER && ack.status == -EINVAL &&
                  ack.injected_count == 0u,
              "T8 bad SET_AGNSS_SERVER returned -EINVAL and count=0");

        /* INJECT_TIME while Sidecar offline -> real non-zero -ENOTCONN */
        DijunGnssWireAgpsTime itime { 1764460800000LL, 1000LL, 50, 0u };
        CHECK(SendWire(cfd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) == 0,
              "T8 send inject_time offline");
        CHECK(RecvWire(cfd, &hdr, &body, 1000) == 0 && hdr.msg_type == DIJUN_GNSS_EVT_AGPS_ACK,
              "T8 recv inject_time ack");
        std::memcpy(&ack, body.data(), sizeof(ack));
        CHECK(ack.status == -ENOTCONN && ack.injected_count == 0u,
              "T8 INJECT_TIME offline returns -ENOTCONN (no fake 0!)");

        /* Valid SET_AGNSS_SERVER while Sidecar offline -> -ENOTCONN AND cached for replay */
        DijunGnssWireAgnssServer srv1;
        std::memset(&srv1, 0, sizeof(srv1));
        srv1.agnss_type = 1u;
        srv1.port = 7275;
        std::snprintf(srv1.host, sizeof(srv1.host), "supl.bd-caict.com");
        CHECK(SendWire(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv1, sizeof(srv1)) == 0,
              "T8 send valid agnss offline");
        CHECK(RecvWire(cfd, &hdr, &body, 1000) == 0 && hdr.msg_type == DIJUN_GNSS_EVT_AGPS_ACK,
              "T8 recv valid agnss offline ack");
        std::memcpy(&ack, body.data(), sizeof(ack));
        CHECK(ack.cmd_opcode == DIJUN_GNSS_CMD_SET_AGNSS_SERVER &&
                  ack.status == -ENOTCONN && ack.injected_count == 0u,
              "T8 SET_AGNSS_SERVER offline returns -ENOTCONN (no fake 0!)");

        /* Start mock Sidecar -> verify automatic reconnect & replay #1 */
        int sc_lfd = ListenUnix(sock_sc);
        CHECK(sc_lfd >= 0, "T8 listen mock sidecar");
        int sc1 = AcceptWait(sc_lfd, 2500);
        CHECK(sc1 >= 0, "T8 bridge connected to mock sidecar #1");
        bool got_replay1 = false;
        for (int tries = 0; sc1 >= 0 && tries < 6 && !got_replay1; ++tries) {
            if (RecvWire(sc1, &hdr, &body, 1500) != 0) break;
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER &&
                body.size() == sizeof(DijunGnssWireAgnssServer)) {
                DijunGnssWireAgnssServer rs;
                std::memcpy(&rs, body.data(), sizeof(rs));
                got_replay1 = (rs.agnss_type == 1u && rs.port == 7275 &&
                               std::strcmp(rs.host, "supl.bd-caict.com") == 0);
            }
        }
        CHECK(got_replay1, "T8 Sidecar #1 received auto-replayed supl.bd-caict.com:7275");

        /* Simulate Sidecar crash & restart -> verify replay #2 */
        if (sc1 >= 0) ::close(sc1);
        int sc2 = AcceptWait(sc_lfd, 2500);
        CHECK(sc2 >= 0, "T8 bridge reconnected to mock sidecar #2");
        bool got_replay2 = false;
        for (int tries = 0; sc2 >= 0 && tries < 6 && !got_replay2; ++tries) {
            if (RecvWire(sc2, &hdr, &body, 1500) != 0) break;
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER &&
                body.size() == sizeof(DijunGnssWireAgnssServer)) {
                DijunGnssWireAgnssServer rs;
                std::memcpy(&rs, body.data(), sizeof(rs));
                got_replay2 = (rs.agnss_type == 1u && rs.port == 7275 &&
                               std::strcmp(rs.host, "supl.bd-caict.com") == 0);
            }
        }
        CHECK(got_replay2, "T8 Sidecar #2 received auto-replayed supl.bd-caict.com:7275 after drop");

        /* Live update while Sidecar connected -> ACK status == 0 and Sidecar receives qxwz */
        DijunGnssWireAgnssServer srv2;
        std::memset(&srv2, 0, sizeof(srv2));
        srv2.agnss_type = 1u;
        srv2.port = 7275;
        std::snprintf(srv2.host, sizeof(srv2.host), "supl.qxwz.com");
        CHECK(SendWire(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv2, sizeof(srv2)) == 0,
              "T8 send qxwz online");
        CHECK(RecvWire(cfd, &hdr, &body, 1000) == 0 && hdr.msg_type == DIJUN_GNSS_EVT_AGPS_ACK,
              "T8 recv qxwz online ack");
        std::memcpy(&ack, body.data(), sizeof(ack));
        CHECK(ack.status == 0 && ack.injected_count >= 1u, "T8 online SET_AGNSS_SERVER ACK status=0");
        bool got_qxwz = false;
        for (int tries = 0; sc2 >= 0 && tries < 6 && !got_qxwz; ++tries) {
            if (RecvWire(sc2, &hdr, &body, 1000) != 0) break;
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER &&
                body.size() == sizeof(DijunGnssWireAgnssServer)) {
                DijunGnssWireAgnssServer rs;
                std::memcpy(&rs, body.data(), sizeof(rs));
                got_qxwz = (std::strcmp(rs.host, "supl.qxwz.com") == 0 && rs.port == 7275);
            }
        }
        CHECK(got_qxwz, "T8 Sidecar received live updated supl.qxwz.com:7275");

        /* Rapid accept-then-close storm test -> verify backoff prevents tight CPU spin */
        auto storm_t0 = std::chrono::steady_clock::now();
        if (sc2 >= 0) ::close(sc2);
        int sc_s1 = AcceptWait(sc_lfd, 2500);
        if (sc_s1 >= 0) ::close(sc_s1);
        int sc_s2 = AcceptWait(sc_lfd, 3500);
        if (sc_s2 >= 0) ::close(sc_s2);
        auto storm_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - storm_t0)
                            .count();
        CHECK(sc_s1 >= 0 && sc_s2 >= 0 && storm_ms >= 250,
              "T8 rapid disconnect triggers exponential backoff (no tight deadloop)");

        ::close(sc_lfd);
        ::close(cfd);
        /* Wait briefly so bridge returns to idle poll(-1), then verify SIGTERM wakes instantly */
        ::usleep(50000);
        auto stop_t0 = std::chrono::steady_clock::now();
        ::kill(bpid, SIGTERM);
        int bst = 0;
        WaitReap(bpid, &bst);
        auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - stop_t0)
                           .count();
        CHECK(WIFEXITED(bst) && WEXITSTATUS(bst) == 0 && stop_ms < 500,
              "T8 bridge woke from idle poll(-1) on SIGTERM cleanly");

        struct stat canary_after;
        CHECK(::lstat((b_dbdir + "/settingsdata.db").c_str(), &canary_after) == 0 &&
                  SameMtime(canary_before, canary_after),
              "T8 bridge NEVER touched settingsdata.db (5s seed polling removed)");
        std::string blog_txt = ReadText(blog);
        CHECK(blog_txt.find('\0') == std::string::npos,
              "T8 bridge diag log contains ZERO stray NUL bytes");
        CHECK(blog_txt.find("seed_poll=0") != std::string::npos &&
                  blog_txt.find("agnss_server_replayed") != std::string::npos,
              "T8 bridge diag log records seed_poll=0 and agnss_server_replayed");
    }

    /* =========================================================================
     * T9: vendor_gnss_adapter.c pre-enable cache, reconnect replay & bounds
     * ===================================================================== */
    {
        std::string adir = work + "/t9_adapter";
        MkdirP(adir);
        std::string asock = adir + "/ad.sock";
        char cwd_buf[512] = { 0 };
        std::string alog = (::getcwd(cwd_buf, sizeof(cwd_buf)) != nullptr && adir[0] != '/')
                               ? (std::string(cwd_buf) + "/" + adir + "/ad.log")
                               : (adir + "/ad.log");
        ::setenv("DIJUN_GNSS_SOCKET", asock.c_str(), 1);
        ::setenv("DIJUN_GNSS_ADAPTER_LOG", alog.c_str(), 1);

        void *adl = ::dlopen(adapter_so.c_str(), RTLD_NOW | RTLD_LOCAL);
        CHECK(adl != nullptr, "T9 dlopen host vendorGnssAdapter.so");
        auto *vi = reinterpret_cast<const OhosGnssVendorInterface *>(::dlsym(adl, "GnssVendorInterface"));
        CHECK(vi != nullptr && vi->getGnssInterface != nullptr, "T9 GnssVendorInterface resolved");
        const OhosGnssVendorDevice *vdev = vi->getGnssInterface();
        const auto *agnss = reinterpret_cast<const OhosAgnssModuleInterface *>(
            vdev->getGnssModuleIface(OHOS_GNSS_MOD_AGNSS));
        const auto *geo = reinterpret_cast<const OhosGnssGeofencingModuleInterface *>(
            vdev->getGnssModuleIface(OHOS_GNSS_MOD_GEOFENCING));
        const auto *ni = reinterpret_cast<const OhosGnssNiModuleInterface *>(
            vdev->getGnssModuleIface(OHOS_GNSS_MOD_NI));
        CHECK(agnss && geo && ni, "T9 module interfaces non-null");

        /* Strict rejection tests */
        std::string long_host(128, 'a');
        const char nul_host[] = { 'a', '.', '\0', 'b' };
        CHECK(agnss->setAgnssServer(1, nullptr, 5, 7275) == -EINVAL, "T9 reject NULL host");
        CHECK(agnss->setAgnssServer(1, "", 0, 7275) == -EINVAL, "T9 reject empty host");
        CHECK(agnss->setAgnssServer(1, long_host.c_str(), 128, 7275) == -EINVAL, "T9 reject 128B host");
        CHECK(agnss->setAgnssServer(1, nul_host, sizeof(nul_host), 7275) == -EINVAL, "T9 reject embedded NUL");
        CHECK(agnss->setAgnssServer(1, "supl.bd-caict.com", 17, 0) == -EINVAL, "T9 reject port 0");
        CHECK(agnss->setAgnssServer(1, "supl.bd-caict.com", 17, 65536) == -EINVAL, "T9 reject port 65536");
        CHECK(agnss->setAgnssServer(0, "supl.bd-caict.com", 17, 7275) == -EINVAL, "T9 reject type 0");
        CHECK(agnss->setAgnssServer(9, "supl.bd-caict.com", 17, 7275) == -EINVAL, "T9 reject type 9");
        CHECK(agnss->setAgnssServer(1, "a..b.com", 8, 7275) == -EINVAL, "T9 reject ..");
        CHECK(agnss->setAgnssServer(1, "bad host", 8, 7275) == -EINVAL, "T9 reject space");
        CHECK(agnss->setAgnssServer(1, "2001::db8::1", 12, 7275) == -EINVAL, "T9 reject multi :: ipv6");

        /* Geofence bounds */
        CHECK(geo->addGnssGeofence(1, 95.0, 116.0, 100.0, 1) == -EINVAL, "T9 geo reject lat>90");
        CHECK(geo->addGnssGeofence(1, 39.9, 116.4, 0.0, 1) == -EINVAL, "T9 geo reject radius=0");
        CHECK(geo->addGnssGeofence(1, std::numeric_limits<double>::quiet_NaN(), 116.4, 50.0, 1) == -EINVAL,
              "T9 geo reject NaN");
        CHECK(geo->addGnssGeofence(1, 39.9, 116.4, 100.0, 1) == 0, "T9 geo accept valid");

        /* Pre-enable AGNSS cache! */
        CHECK(agnss->setAgnssServer(1, "supl.bd-caict.com", 17, 7275) == 0,
              "T9 pre-enable setAgnssServer cached");

        int lfd = ListenUnix(asock);
        CHECK(lfd >= 0, "T9 listen mock bridge");

        AdapterCapture cap;
        {
            std::lock_guard<std::mutex> glk(g_ad_cap_mu);
            g_ad_cap = &cap;
        }
        OhosGnssCallbackStruct cb;
        std::memset(&cb, 0, sizeof(cb));
        cb.size = sizeof(cb);
        cb.locationUpdate = OnAdLoc;
        cb.gnssWorkingStatusUpdate = OnAdStatus;
        cb.gnssCapabilitiesUpdate = OnAdCaps;
        CHECK(vdev->enableGnss(&cb) == 0, "T9 enableGnss");

        /* Inject ref info bounds */
        DijunGnssWireAgpsLoc bad_loc { 91.0, 116.0, 10.0f, 0u };
        CHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_LOCATION, &bad_loc, sizeof(bad_loc)) == -EINVAL,
              "T9 injectRefInfo reject lat>90");
        DijunGnssWireAgpsLoc zero_loc { 0.0, 0.0, 10.0f, 0u };
        CHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_LOCATION, &zero_loc, sizeof(zero_loc)) == -EINVAL,
              "T9 injectRefInfo reject null-island");
        DijunGnssWireAgpsTime bad_time { -1, 0, 10, 0u };
        CHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &bad_time, sizeof(bad_time)) == -EINVAL,
              "T9 injectRefInfo reject negative time");
        CHECK(vdev->injectsReferenceInformation(99, &bad_time, sizeof(bad_time)) == -EINVAL,
              "T9 injectRefInfo reject unknown type");

        int c1 = AcceptWait(lfd, 2000);
        CHECK(c1 >= 0, "T9 adapter connected #1");
        bool saw_enable = false, saw_cached_srv = false;
        DijunGnssFrameHdr hdr;
        std::vector<uint8_t> body;
        for (int k = 0; k < 2 && c1 >= 0; ++k) {
            if (RecvWire(c1, &hdr, &body, 1500) == 0) {
                if (hdr.msg_type == DIJUN_GNSS_CMD_ENABLE) saw_enable = true;
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER &&
                    body.size() == sizeof(DijunGnssWireAgnssServer)) {
                    DijunGnssWireAgnssServer rs;
                    std::memcpy(&rs, body.data(), sizeof(rs));
                    saw_cached_srv = (rs.agnss_type == 1u && rs.port == 7275 &&
                                      std::strcmp(rs.host, "supl.bd-caict.com") == 0);
                }
            }
        }
        CHECK(saw_enable && saw_cached_srv, "T9 pre-enable cached SET_AGNSS_SERVER delivered on connect #1");

        /* Drop bridge socket -> verify reconnect replays SET_AGNSS_SERVER */
        if (c1 >= 0) ::close(c1);
        int c2 = AcceptWait(lfd, 2000);
        CHECK(c2 >= 0, "T9 adapter reconnected #2");
        bool saw_replay_srv = false;
        for (int k = 0; k < 2 && c2 >= 0; ++k) {
            if (RecvWire(c2, &hdr, &body, 1500) == 0 &&
                hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER &&
                body.size() == sizeof(DijunGnssWireAgnssServer)) {
                DijunGnssWireAgnssServer rs;
                std::memcpy(&rs, body.data(), sizeof(rs));
                saw_replay_srv = (std::strcmp(rs.host, "supl.bd-caict.com") == 0 && rs.port == 7275);
            }
        }
        CHECK(saw_replay_srv, "T9 adapter replayed SET_AGNSS_SERVER on bridge reconnect");

        /* Send invalid locations (NaN, lat>90, lon<-180, (0,0), missing flag) -> ALL dropped */
        auto send_loc = [&](double lat, double lon, double alt, float spd, uint32_t flags) {
            DijunGnssWireLocation wl;
            std::memset(&wl, 0, sizeof(wl));
            wl.field_flags = flags;
            wl.latitude = lat;
            wl.longitude = lon;
            wl.altitude = alt;
            wl.horizontal_accuracy = 5.0f;
            wl.speed = spd;
            wl.bearing = 90.0f;
            wl.vertical_accuracy = 8.0f;
            (void)SendWire(c2, DIJUN_GNSS_EVT_LOCATION, &wl, sizeof(wl));
        };
        send_loc(std::numeric_limits<double>::quiet_NaN(), 116.4, 50.0, 1.0f, 0xFFu);
        send_loc(91.5, 116.4, 50.0, 1.0f, 0xFFu);
        send_loc(39.9, -181.2, 50.0, 1.0f, 0xFFu);
        send_loc(0.0, 0.0, 50.0, 1.0f, 0xFFu);
        send_loc(39.9, 116.4, 50.0, 1.0f, 0x00u);
        /* Followed by 1 valid location with NaN altitude and negative speed */
        send_loc(39.9042, 116.4074, std::numeric_limits<double>::quiet_NaN(), -3.0f, 0xFFu);

        for (int w = 0; w < 100; ++w) {
            bool got = false;
            {
                std::lock_guard<std::mutex> lk(cap.mu);
                got = !cap.locs.empty();
            }
            if (got) break;
            ::usleep(10000);
        }
        {
            std::lock_guard<std::mutex> lk(cap.mu);
            CHECK(cap.locs.size() == 1u, "T9 dropped all 5 invalid fixes, delivered exact 1 valid fix");
            if (cap.locs.size() == 1u) {
                const auto &l = cap.locs[0];
                CHECK(std::fabs(l.latitude - 39.9042) < 1e-9 &&
                          std::fabs(l.longitude - 116.4074) < 1e-9,
                      "T9 valid WGS-84 passed through untouched");
                CHECK((l.fieldFlags & OHOS_LOC_ALTITUDE_VALID) == 0u && l.altitude == 0.0,
                      "T9 NaN altitude sanitized & flag cleared");
                CHECK((l.fieldFlags & OHOS_LOC_SPEED_VALID) == 0u && l.speed == 0.0f,
                      "T9 negative speed sanitized & flag cleared");
            }
        }

        /* TSan stress: concurrent niInit + setAgnssServer + enable/disable */
        OhosGnssNiCallbackIfaces nicb { sizeof(nicb), DummyNiCb };
        std::thread tn([&]() {
            for (int i = 0; i < 40; ++i) {
                ni->init((i & 1) ? &nicb : nullptr);
                (void)agnss->setAgnssServer(1, "supl.bd-caict.com", 17, 7275);
            }
        });
        for (int i = 0; i < 10; ++i) {
            (void)vdev->enableGnss(&cb);
            (void)vdev->disableGnss();
        }
        tn.join();
        if (c2 >= 0) ::close(c2);
        ::close(lfd);
        /* Give detached rx threads time to finish cleanly before dlclose (zero UAF/fd leak) */
        ::usleep(250000);
        {
            std::lock_guard<std::mutex> glk(g_ad_cap_mu);
            g_ad_cap = nullptr;
        }
        ::dlclose(adl);

        std::string alog_txt = ReadText(alog);
        CHECK(alog_txt.find("vdi-build=fix-r3p1-h1-adapter-20261207") != std::string::npos &&
                  alog_txt.find("cmd-sent op=SET_AGNSS_SERVER") != std::string::npos &&
                  alog_txt.find("fix-dropped reason=invalid_coord") != std::string::npos &&
                  alog_txt.find("fix-delivered") != std::string::npos,
              "T9 structured diag log verified");
        CHECK(alog_txt.find("39.9042") == std::string::npos &&
                  alog_txt.find("116.4074") == std::string::npos,
              "T9 ZERO raw coordinate PII leaked in diag log");
    }

    /* =========================================================================
     * T10: GCJ-02 <-> WGS-84 round-trip precision < 1.0 mm across China
     * ===================================================================== */
    {
        struct Pt { const char *name; double lat; double lon; };
        const Pt cn_pts[] = {
            { "Beijing", 39.9042, 116.4074 },
            { "Shanghai", 31.2304, 121.4737 },
            { "Shenzhen", 22.5431, 114.0579 },
            { "Hangzhou", 30.0000, 120.0000 },
            { "Chengdu", 30.5728, 104.0668 },
            { "Urumqi", 43.8256, 87.6168 },
            { "Harbin", 45.8038, 126.5349 },
            { "Lhasa", 29.6525, 91.1721 },
            { "Sanya", 18.2528, 109.5119 },
            { "Singularity_105E_35N", 35.0, 105.0 },
        };
        double max_mm = 0.0;
        for (const auto &pt : cn_pts) {
            double glat = 0.0, glon = 0.0, wlat = 0.0, wlon = 0.0;
            dijun_nlp_wgs84_to_gcj02(pt.lat, pt.lon, &glat, &glon);
            CHECK(HaversineMm(pt.lat, pt.lon, glat, glon) > 10000.0,
                  "China point actually shifts under GCJ-02");
            dijun_nlp_gcj02_to_wgs84(glat, glon, &wlat, &wlon);
            double err_mm = HaversineMm(pt.lat, pt.lon, wlat, wlon);
            if (err_mm > max_mm) max_mm = err_mm;
            CHECK(err_mm < 1.0, pt.name);
        }
        /* Dense grid across China */
        int grid_cnt = 0;
        for (int la = 2; la <= 54; la += 2) {
            for (int lo = 74; lo <= 136; lo += 2) {
                double lat = static_cast<double>(la) + 0.13;
                double lon = static_cast<double>(lo) + 0.27;
                double glat = 0.0, glon = 0.0, wlat = 0.0, wlon = 0.0;
                dijun_nlp_wgs84_to_gcj02(lat, lon, &glat, &glon);
                dijun_nlp_gcj02_to_wgs84(glat, glon, &wlat, &wlon);
                double err_mm = HaversineMm(lat, lon, wlat, wlon);
                if (err_mm > max_mm) max_mm = err_mm;
                ++grid_cnt;
            }
        }
        CHECK(grid_cnt > 800 && max_mm < 1.0,
              "GCJ-02 -> WGS-84 dense China grid max residual < 1.0 mm");
        std::printf("[INFO] GCJ-02->WGS-84 max_residual=%.6f mm (%d grid + 10 cities)\n",
                    max_mm, grid_cnt);

        /* Out-of-China identity */
        const Pt ext_pts[] = {
            { "London", 51.5074, -0.1278 },
            { "NewYork", 40.7128, -74.0060 },
            { "Tokyo", 35.6762, 139.6503 },
            { "Sydney", -33.8688, 151.2093 },
        };
        for (const auto &pt : ext_pts) {
            double wlat = 0.0, wlon = 0.0;
            dijun_nlp_gcj02_to_wgs84(pt.lat, pt.lon, &wlat, &wlon);
            CHECK(wlat == pt.lat && wlon == pt.lon, "out-of-China identity transform");
        }
    }

    /* =========================================================================
     * T13e-g: Adversarial bridge & adapter regression guards (strict inet_pton,
     *         idle pending_replay suspend, simultaneous poll drop, split-frame
     *         wake immunity, adapter accept-then-close backoff, NMEA UB bounds)
     * ===================================================================== */
    {
        /* T13e: Strict inet_pton IPv6/IPv4 validation + NMEA UB bounds + idle pending_replay suspend */
        {
            auto chk_b = [](const char *h) -> int {
                DijunGnssWireAgnssServer s;
                std::memset(&s, 0, sizeof(s));
                s.agnss_type = 1u;
                s.port = 7275;
                std::snprintf(s.host, sizeof(s.host), "%s", h);
                return dijun_gnss_validate_agnss_server(&s, static_cast<uint32_t>(sizeof(s)), nullptr);
            };
            CHECK(chk_b("::1") == 0, "T13e bridge accept ::1");
            CHECK(chk_b("::ffff:192.0.2.1") == 0, "T13e bridge accept IPv4-mapped IPv6");
            CHECK(chk_b(":1:2") == -EINVAL, "T13e bridge reject :1:2");
            CHECK(chk_b("1:2:") == -EINVAL, "T13e bridge reject 1:2:");
            CHECK(chk_b("12345::1") == -EINVAL, "T13e bridge reject 5-hex-digit IPv6");
            CHECK(chk_b("1:2:3:4:5:6:7:8:9") == -EINVAL, "T13e bridge reject 9-group IPv6");
            CHECK(chk_b("999.999.999.999") == -EINVAL, "T13e bridge reject 999.999.999.999");

            /* Idle pending_replay backoff MUST eventually suspend (-1) for #10B deep sleep! */
            CHECK(compute_sidecar_backoff_ms_ex(0, 0, 1) == 100, "T13e idle replay starts fast 100ms");
            CHECK(compute_sidecar_backoff_ms_ex(9, 0, 1) == 30000, "T13e idle replay caps at 30000ms");
            CHECK(compute_sidecar_backoff_ms_ex(10, 0, 1) == -1, "T13e idle replay suspends (-1) for deep sleep");
            CHECK(compute_sidecar_backoff_ms_ex(99, 1, 1) == 5000, "T13e active stream stays at 5000ms");

            /* NMEA parser extreme input must return NaN without UBSan float-cast-overflow */
            CHECK(std::isnan(nmea_degmin_to_deg("1e30", 'N')), "T13e NMEA huge value -> NaN (no UB)");
            CHECK(std::isnan(nmea_degmin_to_deg("3960.5", 'N')), "T13e NMEA mins>=60 -> NaN");
            CHECK(std::isnan(nmea_degmin_to_deg("3954.25", 'X')), "T13e NMEA bad hemi -> NaN");

            /* Sidecar binary GCCI contention guard: skip /dev/wwanD0GCCI0 when use_sidecar=1 */
            CHECK(is_sidecar_binary_cci_dev("/dev/wwanD0GCCI0") == 1 &&
                      is_sidecar_binary_cci_dev("/dev/wwanD0GNSS") == 1 &&
                      is_sidecar_binary_cci_dev("/dev/stpgps") == 0,
                  "T13e binary GCCI device classification");
        }

        /* T13f: Simultaneous Sidecar EOF + client SET_AGNSS_SERVER has NO 500ms recv_exact(-1) stall */
        {
            std::string bd = work + "/t13_simdrop";
            MkdirP(bd);
            std::string bin_sock = bd + "/in.sock";
            std::string bsc_sock = bd + "/sc.sock";
            std::string blog = bd + "/b.log";
            std::string ncfg = bd + "/nlp_off.json";
            CHECK(WriteText(ncfg, "{\"enabled\":false,\"allow_container_assist\":false,\"qepo_enabled\":false}\n"),
                  "T13f write nlp_off");
            int slfd = ListenUnix(bsc_sock);
            CHECK(slfd >= 0, "T13f listen sidecar");
            pid_t bp = ::fork();
            CHECK(bp >= 0, "T13f fork bridge");
            if (bp == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
                ::setenv("DIJUN_GNSS_BRIDGE_LOG", blog.c_str(), 1);
                ::execl(bridge_bin.c_str(), bridge_bin.c_str(),
                        "--socket", bin_sock.c_str(),
                        "--sidecar-sock", bsc_sock.c_str(),
                        "--nlp-config", ncfg.c_str(),
                        "--allow-self-uid", "--max-sessions", "1",
                        static_cast<char *>(nullptr));
                ::_exit(127);
            }
            int cfd = ConnectUnixWait(bin_sock, 2000);
            int sfd = AcceptWait(slfd, 2000);
            CHECK(cfd >= 0 && sfd >= 0, "T13f connected");
            ::usleep(30000);
            ::kill(bp, SIGSTOP);
            ::usleep(20000);
            if (sfd >= 0) ::close(sfd);
            DijunGnssWireAgnssServer srv;
            std::memset(&srv, 0, sizeof(srv));
            srv.agnss_type = 1u;
            srv.port = 7275;
            std::snprintf(srv.host, sizeof(srv.host), "supl.bd-caict.com");
            CHECK(SendWire(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv, sizeof(srv)) == 0 &&
                      SendWire(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv, sizeof(srv)) == 0,
                  "T13f queued 2 frames while sidecar closed");
            ::kill(bp, SIGCONT);
            DijunGnssFrameHdr h1, h2;
            std::vector<uint8_t> p1, p2;
            CHECK(RecvWire(cfd, &h1, &p1, 1000) == 0, "T13f recv ack1");
            auto t1 = std::chrono::steady_clock::now();
            CHECK(RecvWire(cfd, &h2, &p2, 1000) == 0, "T13f recv ack2");
            auto rtt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t1)
                              .count();
            CHECK(rtt_ms < 200, "T13f zero 500ms stall on simultaneous client send + sidecar EOF");
            if (cfd >= 0) ::close(cfd);
            if (slfd >= 0) ::close(slfd);
            ::kill(bp, SIGTERM);
            WaitReap(bp);
            std::string btxt = ReadText(blog);
            CHECK(btxt.find("cached_on_send_err") != std::string::npos &&
                      btxt.find("reason=hdr_or_eof") == std::string::npos,
                  "T13f no spurious double drop_sidecar_conn after sc_fd closed");
        }

        /* T13g: vendor_gnss_adapter split-frame wake immunity, strict inet_pton & accept-close backoff */
        {
            std::string ad = work + "/t13_ad";
            MkdirP(ad);
            std::string asock = ad + "/ad.sock";
            char cwd_b[512] = { 0 };
            std::string alog = (::getcwd(cwd_b, sizeof(cwd_b)) != nullptr && ad[0] != '/')
                                   ? (std::string(cwd_b) + "/" + ad + "/ad.log")
                                   : (ad + "/ad.log");
            ::setenv("DIJUN_GNSS_SOCKET", asock.c_str(), 1);
            ::setenv("DIJUN_GNSS_ADAPTER_LOG", alog.c_str(), 1);

            int lfd = ListenUnix(asock);
            CHECK(lfd >= 0, "T13g listen");
            void *adl = ::dlopen(adapter_so.c_str(), RTLD_NOW | RTLD_LOCAL);
            CHECK(adl != nullptr, "T13g dlopen adapter");
            auto *vi = reinterpret_cast<const OhosGnssVendorInterface *>(::dlsym(adl, "GnssVendorInterface"));
            const OhosGnssVendorDevice *vdev = vi ? vi->getGnssInterface() : nullptr;
            const auto *agnss = vdev ? reinterpret_cast<const OhosAgnssModuleInterface *>(
                                           vdev->getGnssModuleIface(OHOS_GNSS_MOD_AGNSS))
                                     : nullptr;
            CHECK(vdev && agnss, "T13g resolved interfaces");
            CHECK(agnss->setAgnssServer(1, ":1:2", 4, 7275) == -EINVAL &&
                      agnss->setAgnssServer(1, "1:2:", 4, 7275) == -EINVAL &&
                      agnss->setAgnssServer(1, "12345::1", 8, 7275) == -EINVAL &&
                      agnss->setAgnssServer(1, "999.999.999.999", 15, 7275) == -EINVAL,
                  "T13g adapter inet_pton rejects malformed IPv6/IPv4");

            AdapterCapture cap;
            {
                std::lock_guard<std::mutex> glk(g_ad_cap_mu);
                g_ad_cap = &cap;
            }
            OhosGnssCallbackStruct cb;
            std::memset(&cb, 0, sizeof(cb));
            cb.size = sizeof(cb);
            cb.locationUpdate = OnAdLoc;
            cb.gnssWorkingStatusUpdate = OnAdStatus;
            cb.gnssCapabilitiesUpdate = OnAdCaps;
            CHECK(vdev->enableGnss(&cb) == 0, "T13g enableGnss");

            int c1 = AcceptWait(lfd, 2000);
            CHECK(c1 >= 0, "T13g accepted split-frame conn");
            DijunGnssFrameHdr eh;
            std::vector<uint8_t> eb;
            CHECK(RecvWire(c1, &eh, &eb, 1000) == 0, "T13g drain ENABLE");
            /* Send header only, trigger wake_pipe via startGnss(), then send payload */
            DijunGnssFrameHdr sh { DIJUN_GNSS_WIRE_MAGIC, DIJUN_GNSS_WIRE_VERSION,
                                   DIJUN_GNSS_EVT_STATUS, sizeof(DijunGnssWireStatus), 0u };
            ssize_t sw1 = ::send(c1, &sh, sizeof(sh), MSG_NOSIGNAL);
            ::usleep(15000);
            (void)vdev->startGnss(1);
            ::usleep(15000);
            DijunGnssWireStatus ws { OHOS_GNSS_STATUS_SESSION_BEGIN, 0u };
            ssize_t sw2 = ::send(c1, &ws, sizeof(ws), MSG_NOSIGNAL);
            CHECK(sw1 == static_cast<ssize_t>(sizeof(sh)) && sw2 == static_cast<ssize_t>(sizeof(ws)),
                  "T13g split frame sent without SIGPIPE/disconnect");
            /* Verify START command arrives on the SAME connection c1 (no teardown!) */
            CHECK(RecvWire(c1, &eh, &eb, 1000) == 0 && eh.msg_type == DIJUN_GNSS_CMD_START,
                  "T13g START arrived on same healthy connection after split-frame wake");
            ::close(c1);

            /* Accept-then-close storm test: must backoff (no tight 200/ms CPU spin!) */
            int storm_accepts = 0;
            auto st0 = std::chrono::steady_clock::now();
            while (std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - st0)
                       .count() < 260) {
                int sc = AcceptWait(lfd, 40);
                if (sc >= 0) {
                    ::close(sc);
                    storm_accepts++;
                }
            }
            CHECK(storm_accepts >= 1 && storm_accepts <= 4,
                  "T13g adapter accept-then-close bounded by exponential backoff (no spin)");

            CHECK(vdev->disableGnss() == 0, "T13g disableGnss");
            ::close(lfd);
            ::usleep(150000);
            {
                std::lock_guard<std::mutex> glk(g_ad_cap_mu);
                g_ad_cap = nullptr;
            }
            ::dlclose(adl);
            std::string atxt = ReadText(alog);
            CHECK(atxt.find("reason=recv_payload rc=2") == std::string::npos,
                  "T13g ZERO spurious recv_payload rc=2 disconnect");
        }
    }

    /* =========================================================================
     * T12: Strict fd_delta == 0 & zero zombies check
     * ===================================================================== */
    const int end_fds = CountOpenFds();
    CHECK(end_fds == init_fds, "strict fd_delta == 0");
    std::printf("MOD07_W1_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
                g_pass, g_fail, init_fds, end_fds, end_fds - init_fds);
    return (g_fail == 0) ? 0 : 1;
}
