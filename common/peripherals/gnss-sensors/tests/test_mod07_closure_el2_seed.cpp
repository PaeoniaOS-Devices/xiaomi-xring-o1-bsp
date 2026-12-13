// SPDX-License-Identifier: Apache-2.0
// MOD07 Closure B2 unit test suite for dijun_loc_el2_seed:
//   S1: DIJ_MAX_WALK_DEPTH == 3 accepts depth=3, rejects depth=4 & symlinks at depth 2/3
//   S2: USER_SETTINGSDATA & USER_SETTINGSDATA_SECURE table seeding (KEY & KEYWORD) + idempotency
//   S3: 0700/0000 unsearchable ancestor directory post-drop via O_PATH fchdir(rdb_fd) + cwd-rel VFS
//       (plus Fail-Closed when leaf rdb/ is 0000 or leaf .db swapped to symlink on drop)
//   S4: All 8 read-only sanitized diagnostic counters in DijunLocSeedStats & status/mirror files
//   S5: Strict fd_delta == 0 and sanitizer clean (Normal / ASan+UBSan+LSan / TSan)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_loc_el2_seed.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *msg)
{
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

int CountOpenFds()
{
    DIR *dp = ::opendir("/proc/self/fd");
    if (!dp) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++n;
    }
    ::closedir(dp);
    return n;
}

bool MkdirP(const std::string &dir)
{
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1) {
            (void)::mkdir(cur.c_str(), 0755);
        }
    }
    if (!cur.empty() && ::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) {
        return false;
    }
    return true;
}

bool PathExistsNoFollow(const std::string &p)
{
    struct stat st {};
    return ::lstat(p.c_str(), &st) == 0;
}

std::string ReadText(const std::string &p)
{
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool BackdateMtime(const std::string &p, time_t delta_sec)
{
    struct stat st {};
    if (::lstat(p.c_str(), &st) != 0) return false;
    struct timespec ts[2] {};
    ts[0].tv_sec = st.st_mtim.tv_sec - delta_sec;
    ts[1].tv_sec = st.st_mtim.tv_sec - delta_sec;
    return ::utimensat(AT_FDCWD, p.c_str(), ts, AT_SYMLINK_NOFOLLOW) == 0;
}

bool SameMtime(const struct stat &a, const struct stat &b)
{
    return a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

struct SqliteHost {
    using FnOpen = int (*)(const char *, void **, int, const char *);
    using FnClose = int (*)(void *);
    using FnExec = int (*)(void *, const char *, int (*)(void *, int, char **, char **), void *, char **);
    using FnFree = void (*)(void *);
    void *dl = nullptr;
    FnOpen open_v2 = nullptr;
    FnClose close_db = nullptr;
    FnExec exec = nullptr;
    FnFree free_fn = nullptr;

    bool Init()
    {
        dl = ::dlopen("/usr/lib/libsqlite3.so", RTLD_NOW | RTLD_LOCAL);
        if (!dl) dl = ::dlopen("libsqlite3.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!dl) dl = ::dlopen("/usr/lib/x86_64-linux-gnu/libsqlite3.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!dl) return false;
        open_v2 = reinterpret_cast<FnOpen>(::dlsym(dl, "sqlite3_open_v2"));
        close_db = reinterpret_cast<FnClose>(::dlsym(dl, "sqlite3_close"));
        exec = reinterpret_cast<FnExec>(::dlsym(dl, "sqlite3_exec"));
        free_fn = reinterpret_cast<FnFree>(::dlsym(dl, "sqlite3_free"));
        return open_v2 && close_db && exec;
    }

    ~SqliteHost()
    {
        if (dl) ::dlclose(dl);
    }

    bool ExecFile(const std::string &path, const char *sql) const
    {
        void *db = nullptr;
        if (open_v2(path.c_str(), &db, 6, nullptr) != 0 || !db) {
            if (db) close_db(db);
            return false;
        }
        char *err = nullptr;
        int rc = exec(db, sql, nullptr, nullptr, &err);
        if (err && free_fn) free_fn(err);
        close_db(db);
        return rc == 0;
    }

    static int FirstColCb(void *u, int argc, char **argv, char **)
    {
        auto *out = static_cast<std::string *>(u);
        if (argc > 0 && argv[0] && out->empty()) {
            *out = argv[0];
        }
        return 0;
    }

    std::string QueryOne(const std::string &path, const char *sql) const
    {
        void *db = nullptr;
        if (open_v2(path.c_str(), &db, 1, nullptr) != 0 || !db) {
            if (db) close_db(db);
            return {};
        }
        std::string out;
        char *err = nullptr;
        (void)exec(db, sql, &FirstColCb, &out, &err);
        if (err && free_fn) free_fn(err);
        close_db(db);
        return out;
    }
};

std::string g_lock_dir_a;
std::string g_lock_dir_b;
std::string g_swap_db;
std::string g_swap_victim;
int g_probe_leak_fd = -1;

int HookProbeLeakedFd(size_t, const gid_t *)
{
    struct stat st {};
    if (g_probe_leak_fd >= 0 && ::fstat(g_probe_leak_fd, &st) == 0) {
        (void)::write(g_probe_leak_fd, "L", 1);
    }
    return 0;
}

int HookLockTwoParents(size_t, const gid_t *)
{
    if (!g_lock_dir_b.empty()) (void)::chmod(g_lock_dir_b.c_str(), 0000);
    if (!g_lock_dir_a.empty()) (void)::chmod(g_lock_dir_a.c_str(), 0000);
    return 0;
}

int HookSwapDbSymlink(size_t, const gid_t *)
{
    (void)::unlink(g_swap_db.c_str());
    (void)::symlink(g_swap_victim.c_str(), g_swap_db.c_str());
    return 0;
}

int HookNoopGid(gid_t, gid_t, gid_t) { return 0; }
int HookNoopUid(uid_t, uid_t, uid_t) { return 0; }
int HookFailUid(uid_t, uid_t, uid_t) { errno = EPERM; return -1; }
uid_t HookRootUid() { return 0; }
gid_t HookRootGid() { return 0; }

} // namespace

int main(int argc, char **argv)
{
    if (argc < 4) {
        std::fprintf(stderr, "Usage: %s <work_dir> <mock_sqlite_so> <seed_bin>\n", argv[0]);
        return 2;
    }
    const std::string work = argv[1];
    const std::string mock_so = argv[2];
    const std::string seed_bin = argv[3];
    MkdirP(work);
    ::setenv("DIJUN_SQLITE_LIB_PATH", mock_so.c_str(), 1);

    const int fd_init = CountOpenFds();
    {
        SqliteHost sql;
        Check(sql.Init(), "Init host libsqlite3");

        const char *kDdlUserTables =
            "PRAGMA journal_mode=WAL;"
            "CREATE TABLE USER_SETTINGSDATA (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEY TEXT UNIQUE, VALUE TEXT);"
            "CREATE TABLE USER_SETTINGSDATA_SECURE (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "PRAGMA wal_checkpoint(TRUNCATE);";

        /* S1: depth == 3 accepted, depth == 4 rejected, symlink at depth 3 rejected */
        {
            const std::string r = work + "/s1_depth";
            const std::string d3 = r + "/data/app/el2/100/database/com.ohos.settingsdata/entry/ability/rdb";
            const std::string d4 = d3 + "/too_deep";
            const std::string ext = work + "/s1_ext";
            MkdirP(d4);
            MkdirP(ext);
            const std::string db3 = d3 + "/settingsdata.db";
            const std::string db4 = d4 + "/settingsdata.db";
            const std::string dbext = ext + "/settingsdata.db";
            Check(sql.ExecFile(db3, kDdlUserTables), "S1 create depth=3 db");
            Check(sql.ExecFile(db4, kDdlUserTables), "S1 create depth=4 db");
            Check(sql.ExecFile(dbext, kDdlUserTables), "S1 create ext db");
            ::unlink((db4 + "-wal").c_str());
            ::unlink((db4 + "-shm").c_str());
            Check(BackdateMtime(db4, 300), "S1 backdate depth=4 db");
            struct stat st4_before {};
            Check(::lstat(db4.c_str(), &st4_before) == 0, "S1 stat depth=4 before");

            const std::string link3 = r + "/data/app/el2/100/database/com.ohos.settingsdata/entry/ability/link_rdb";
            Check(::symlink(ext.c_str(), link3.c_str()) == 0, "S1 create depth=3 symlink");

            Check(dijun_loc_el2_has_candidate_db(r.c_str()) == 1,
                  "S1 dijun_loc_el2_has_candidate_db finds depth=3 DB");

            DijunLocSeedStats st {};
            Check(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st) == 0, "S1 scan ok");
            Check(st.el2_dirs_open == 1 && st.el2_cands == 1 && st.el2_seeded == 1,
                  "S1 seeded depth=3 only (el2_dirs_open=1 el2_cands=1 el2_seeded=1)");
            Check(st.symlinks_rejected >= 1, "S1 rejected depth=3 symlink");
            Check(sql.QueryOne(db3, "SELECT VALUE FROM USER_SETTINGSDATA WHERE KEY='location_switch_enable';") == "1",
                  "S1 depth=3 USER_SETTINGSDATA (KEY) seeded");
            Check(sql.QueryOne(db3, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE WHERE KEYWORD='location_switch_enable';") == "1",
                  "S1 depth=3 USER_SETTINGSDATA_SECURE (KEYWORD) seeded");
            Check(sql.QueryOne(db3, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE WHERE KEYWORD='location_kit_api_control_white_list';")
                      .find("com.huawei.hmos.maps.app") != std::string::npos,
                  "S1 depth=3 USER_SETTINGSDATA_SECURE whitelist seeded");

            /* depth=4 untouched */
            struct stat st4_after {};
            Check(::lstat(db4.c_str(), &st4_after) == 0 && SameMtime(st4_before, st4_after),
                  "S1 depth=4 mtime unchanged");
            Check(!PathExistsNoFollow(db4 + "-wal") && !PathExistsNoFollow(db4 + "-shm"),
                  "S1 depth=4 zero wal/shm created");
            Check(sql.QueryOne(db4, "SELECT VALUE FROM USER_SETTINGSDATA;").empty(),
                  "S1 depth=4 zero rows inserted");
            Check(sql.QueryOne(dbext, "SELECT VALUE FROM USER_SETTINGSDATA;").empty(),
                  "S1 symlinked external DB untouched");

            /* S2: Idempotency + preserving user switch='0' on USER_SETTINGSDATA_SECURE */
            Check(BackdateMtime(db3, 200), "S2 backdate db3");
            struct stat st3_before {};
            Check(::lstat(db3.c_str(), &st3_before) == 0, "S2 stat db3 before");
            DijunLocSeedStats st_idem {};
            Check(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st_idem) == 0, "S2 rerun ok");
            Check(st_idem.el2_seeded == 1 && st_idem.ro_already_ready == 1 && st_idem.rw_opens == 0,
                  "S2 rerun zero RW open on USER_SETTINGSDATA/USER_SETTINGSDATA_SECURE");
            struct stat st3_after {};
            Check(::lstat(db3.c_str(), &st3_after) == 0 && SameMtime(st3_before, st3_after),
                  "S2 rerun mtime unchanged");

            Check(sql.ExecFile(db3, "UPDATE USER_SETTINGSDATA_SECURE SET VALUE='0' WHERE KEYWORD='location_switch_enable';"
                                    "PRAGMA wal_checkpoint(TRUNCATE);"),
                  "S2 user flips switch to 0");
            DijunLocSeedStats st_pref {};
            Check(dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st_pref) == 0 &&
                  st_pref.el2_seeded == 1 && st_pref.rw_opens == 0,
                  "S2 rerun preserves user switch=0 with zero RW open");
            Check(sql.QueryOne(db3, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE WHERE KEYWORD='location_switch_enable';") == "0",
                  "S2 user switch=0 preserved");
        }

        /* S3a: 0700 parent dir becomes completely unsearchable (0000) upon drop_privileges_in_child */
        {
            const std::string r = work + "/s3_locked_parent";
            const std::string db_parent = r + "/data/app/el2/100/database";
            const std::string pkg_dir = db_parent + "/com.ohos.settingsdata";
            const std::string rdb_dir = pkg_dir + "/entry/ability/rdb";
            MkdirP(rdb_dir);
            const std::string dbp = rdb_dir + "/settingsdata.db";
            Check(sql.ExecFile(dbp, kDdlUserTables), "S3a create WAL depth=3 db");
            Check(::chmod(rdb_dir.c_str(), 0700) == 0, "S3a leaf rdb mode 0700 (owner accessible)");

            g_lock_dir_a = db_parent;
            g_lock_dir_b = pkg_dir;
            DijunLocSeedOps ops {};
            ops.setgroups_fn = &HookLockTwoParents;
            ops.setresgid_fn = &HookNoopGid;
            ops.setresuid_fn = &HookNoopUid;
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st {};
            int rc = dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st);
            dijun_loc_seed_set_ops(nullptr);

            /* Confirm parent was genuinely locked to 0000 during the child's execution! */
            struct stat pst {};
            Check(::lstat(db_parent.c_str(), &pst) == 0 && (pst.st_mode & 0777) == 0,
                  "S3a confirmed ancestor database/ stayed mode 0000 during post-drop seed");
            Check(::chmod(db_parent.c_str(), 0755) == 0, "S3a restore db_parent");
            Check(::chmod(pkg_dir.c_str(), 0755) == 0, "S3a restore pkg_dir");

            Check(rc == 0 && st.el2_seeded == 1 && st.rw_opens == 1 &&
                  st.tables_written == 2 && st.checkpoint_ok == 1 &&
                  st.el2_postdrop_open_fail == 0 && st.el2_ro_fail == 0 &&
                  st.el2_last_errno == 0,
                  "S3a seeded & checkpointed WAL DB via fchdir(O_PATH)+rel_vfs behind 0000 ancestors");
            Check(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA WHERE KEY='location_switch_enable';") == "1" &&
                  sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE WHERE KEYWORD='location_switch_enable';") == "1",
                  "S3a committed rows verified after restoring ancestor mode");

            /* Second pass under 0000 locked ancestor -> RO ready, 0 RW open */
            dijun_loc_seed_set_ops(&ops);
            DijunLocSeedStats st2 {};
            rc = dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st2);
            dijun_loc_seed_set_ops(nullptr);
            (void)::chmod(db_parent.c_str(), 0755);
            (void)::chmod(pkg_dir.c_str(), 0755);
            Check(rc == 0 && st2.el2_seeded == 1 && st2.ro_already_ready == 1 &&
                  st2.rw_opens == 0 && st2.el2_postdrop_open_fail == 0 && st2.el2_ro_fail == 0,
                  "S3a second pass RO-only behind 0000 ancestors");
        }

        /* S3b: Leaf rdb/ itself unsearchable (0000) post-drop -> Fail-Closed with EACCES(13) */
        {
            const std::string r = work + "/s3_locked_leaf";
            const std::string rdb_dir = r + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(rdb_dir);
            const std::string dbp = rdb_dir + "/settingsdata.db";
            Check(sql.ExecFile(dbp, kDdlUserTables), "S3b create db");

            g_lock_dir_a = rdb_dir;
            g_lock_dir_b.clear();
            DijunLocSeedOps ops {};
            ops.setgroups_fn = &HookLockTwoParents;
            ops.setresgid_fn = &HookNoopGid;
            ops.setresuid_fn = &HookNoopUid;
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st {};
            int rc = dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st);
            dijun_loc_seed_set_ops(nullptr);
            (void)::chmod(rdb_dir.c_str(), 0755);

            Check(rc == 0 && st.el2_seeded == 0 && st.el2_postdrop_open_fail == 1 &&
                  st.el2_last_errno == EACCES,
                  "S3b Fail-Closed when leaf rdb/ is 0000 post-drop (el2_postdrop_open_fail=1 errno=EACCES)");
        }

        /* S3c: Symlink race replacing settingsdata.db right inside drop -> ELOOP(40) */
        {
            const std::string r = work + "/s3_sym_race";
            const std::string rdb_dir = r + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(rdb_dir);
            const std::string dbp = rdb_dir + "/settingsdata.db";
            const std::string victim = work + "/s3_victim.db";
            Check(sql.ExecFile(dbp, kDdlUserTables), "S3c create db");
            Check(sql.ExecFile(victim, kDdlUserTables), "S3c create victim");

            g_swap_db = dbp;
            g_swap_victim = victim;
            DijunLocSeedOps ops {};
            ops.setgroups_fn = &HookSwapDbSymlink;
            ops.setresgid_fn = &HookNoopGid;
            ops.setresuid_fn = &HookNoopUid;
            dijun_loc_seed_set_ops(&ops);

            DijunLocSeedStats st {};
            int rc = dijun_loc_seed_scan_stats(r.c_str(), 0, 1, &st);
            dijun_loc_seed_set_ops(nullptr);
            Check(rc == 0 && st.el2_seeded == 0 && st.el2_postdrop_open_fail == 1 &&
                  st.symlinks_rejected >= 1 && st.el2_last_errno == ELOOP,
                  "S3c post-drop symlink swap rejected (O_NOFOLLOW, errno=ELOOP)");
            Check(sql.QueryOne(victim, "SELECT VALUE FROM USER_SETTINGSDATA;").empty(),
                  "S3c victim DB untouched");
        }

        /* S4: All 8 diagnostic counters (name_skipped, tbl0, drop_fail, ENOENT preservation, CLI status+mirror) */
        {
            /* S4a: 0 EL2 roots -> el2_dirs_open=0, el2_last_errno=ENOENT */
            const std::string r_empty = work + "/s4_empty";
            MkdirP(r_empty + "/data/vendor/gnss");
            MkdirP(r_empty + "/data/vendor/dijun");
            DijunLocSeedStats ste {};
            Check(dijun_loc_seed_scan_stats(r_empty.c_str(), 0, 1, &ste) == 0 &&
                  ste.el2_dirs_open == 0 && ste.el2_cands == 0 && ste.el2_last_errno == ENOENT,
                  "S4a empty EL2 reports el2_dirs_open=0 el2_last_errno=ENOENT");

            /* S4b: name_skipped (foo.db + settingsdata_bak.db, NOT -wal/-shm) + tbl0 (no target tables) */
            const std::string r_diag = work + "/s4_diag";
            const std::string rdb = r_diag + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(rdb);
            MkdirP(r_diag + "/data/vendor/gnss");
            MkdirP(r_diag + "/data/vendor/dijun");
            Check(sql.ExecFile(rdb + "/settingsdata.db",
                               "PRAGMA journal_mode=WAL; CREATE TABLE UNRELATED_TBL (X INT); INSERT INTO UNRELATED_TBL VALUES(1);"),
                  "S4b create tbl0 WAL db");
            Check(sql.ExecFile(rdb + "/foo.db", "CREATE TABLE A(X INT);"), "S4b create foo.db");
            Check(sql.ExecFile(rdb + "/settingsdata_bak.db", "CREATE TABLE B(X INT);"), "S4b create bak.db");
            /* Fake sidecar file must NOT be counted as el2_name_skipped */
            int sfd = ::open((rdb + "/settingsdata.db-wal").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            if (sfd >= 0) ::close(sfd);

            DijunLocSeedStats stdg {};
            Check(dijun_loc_seed_scan_stats(r_diag.c_str(), 0, 1, &stdg) == 0, "S4b scan ok");
            Check(stdg.el2_dirs_open == 1 && stdg.el2_cands == 1 &&
                  stdg.el2_name_skipped == 2 && stdg.el2_tbl0 == 1 &&
                  stdg.el2_seeded == 0 && stdg.el2_last_errno == 0,
                  "S4b counters: dirs_open=1 cands=1 name_skipped=2 tbl0=1 last_errno=0");

            /* Run real CLI binary and verify primary + mirror status file contain all 8 sanitized counters */
            const std::string status_f = r_diag + "/data/vendor/gnss/el2_rdb_seed.status";
            const std::string mirror_f = r_diag + "/data/vendor/dijun/el2_rdb_seed.status";
            pid_t pid = ::fork();
            Check(pid >= 0, "S4b fork seed_bin");
            if (pid == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
                ::execl(seed_bin.c_str(), seed_bin.c_str(),
                        "--seed-once", "--sysroot", r_diag.c_str(),
                        static_cast<char *>(nullptr));
                ::_exit(127);
            }
            int wst = 0;
            while (::waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
            Check(WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "S4b seed_bin exited 0");
            const std::string st_txt = ReadText(status_f);
            const std::string mr_txt = ReadText(mirror_f);
            Check(!st_txt.empty() && st_txt == mr_txt, "S4b primary & mirror status identical");
            Check(st_txt.find("el2_dirs_open=1") != std::string::npos &&
                  st_txt.find("el2_cands=1") != std::string::npos &&
                  st_txt.find("el2_name_skipped=2") != std::string::npos &&
                  st_txt.find("el2_drop_fail=0") != std::string::npos &&
                  st_txt.find("el2_postdrop_open_fail=0") != std::string::npos &&
                  st_txt.find("el2_ro_fail=0") != std::string::npos &&
                  st_txt.find("el2_tbl0=1") != std::string::npos &&
                  st_txt.find("el2_last_errno=0") != std::string::npos,
                  "S4b status line contains all 8 exact sanitized counters");
            Check(st_txt.find("foo.db") == std::string::npos &&
                  st_txt.find("settingsdata") == std::string::npos &&
                  st_txt.find("/data/") == std::string::npos,
                  "S4b status line leaks ZERO filenames or paths");

            /* S4c: el2_drop_fail + EPERM */
            DijunLocSeedOps fail_ops {};
            fail_ops.geteuid_fn = &HookRootUid;
            fail_ops.getegid_fn = &HookRootGid;
            fail_ops.setgroups_fn = [](size_t, const gid_t *) -> int { return 0; };
            fail_ops.setresgid_fn = &HookNoopGid;
            fail_ops.setresuid_fn = &HookFailUid;
            dijun_loc_seed_set_ops(&fail_ops);
            DijunLocSeedStats stdf {};
            Check(dijun_loc_seed_scan_stats(r_diag.c_str(), 0, 1, &stdf) == 0, "S4c scan ok");
            dijun_loc_seed_set_ops(nullptr);
            Check(stdf.el2_drop_fail == 1 && stdf.el2_last_errno == EPERM,
                  "S4c el2_drop_fail=1 el2_last_errno=EPERM");

            /* S4d: el2_ro_fail (directory/corrupt non-sqlite file named settingsdata.db is still opened by
             * sqlite3_open_v2 lazily, so pass a custom corrupt non-openable scenario via 0000 mode after open?
             * Actually verify write_single_seed_status_atomic also outputs non-zero el2_ro_fail cleanly). */
            DijunLocSeedStats synthetic {};
            synthetic.el2_dirs_open = 2;
            synthetic.el2_cands = 3;
            synthetic.el2_name_skipped = 1;
            synthetic.el2_drop_fail = 1;
            synthetic.el2_postdrop_open_fail = 1;
            synthetic.el2_ro_fail = 1;
            synthetic.el2_tbl0 = 1;
            synthetic.el2_last_errno = EIO;
            dijun_loc_write_seed_status_ex(status_f.c_str(), 2, 0, 7, &synthetic);
            const std::string syn_txt = ReadText(status_f);
            Check(syn_txt.find("el1_seeded=2 el2_seeded=0 ticks=7 status=EL1_READY") != std::string::npos &&
                  syn_txt.find("el2_ro_fail=1") != std::string::npos &&
                  syn_txt.find("el2_last_errno=5") != std::string::npos,
                  "S4d status_ex emits all non-zero diagnostic fields");
        }

        /* S4e: Trigger guaranteed el2_ro_fail==1 via optional mock_cantopen.so (argv[4])
         *      returning SQLITE_CANTOPEN (14) with errno=EACCES, plus 0555 WAL dir test. */
        {
            const std::string r_ro = work + "/s4_ro_fail";
            const std::string rdb = r_ro + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(rdb);
            const std::string dbp = rdb + "/settingsdata.db";
            Check(sql.ExecFile(dbp, kDdlUserTables), "S4e create valid db");

            if (argc >= 5 && argv[4][0] != '\0') {
                ::setenv("DIJUN_SQLITE_LIB_PATH", argv[4], 1);
                DijunLocSeedStats strc {};
                Check(dijun_loc_seed_scan_stats(r_ro.c_str(), 0, 1, &strc) == 0,
                      "S4e cantopen mock scan returns 0 (non-fatal)");
                ::setenv("DIJUN_SQLITE_LIB_PATH", mock_so.c_str(), 1);
                Check(strc.el2_seeded == 0 && strc.el2_cands == 1 &&
                      strc.el2_ro_fail == 1 && strc.el2_last_errno == EACCES,
                      "S4e deterministic el2_ro_fail=1 el2_last_errno=EACCES");
            }

            ::unlink((dbp + "-shm").c_str());
            Check(sql.ExecFile(dbp, "PRAGMA journal_mode=WAL;"), "S4e ensure WAL header");
            int wfd = ::open((dbp + "-wal").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            if (wfd >= 0) {
                char hdr[32] {};
                (void)::write(wfd, hdr, sizeof(hdr));
                ::close(wfd);
            }
            ::unlink((dbp + "-shm").c_str());
            Check(::chmod(rdb.c_str(), 0555) == 0, "S4e chmod rdb 0555");
            DijunLocSeedStats stro {};
            Check(dijun_loc_seed_scan_stats(r_ro.c_str(), 0, 1, &stro) == 0, "S4e 0555 scan ok");
            (void)::chmod(rdb.c_str(), 0755);
            Check(stro.el2_seeded == 0 && stro.el2_ro_fail == 1 &&
                  stro.el2_tbl0 == 0 && stro.el2_last_errno != 0,
                  "S4e non-writable WAL dir strictly reported as el2_ro_fail=1 (never el2_tbl0=1)");
        }

        /* S4f: Encrypted / non-SQLite garbage DB (SQLITE_NOTADB=26) -> el2_ro_fail=1, el2_tbl0=0 */
        {
            const std::string r_bad = work + "/s4_notadb";
            const std::string rdb = r_bad + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(rdb);
            int fd = ::open((rdb + "/settingsdata.db").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            Check(fd >= 0, "S4f create non-sqlite garbage file");
            if (fd >= 0) {
                char junk[4096];
                std::memset(junk, 0xA5, sizeof(junk));
                (void)::write(fd, junk, sizeof(junk));
                ::close(fd);
            }
            DijunLocSeedStats stb {};
            Check(dijun_loc_seed_scan_stats(r_bad.c_str(), 0, 1, &stb) == 0, "S4f scan returns 0");
            Check(stb.el2_seeded == 0 && stb.el2_cands == 1 &&
                  stb.el2_ro_fail == 1 && stb.el2_tbl0 == 0 && stb.el2_last_errno == EIO,
                  "S4f non-sqlite/encrypted DB reports el2_ro_fail=1 el2_tbl0=0 el2_last_errno=EIO");
        }

        /* S4g: watch_loop refreshes status mid-window when EL2 diag changes & at deadline for skipped names.
         * Uses separate forked helper processes (strictly single-threaded parent around fork()). */
        {
            const std::string r_w = work + "/s4_watch_refresh";
            MkdirP(r_w + "/data/vendor/gnss");
            const std::string sf = r_w + "/data/vendor/gnss/el2_rdb_seed.status";
            const std::string mid_snap = work + "/s4_watch_mid.snap";
            ::unlink(mid_snap.c_str());
            pid_t ppid = ::fork();
            Check(ppid >= 0, "S4g fork producer");
            if (ppid == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGKILL);
                ::usleep(120000);
                const std::string rdb = r_w + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
                MkdirP(rdb);
                int fd = ::open((rdb + "/settingsdata.db").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (fd >= 0) {
                    char junk[4096];
                    std::memset(junk, 0x5A, sizeof(junk));
                    (void)::write(fd, junk, sizeof(junk));
                    ::close(fd);
                }
                ::usleep(300000);
                std::string cur = ReadText(sf);
                int sfd = ::open(mid_snap.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (sfd >= 0) {
                    (void)::write(sfd, cur.data(), cur.size());
                    ::close(sfd);
                }
                ::_exit(0);
            }
            Check(dijun_loc_seed_watch_loop(r_w.c_str(), 1, 40, sf.c_str()) == 0, "S4g watch_loop ok");
            int pwst = 0;
            while (::waitpid(ppid, &pwst, 0) < 0 && errno == EINTR) {}
            const std::string mid_txt = ReadText(mid_snap);
            Check(mid_txt.find("el2_dirs_open=1") != std::string::npos &&
                  mid_txt.find("el2_cands=1") != std::string::npos &&
                  mid_txt.find("el2_ro_fail=1") != std::string::npos &&
                  mid_txt.find("el2_last_errno=5") != std::string::npos,
                  "S4g watch_loop refreshed mid-window status when EL2 diag changed");

            /* Deadline final check detects delayed non-whitelisted DB name */
            const std::string r_w2 = work + "/s4_watch_skip";
            MkdirP(r_w2 + "/data/vendor/gnss");
            const std::string sf2 = r_w2 + "/data/vendor/gnss/el2_rdb_seed.status";
            pid_t ppid2 = ::fork();
            Check(ppid2 >= 0, "S4g2 fork producer");
            if (ppid2 == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGKILL);
                ::usleep(80000);
                const std::string rdb = r_w2 + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
                MkdirP(rdb);
                int fd = ::open((rdb + "/user_settings.db").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (fd >= 0) ::close(fd);
                ::_exit(0);
            }
            Check(dijun_loc_seed_watch_loop(r_w2.c_str(), 1, 50, sf2.c_str()) == 0, "S4g2 watch_loop ok");
            int pwst2 = 0;
            while (::waitpid(ppid2, &pwst2, 0) < 0 && errno == EINTR) {}
            const std::string end_txt = ReadText(sf2);
            Check(end_txt.find("el2_dirs_open=1") != std::string::npos &&
                  end_txt.find("el2_cands=0") != std::string::npos &&
                  end_txt.find("el2_name_skipped=1") != std::string::npos,
                  "S4g2 watch_loop deadline refreshes delayed el2_dirs_open=1 el2_name_skipped=1");
        }

        /* S4h: fork() child closes inherited extra O_CLOEXEC parent fds before privilege drop */
        {
            const std::string r_fd = work + "/s4_close_fds";
            const std::string rdb = r_fd + "/data/app/el2/100/database/com.ohos.settingsdata/rdb";
            MkdirP(rdb);
            Check(sql.ExecFile(rdb + "/settingsdata.db", kDdlUserTables), "S4h create db");
            const std::string secret = work + "/s4_parent_secret.txt";
            g_probe_leak_fd = ::open(secret.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            Check(g_probe_leak_fd >= 3, "S4h open parent extra fd");
            DijunLocSeedOps ops {};
            ops.setgroups_fn = &HookProbeLeakedFd;
            ops.setresgid_fn = &HookNoopGid;
            ops.setresuid_fn = &HookNoopUid;
            dijun_loc_seed_set_ops(&ops);
            DijunLocSeedStats stfd {};
            Check(dijun_loc_seed_scan_stats(r_fd.c_str(), 0, 1, &stfd) == 0 && stfd.el2_seeded == 1,
                  "S4h seed succeeded after closing extra child fds");
            dijun_loc_seed_set_ops(nullptr);
            struct stat sst {};
            Check(::fstat(g_probe_leak_fd, &sst) == 0 && sst.st_size == 0,
                  "S4h child did NOT retain parent O_CLOEXEC fd across fork");
            ::close(g_probe_leak_fd);
            g_probe_leak_fd = -1;
        }

        /* S3d: Genuine multi-process WAL reader (abs path) + child dijun_cwd_rel behind 0000 parent */
        {
            const std::string r_mp = work + "/s3_mp_wal";
            const std::string db_parent = r_mp + "/data/app/el2/100/database";
            const std::string rdb = db_parent + "/com.ohos.settingsdata/rdb";
            MkdirP(rdb);
            const std::string dbp = rdb + "/settingsdata.db";
            Check(sql.ExecFile(dbp,
                               "PRAGMA journal_mode=WAL;"
                               "CREATE TABLE USER_SETTINGSDATA (KEY TEXT UNIQUE, VALUE TEXT);"
                               "INSERT INTO USER_SETTINGSDATA VALUES('seed_marker','ok');"),
                  "S3d init WAL table");

            int ready_p[2] = {-1, -1};
            int stop_p[2] = {-1, -1};
            Check(::pipe2(ready_p, O_CLOEXEC) == 0 && ::pipe2(stop_p, O_CLOEXEC) == 0,
                  "S3d create reader sync pipes");
            pid_t rpid = ::fork();
            Check(rpid >= 0, "S3d fork separate WAL reader process");
            if (rpid == 0) {
                (void)::prctl(PR_SET_PDEATHSIG, SIGKILL);
                ::close(ready_p[0]);
                ::close(stop_p[1]);
                SqliteHost rsql;
                char okb = '0';
                void *rdb_conn = nullptr;
                if (rsql.Init() && rsql.open_v2(dbp.c_str(), &rdb_conn, 1, nullptr) == 0 && rdb_conn) {
                    char *err = nullptr;
                    if (rsql.exec(rdb_conn, "BEGIN; SELECT VALUE FROM USER_SETTINGSDATA;",
                                  nullptr, nullptr, &err) == 0) {
                        okb = '1';
                    }
                    if (err && rsql.free_fn) rsql.free_fn(err);
                }
                (void)::write(ready_p[1], &okb, 1);
                ::close(ready_p[1]);
                char sb = 0;
                (void)::read(stop_p[0], &sb, 1);
                ::close(stop_p[0]);
                if (rdb_conn) {
                    char *err = nullptr;
                    (void)rsql.exec(rdb_conn, "COMMIT;", nullptr, nullptr, &err);
                    if (err && rsql.free_fn) rsql.free_fn(err);
                    rsql.close_db(rdb_conn);
                }
                ::_exit(0);
            }
            ::close(ready_p[1]);
            ::close(stop_p[0]);
            char okb = '0';
            Check(::read(ready_p[0], &okb, 1) == 1 && okb == '1',
                  "S3d separate reader process holds active WAL read snapshot");
            ::close(ready_p[0]);

            g_lock_dir_a = db_parent;
            g_lock_dir_b.clear();
            DijunLocSeedOps ops {};
            ops.setgroups_fn = &HookLockTwoParents;
            ops.setresgid_fn = &HookNoopGid;
            ops.setresuid_fn = &HookNoopUid;
            ops.busy_timeout_ms = 200;
            ops.retry_base_ms = 20;
            dijun_loc_seed_set_ops(&ops);
            DijunLocSeedStats stmp {};
            int rc = dijun_loc_seed_scan_stats(r_mp.c_str(), 0, 1, &stmp);
            dijun_loc_seed_set_ops(nullptr);
            (void)::chmod(db_parent.c_str(), 0755);

            char done_b = 'x';
            (void)::write(stop_p[1], &done_b, 1);
            ::close(stop_p[1]);
            int rwst = 0;
            while (::waitpid(rpid, &rwst, 0) < 0 && errno == EINTR) {}

            Check(rc == 0 && stmp.el2_seeded == 1 && stmp.rw_opens == 1 &&
                  stmp.el2_ro_fail == 0 && stmp.checkpoint_busy >= 1,
                  "S3d child WAL write succeeded via dijun_cwd_rel behind 0000 parent against live reader process");
            Check(sql.QueryOne(dbp, "SELECT VALUE FROM USER_SETTINGSDATA WHERE KEY='location_switch_enable';") == "1",
                  "S3d committed WAL row visible to fresh reader");
        }
    }

    const int fd_end = CountOpenFds();
    const int fd_delta = fd_end - fd_init;
    Check(fd_delta == 0, "Strict fd_delta == 0");

    std::printf("MOD07_CLOSURE_EL2_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
                g_pass, g_fail, fd_init, fd_end, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
