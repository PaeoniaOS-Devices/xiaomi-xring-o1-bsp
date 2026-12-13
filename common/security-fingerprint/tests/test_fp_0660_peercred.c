/* SPDX-License-Identifier: Apache-2.0 */
/* Persistent 3-mode regression test for fp.v1 0660 socket hardening,
 * mutex-serialized umask(0077) concurrency, and SO_PEERCRED enforcement. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef DIJUN_HOST_TEST_BUILD
#define DIJUN_HOST_TEST_BUILD 1
#endif
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"

extern bool dijun_fp_uid_is_allowed(uint32_t uid, bool allow_self, uint32_t self_uid);

static int g_failures = 0;

#define CHECK(cond, msg) do {                                                \
    if (!(cond)) {                                                           \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));   \
        g_failures++;                                                        \
    }                                                                        \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return n;
}

static int connect_seqpacket(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct conc_arg {
    const char *base_dir;
    int idx;
    int err;
};

static void *concurrent_bridge_worker(void *p)
{
    struct conc_arg *a = (struct conc_arg *)p;
    char sdir[320];
    char sname[64];
    char spath[400];
    snprintf(sdir, sizeof(sdir), "%s/st_%d", a->base_dir, a->idx);
    if (mkdir(sdir, 0700) != 0 && errno != EEXIST) {
        a->err = 1;
        return NULL;
    }
    snprintf(sname, sizeof(sname), "fp_c%d.v1", a->idx);
    snprintf(spath, sizeof(spath), "%s/%s", a->base_dir, sname);

    for (int iter = 0; iter < 5; ++iter) {
        struct dijun_fp_bridge_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.sock_dir = a->base_dir;
        cfg.sock_name = sname;
        cfg.state_dir = sdir;
        cfg.allow_self_uid = true;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        if (!br || dijun_fp_bridge_start(br) != 0) {
            if (br) {
                dijun_fp_bridge_destroy(br);
            }
            a->err = 2;
            return NULL;
        }
        struct stat st;
        if (lstat(spath, &st) != 0 || !S_ISSOCK(st.st_mode) || (st.st_mode & 0777) != 0660) {
            dijun_fp_bridge_stop(br);
            dijun_fp_bridge_destroy(br);
            a->err = 3;
            return NULL;
        }
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
    }
    return NULL;
}

static void rm_tree_shallow(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) {
        return;
    }
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        snprintf(child, sizeof(child), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(child);
            rmdir(child);
        } else {
            unlink(child);
        }
    }
    closedir(d);
}

int main(void)
{
    int fds_before = count_open_fds();
    CHECK(fds_before > 0, "count_open_fds before");

    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base_tmp && base_tmp[0] != '\0') {
        snprintf(tdir, sizeof(tdir), "%s/fp0660_XXXXXX", base_tmp);
    } else {
        snprintf(tdir, sizeof(tdir), ".fp0660_XXXXXX");
    }
    CHECK(mkdtemp(tdir) != NULL, "mkdtemp");

    /* 1. Under strict umask(0077), socket must be bound cleanly and set to exact 0660 */
    mode_t prev_um = umask(0077);
    char sdir[320];
    snprintf(sdir, sizeof(sdir), "%s/state0", tdir);
    CHECK(mkdir(sdir, 0700) == 0, "mkdir state0");

    struct dijun_fp_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = tdir;
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir;
    cfg.allow_self_uid = false;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start bridge under umask 0077");

    char spath[360];
    snprintf(spath, sizeof(spath), "%s/fp.v1", tdir);
    struct stat st;
    CHECK(lstat(spath, &st) == 0 && S_ISSOCK(st.st_mode), "fp.v1 is unix socket");
    CHECK((st.st_mode & 0777) == 0660, "fp.v1 exact mode 0660 (zero world bits)");
    CHECK((st.st_mode & 0007) == 0, "fp.v1 zero world access");

    /* 2. Unauthorized uid (non-root host test uid=1000) rejected via SO_PEERCRED */
    uint32_t my_uid = (uint32_t)geteuid();
    if (!dijun_fp_uid_is_allowed(my_uid, false, my_uid)) {
        int cfd = connect_seqpacket(spath);
        CHECK(cfd >= 0, "connect seqpacket");
        struct dijun_fp_touch_req tr;
        memset(&tr, 0, sizeof(tr));
        tr.is_down = 1u;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_TOUCH_EVENT, 1u, &tr, (uint32_t)sizeof(tr));
        struct dijun_sc_hdr rh;
        memset(&rh, 0, sizeof(rh));
        int rrc = dijun_fp_sock_recv(cfd, &rh, NULL, 0u, 300);
        close(cfd);
        CHECK(rrc != 0, "unauthorized peer rejected by SO_PEERCRED");
    }

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    (void)umask(prev_um);

    /* 3. Authorized uid (allow_self_uid=true) succeeds on GET_HW_STATUS */
    cfg.allow_self_uid = true;
    br = dijun_fp_bridge_create(&cfg);
    CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start allow_self bridge");
    CHECK(lstat(spath, &st) == 0 && (st.st_mode & 0777) == 0660, "allow_self socket 0660");
    {
        int cfd = connect_seqpacket(spath);
        CHECK(cfd >= 0, "connect authorized peer");
        CHECK(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_GET_HW_STATUS, 2u, NULL, 0u) == 0,
              "send GET_HW_STATUS");
        struct dijun_sc_hdr rh;
        uint8_t rbuf[256];
        memset(&rh, 0, sizeof(rh));
        CHECK(dijun_fp_sock_recv(cfd, &rh, rbuf, sizeof(rbuf), 500) == 0,
              "authorized peer receives GET_HW_STATUS reply");
        close(cfd);
    }
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);

    /* 4. 4-thread concurrent bind/start/stop stress under TSan (mutex-serialized umask) */
    pthread_t th[4];
    struct conc_arg ca[4];
    for (int i = 0; i < 4; ++i) {
        ca[i].base_dir = tdir;
        ca[i].idx = i;
        ca[i].err = 0;
        CHECK(pthread_create(&th[i], NULL, concurrent_bridge_worker, &ca[i]) == 0,
              "pthread_create conc");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
        CHECK(ca[i].err == 0, "concurrent bridge start/stop 0660 clean");
    }

    rm_tree_shallow(tdir);
    rmdir(tdir);

    int fds_after = count_open_fds();
    CHECK(fds_before > 0 && fds_after == fds_before, "fd_delta == 0");
    if (g_failures != 0) {
        fprintf(stderr, "FP_SOCK_0660_PEERCRED_FAIL failures=%d\n", g_failures);
        return 1;
    }
    printf("FP_SOCK_0660_PEERCRED_PASS mode=0660 uid=%u fd_delta=%d\n",
           my_uid, fds_after - fds_before);
    return 0;
}
