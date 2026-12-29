/* SPDX-License-Identifier: Apache-2.0
 * test_atom7_wifi_hdi_wait.c - 3-mode host unit tests (Normal / ASan+UBSan+LSan / TSan)
 * for dijun_wmt_init.c Atom-7 P1-15 zero-CAP_SYS_PTRACE readiness & paramservice chain:
 *   1. wlan0_phy_ready requires /sys/class/net/wlan0/phy80211.
 *   2. proc_pid_ipc_workers counts OS_IPC_* threads in /proc/<pid>/task/<tid>/comm
 *      (zero /proc/<pid>/maps reads -> zero PTRACE_MODE_READ_FSCREDS EACCES).
 *   3. wait_for_wifi_hdi_ready refuses readiness when wlan0, wifi_host OS_IPC_*, wpa_host
 *      OS_IPC_* is missing or zombie wifi_manager_se is alive, and succeeds when all hold.
 *   4. Post-IPC settle buffer re-verifies liveness and detects concurrent wifi_host exit
 *      during settle (TSan-checked).
 *   5. DIJUN_TEST_SELINUX_CURR_PATH exercises restricted u:r:dijun_wlan_init:s0 vs init.
 *   6. Mock AF_UNIX paramservice server with independent OHOS wire constants verifies
 *      bootevent.dijun.wifi_hdi.ready=true, ret!=0 (-EIO), short/bad-id (-EPROTO), ENOENT.
 *   7. emit_wifi_hdi_ready NEVER emits param or sentinel on timed_out=true, routes to
 *      paramservice under live u:r:dijun_wlan_init:s0, and writes atomically in sysroot.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define DIJUN_WMT_INIT_UNIT_TEST 1
#include "../src/dijun_wmt_init.c"

/* Independent hardcoded OHOS paramservice wire constants (do NOT reuse WMT_PARAM_*) */
#define TEST_OHOS_MSG_SET_PARAM   0U
#define TEST_OHOS_CONTENT_VALUE   1U
#define TEST_OHOS_MSG_BASE        112U
#define TEST_OHOS_CONTENT_HDR     4U
#define TEST_OHOS_RESP_LEN        116U

static uint16_t t_get16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8u);
}

static uint32_t t_get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static void t_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
    p[2] = (uint8_t)((v >> 16u) & 0xffu);
    p[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static void write_rel(const char *root, const char *rel, const char *content, size_t len)
{
    char full[512], dir[512];
    join_w(full, sizeof(full), root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        mkdir_p(dir, 0755);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    if (len > 0) {
        assert(write(fd, content, len) == (ssize_t)len);
    }
    close(fd);
}

static void rm_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[1024];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(c, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree(c);
            (void)rmdir(c);
        } else {
            (void)unlink(c);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

struct mock_param_srv {
    int lfd;
    int max_reqs;
    uint32_t reply_rc;
    size_t reply_len;
    bool corrupt_id;
    int seen_reqs;
    uint32_t last_type;
    uint32_t last_id;
    uint8_t last_ctype;
    char last_key[100];
    char last_val[100];
};

static void *mock_param_thread(void *arg)
{
    struct mock_param_srv *s = (struct mock_param_srv *)arg;
    for (int i = 0; i < s->max_reqs; i++) {
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) break;
        uint8_t req[256];
        memset(req, 0, sizeof(req));
        ssize_t n = recv(cfd, req, sizeof(req), 0);
        if (n >= (ssize_t)(TEST_OHOS_MSG_BASE + TEST_OHOS_CONTENT_HDR)) {
            s->seen_reqs++;
            s->last_type = t_get32(req + 0u);
            s->last_id = t_get32(req + 8u);
            memcpy(s->last_key, req + 12u, 96u);
            s->last_key[96] = '\0';
            s->last_ctype = req[TEST_OHOS_MSG_BASE];
            uint16_t vlen = t_get16(req + TEST_OHOS_MSG_BASE + 2u);
            if (vlen > 0u && vlen < sizeof(s->last_val) &&
                (ssize_t)(TEST_OHOS_MSG_BASE + TEST_OHOS_CONTENT_HDR + vlen) <= n) {
                memcpy(s->last_val, req + TEST_OHOS_MSG_BASE + TEST_OHOS_CONTENT_HDR, vlen);
                s->last_val[vlen] = '\0';
            }
            uint8_t rsp[TEST_OHOS_RESP_LEN];
            memset(rsp, 0, sizeof(rsp));
            t_put32(rsp + 0u, TEST_OHOS_MSG_SET_PARAM);
            t_put32(rsp + 4u, TEST_OHOS_RESP_LEN);
            t_put32(rsp + 8u, s->corrupt_id ? (s->last_id ^ 0x55AAu) : s->last_id);
            t_put32(rsp + TEST_OHOS_MSG_BASE, s->reply_rc);
            size_t slen = s->reply_len ? s->reply_len : TEST_OHOS_RESP_LEN;
            (void)!send(cfd, rsp, slen, MSG_NOSIGNAL);
        }
        close(cfd);
    }
    return NULL;
}

static int bind_mock_uds(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    assert(strlen(path) < sizeof(sa.sun_path));
    strcpy(sa.sun_path, path);
    (void)unlink(path);
    assert(bind(fd, (struct sockaddr *)&sa,
                (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1u)) == 0);
    assert(listen(fd, 4) == 0);
    return fd;
}

struct kill_wh_arg {
    char comm_path[512];
};

static void *kill_wh_during_settle(void *arg)
{
    struct kill_wh_arg *a = (struct kill_wh_arg *)arg;
    sleep_ms(15u);
    (void)unlink(a->comm_path);
    return NULL;
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base && base[0]) snprintf(tdir, sizeof(tdir), "%s/a7_wmt_XXXXXX", base);
    else snprintf(tdir, sizeof(tdir), ".a7_wmt_XXXXXX");
    assert(mkdtemp(tdir) != NULL);

    /* 1. wifi_host + wpa_host alive without wlan0/phy80211 -> MUST time out */
    write_rel(tdir, "/proc/4702/comm", "wifi_host\n", 10);
    write_rel(tdir, "/proc/4702/task/4702/comm", "wifi_host\n", 10);
    write_rel(tdir, "/proc/4703/comm", "wpa_host\n", 9);
    write_rel(tdir, "/proc/4703/task/4703/comm", "wpa_host\n", 9);

    unsigned scans = 0;
    bool wlan0_rdy = false, ipc_rdy = false, timed_out = false;
    (void)wait_for_wifi_hdi_ready(tdir, 0, 0, true, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(!wlan0_rdy && !ipc_rdy && timed_out && scans == 1);

    /* 2. Add wlan0/phy80211, still NO OS_IPC_* threads -> MUST time out */
    char phy_dir[512];
    join_w(phy_dir, sizeof(phy_dir), tdir, "/sys/class/net/wlan0/phy80211");
    mkdir_p(phy_dir, 0755);
    assert(wlan0_phy_ready(tdir));
    assert(proc_pid_ipc_workers(tdir, 4702) == 0u);
    (void)wait_for_wifi_hdi_ready(tdir, 0, 0, true, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(wlan0_rdy && !ipc_rdy && timed_out);

    /* 3. Only wifi_host has OS_IPC_0_4732 (wpa_host still 0) -> MUST time out */
    write_rel(tdir, "/proc/4702/task/4732/comm", "OS_IPC_0_4732\n", 14);
    write_rel(tdir, "/proc/4702/task/4738/comm", "OS_IPC_1_4738\n", 14);
    assert(proc_pid_ipc_workers(tdir, 4702) == 2u);
    assert(proc_pid_ipc_workers(tdir, 4703) == 0u);
    (void)wait_for_wifi_hdi_ready(tdir, 0, 0, true, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(wlan0_rdy && !ipc_rdy && timed_out);

    /* 4. Both wifi_host & wpa_host have OS_IPC_* + wlan0 + zero zombie -> READY */
    write_rel(tdir, "/proc/4703/task/4737/comm", "OS_IPC_0_4737\n", 14);
    assert(proc_pid_ipc_workers(tdir, 4703) == 1u);
    (void)wait_for_wifi_hdi_ready(tdir, 100, 0, true, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(wlan0_rdy && ipc_rdy && !timed_out && scans == 1);

    /* 5. Zombie wifi_manager_se blocks readiness even when wlan0 + OS_IPC_* ready */
    write_rel(tdir, "/proc/4403/comm", "wifi_manager_se\n", 16);
    (void)wait_for_wifi_hdi_ready(tdir, 0, 0, true, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(wlan0_rdy && ipc_rdy && timed_out);
    char wm_comm[512];
    join_w(wm_comm, sizeof(wm_comm), tdir, "/proc/4403/comm");
    assert(unlink(wm_comm) == 0);

    /* 6. Live settle buffer succeeds when hosts remain alive */
    unsigned w_ok = wait_for_wifi_hdi_ready(tdir, 200, 20, false, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(wlan0_rdy && ipc_rdy && !timed_out && w_ok >= 20u);

    /* 7. Post-settle re-check catches wifi_host dying during settle (TSan concurrent test) */
    struct kill_wh_arg ka;
    join_w(ka.comm_path, sizeof(ka.comm_path), tdir, "/proc/4702/comm");
    pthread_t kt;
    assert(pthread_create(&kt, NULL, kill_wh_during_settle, &ka) == 0);
    (void)wait_for_wifi_hdi_ready(tdir, 40, 40, false, &scans, &wlan0_rdy, &ipc_rdy, &timed_out);
    assert(pthread_join(kt, NULL) == 0);
    assert(timed_out);
    write_rel(tdir, "/proc/4702/comm", "wifi_host\n", 10);

    /* 8. DIJUN_TEST_SELINUX_CURR_PATH restricted vs unrestricted domain gating */
    char se_wlan[512], se_init[512];
    join_w(se_wlan, sizeof(se_wlan), tdir, "/se_wlan");
    join_w(se_init, sizeof(se_init), tdir, "/se_init");
    write_rel(tdir, "/se_wlan", "u:r:dijun_wlan_init:s0", 22);
    write_rel(tdir, "/se_init", "u:r:init:s0", 11);
    assert(setenv("DIJUN_TEST_SELINUX_CURR_PATH", se_wlan, 1) == 0);
    assert(is_restricted_wlan_init_domain());
    assert(!can_use_wlan_cap(0u));
    assert(!can_use_wlan_cap(12u));
    assert(setenv("DIJUN_TEST_SELINUX_CURR_PATH", se_init, 1) == 0);
    assert(!is_restricted_wlan_init_domain());

    /* 9. Mock AF_UNIX paramservice wire tests + emit_wifi_hdi_ready dispatch */
    char sock_p[104];
    assert(snprintf(sock_p, sizeof(sock_p), "%s/ps.sock", tdir) < (int)sizeof(sock_p));
    assert(wmt_paramservice_set_uds(sock_p, "bootevent.dijun.wifi_hdi.ready", "true") == -ENOENT);

    /* 9a. Valid SET_PARAM exchange via emit_wifi_hdi_ready under live u:r:dijun_wlan_init:s0 */
    struct mock_param_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lfd = bind_mock_uds(sock_p);
    srv.max_reqs = 1;
    srv.reply_rc = 0u;
    pthread_t pt;
    assert(pthread_create(&pt, NULL, mock_param_thread, &srv) == 0);
    assert(setenv("DIJUN_TEST_SELINUX_CURR_PATH", se_wlan, 1) == 0);
    const char *st = NULL;
    /* timed_out=true MUST NEVER contact paramservice or create sentinel */
    assert(emit_wifi_hdi_ready("/", "/dev/.dijun_wifi_hdi.ready", sock_p, true, "x\n", &st) == 0);
    assert(strcmp(st, "skipped_timeout") == 0);
    /* !timed_out emits bootevent.dijun.wifi_hdi.ready=true via paramservice */
    assert(emit_wifi_hdi_ready("/", "/dev/.dijun_wifi_hdi.ready", sock_p, false, "x\n", &st) == 0);
    assert(strcmp(st, "param_emitted") == 0);
    assert(pthread_join(pt, NULL) == 0);
    close(srv.lfd);
    assert(srv.seen_reqs == 1);
    assert(srv.last_type == TEST_OHOS_MSG_SET_PARAM);
    assert(srv.last_ctype == TEST_OHOS_CONTENT_VALUE);
    assert(strcmp(srv.last_key, "bootevent.dijun.wifi_hdi.ready") == 0);
    assert(strcmp(srv.last_val, "true") == 0);

    /* 9b. Server error ret=106 -> -EIO (param_failed, fail-closed) */
    memset(&srv, 0, sizeof(srv));
    srv.lfd = bind_mock_uds(sock_p);
    srv.max_reqs = 1;
    srv.reply_rc = 106u;
    assert(pthread_create(&pt, NULL, mock_param_thread, &srv) == 0);
    assert(emit_wifi_hdi_ready("/", "/dev/.dijun_wifi_hdi.ready", sock_p, false, "x\n", &st) == -EIO);
    assert(strcmp(st, "param_failed") == 0);
    assert(pthread_join(pt, NULL) == 0);
    close(srv.lfd);

    /* 9c. Corrupted msg_id -> -EPROTO; truncated reply -> -EPROTO */
    memset(&srv, 0, sizeof(srv));
    srv.lfd = bind_mock_uds(sock_p);
    srv.max_reqs = 1;
    srv.corrupt_id = true;
    assert(pthread_create(&pt, NULL, mock_param_thread, &srv) == 0);
    assert(wmt_paramservice_set_uds_id(sock_p, "bootevent.dijun.wifi_hdi.ready", "true", 77u) == -EPROTO);
    assert(pthread_join(pt, NULL) == 0);
    close(srv.lfd);

    memset(&srv, 0, sizeof(srv));
    srv.lfd = bind_mock_uds(sock_p);
    srv.max_reqs = 1;
    srv.reply_len = 32u;
    assert(pthread_create(&pt, NULL, mock_param_thread, &srv) == 0);
    assert(wmt_paramservice_set_uds_id(sock_p, "bootevent.dijun.wifi_hdi.ready", "true", 78u) == -EPROTO);
    assert(pthread_join(pt, NULL) == 0);
    close(srv.lfd);
    (void)unlink(sock_p);

    /* 10. Offline sysroot atomic sentinel write & zero leftover tmp file */
    char dev_dir[512];
    join_w(dev_dir, sizeof(dev_dir), tdir, "/dev");
    mkdir_p(dev_dir, 0755);
    assert(emit_wifi_hdi_ready(tdir, "/dev/.dijun_wifi_hdi.ready", sock_p, false, "ipc_ready=1\n", &st) == 0);
    assert(st != NULL && strcmp(st, "written") == 0);
    DIR *dd = opendir(dev_dir);
    assert(dd != NULL);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(dd)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        assert(strcmp(de->d_name, ".dijun_wifi_hdi.ready") == 0);
        cnt++;
    }
    closedir(dd);
    assert(cnt == 1);

    (void)unsetenv("DIJUN_TEST_SELINUX_CURR_PATH");
    (void)run_bin;
    (void)read_wifi_regdom_override;
    (void)heal_wpa_supplicant_conf;
    (void)copy_hostapd_coex;
    rm_tree(tdir);
    printf("TEST_ATOM7_WIFI_HDI_WAIT=PASS\n");
    return 0;
}
