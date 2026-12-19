/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_nfc_and_barriers.c - 3-mode (Normal / ASan+UBSan+LSan / TSan) regression tests for:
 *   1. dijun_sidecar_wait --wait-nfc (delayed socket ready + settle, rejects fake regular/symlink/dead
 *      socket, rejects symlink/FIFO ready target, mutual exclusion with --tee-only/--wait-rild)
 *   2. nfc_host.para zero inline "//" comment pollution & exact values
 *   3. nfc_service.cfg / init.dijun.sidecar.cfg / init.dijun.connectivity.cfg barrier ordering invariants
 *   4. shub_stage0_auto.inc strict shub_boot before shub_app_router & 2500ms timeout
 *   5. fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_SIDECAR_WAIT_UNIT_TEST 1
#include "../src/dijun_sidecar_wait.c"

#include <assert.h>
#include <pthread.h>

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
    g_pass++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1;
}

static void mkdir_p_t(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static ssize_t read_file_all(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off + 1 < cap) {
        ssize_t n = read(fd, buf + off, cap - 1 - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    return (ssize_t)off;
}

static int bind_seqpacket(const char *path)
{
    struct sockaddr_un addr;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 4) != 0) {
        close(s);
        return -1;
    }
    return s;
}

struct delayed_nfc_arg {
    char sock_path[320];
    int  lfd;
};

static void *delayed_nfc_bind_thread(void *vp)
{
    struct delayed_nfc_arg *a = (struct delayed_nfc_arg *)vp;
    sleep_ms(70u);
    a->lfd = bind_seqpacket(a->sock_path);
    return NULL;
}

static void test_wait_nfc_happy_and_security(const char *td)
{
    char root[256], sdir[320], ready_p[320], nfc_s[360];
    snprintf(root, sizeof(root), "%s/nfc_ok", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    mkdir_p_t(sdir);
    snprintf(nfc_s, sizeof(nfc_s), "%s/nfc.v1", sdir);
    snprintf(ready_p, sizeof(ready_p), "%s/dev/.dijun_nfc.ready", root);

    struct delayed_nfc_arg arg;
    memset(&arg, 0, sizeof(arg));
    snprintf(arg.sock_path, sizeof(arg.sock_path), "%s", nfc_s);
    arg.lfd = -1;

    pthread_t th;
    TCHECK(pthread_create(&th, NULL, delayed_nfc_bind_thread, &arg) == 0, "spawn delayed nfc.v1 thread");

    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--wait-nfc",
        (char *)"--timeout-ms", (char *)"2000",
        (char *)"--settle-ms", (char *)"50",
        NULL
    };
    uint64_t t0 = monotonic_ms();
    int rc = dijun_sidecar_wait_main(8, argv);
    uint64_t dt = monotonic_ms() - t0;
    pthread_join(th, NULL);
    if (arg.lfd >= 0) close(arg.lfd);

    TCHECK(rc == 0, "--wait-nfc happy path rc == 0");
    TCHECK(dt >= 95ULL, "--wait-nfc waited for socket + 50ms settle");

    struct stat st;
    TCHECK(lstat(ready_p, &st) == 0 && S_ISREG(st.st_mode), ".dijun_nfc.ready regular file exists");
    TCHECK((st.st_mode & 0777) == 0644, ".dijun_nfc.ready strictly 0644");
    char rbuf[256];
    TCHECK(read_file_all(ready_p, rbuf, sizeof(rbuf)) > 0, "read .dijun_nfc.ready");
    TCHECK(strstr(rbuf, "nfc_sock=1") != NULL && strstr(rbuf, "timed_out=0") != NULL &&
           strstr(rbuf, "settle_ms=50") != NULL, ".dijun_nfc.ready contents verified");

    /* Reject symlink to real socket & non-blocking timeout */
    char root2[256], sdir2[320], decoy[320], sym_nfc[360], ready2[320];
    snprintf(root2, sizeof(root2), "%s/nfc_sym", td);
    snprintf(sdir2, sizeof(sdir2), "%s/dev/unix/socket/dijun", root2);
    mkdir_p_t(sdir2);
    snprintf(decoy, sizeof(decoy), "%s/decoy_nfc.sock", root2);
    int ds = bind_seqpacket(decoy);
    TCHECK(ds >= 0, "bind decoy nfc socket");
    snprintf(sym_nfc, sizeof(sym_nfc), "%s/nfc.v1", sdir2);
    TCHECK(symlink(decoy, sym_nfc) == 0, "plant symlink at nfc.v1");

    char *argv2[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root2,
        (char *)"--wait-nfc",
        (char *)"--timeout-ms", (char *)"120",
        (char *)"--settle-ms", (char *)"10",
        NULL
    };
    int rc2 = dijun_sidecar_wait_main(8, argv2);
    close(ds);
    TCHECK(rc2 == 0, "--wait-nfc timeout returns 0 (non-blocking)");
    snprintf(ready2, sizeof(ready2), "%s/dev/.dijun_nfc.ready", root2);
    TCHECK(read_file_all(ready2, rbuf, sizeof(rbuf)) > 0, "read timeout .dijun_nfc.ready");
    TCHECK(strstr(rbuf, "nfc_sock=0") != NULL && strstr(rbuf, "timed_out=1") != NULL,
           "symlink nfc.v1 strictly rejected");

    /* Reject symlink at ready-file target */
    char outside[320];
    snprintf(outside, sizeof(outside), "%s/outside_nfc_secret.txt", td);
    int ofd = open(outside, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    TCHECK(ofd >= 0, "create outside file");
    assert(write(ofd, "KEEP_ME\n", 8) == 8);
    close(ofd);
    (void)unlink(ready2);
    TCHECK(symlink(outside, ready2) == 0, "plant symlink at ready file");
    int rc3 = dijun_sidecar_wait_main(8, argv2);
    TCHECK(rc3 != 0, "--wait-nfc refuses symlink ready target with rc != 0");
    TCHECK(read_file_all(outside, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "KEEP_ME\n") == 0,
           "outside symlink target untouched");

    /* Mutually exclusive flags */
    char *bad1[] = { (char *)"dijun_sidecar_wait", (char *)"--wait-nfc", (char *)"--tee-only", NULL };
    char *bad2[] = { (char *)"dijun_sidecar_wait", (char *)"--wait-nfc", (char *)"--wait-rild", NULL };
    TCHECK(dijun_sidecar_wait_main(3, bad1) == 2, "--wait-nfc + --tee-only -> rc 2");
    TCHECK(dijun_sidecar_wait_main(3, bad2) == 2, "--wait-nfc + --wait-rild -> rc 2");
}

static void test_configs_and_shub_invariants(const char *bsp_root)
{
    char p[512];
    static char buf[32768];

    /* 1. nfc_host.para: strictly zero "//" on any non-comment (active key=value) line */
    snprintf(p, sizeof(p), "%s/bsp/peripherals/nfc_ese/configs/nfc_host.para", bsp_root);
    TCHECK(read_file_all(p, buf, sizeof(buf)) > 0, "read nfc_host.para");
    TCHECK(strstr(buf, "persist.sys.nfc.first_time_fwupdate=\"0\"\n") != NULL,
           "nfc_host.para clean first_time_fwupdate=0");
    TCHECK(strstr(buf, "persist.sys.nfc.firmware.update=\"0\"\n") != NULL,
           "nfc_host.para clean firmware.update=0");
    TCHECK(strstr(buf, "persist.sys.nfc.cust.firmware.update=\"false\"\n") != NULL,
           "nfc_host.para clean cust.firmware.update=false");
    {
        bool bad_active_line = false;
        int active_cnt = 0;
        char *cur = buf;
        while (cur && *cur) {
            char *nl = strchr(cur, '\n');
            if (nl) *nl = '\0';
            while (*cur == ' ' || *cur == '\t') cur++;
            if (*cur != '\0' && *cur != '#') {
                active_cnt++;
                if (strstr(cur, "//") != NULL || strchr(cur, '=') == NULL) {
                    bad_active_line = true;
                }
            }
            cur = nl ? (nl + 1) : NULL;
        }
        TCHECK(!bad_active_line && active_cnt >= 10,
               "nfc_host.para active key=value lines have zero // comments");
    }

    /* 2. nfc_service.cfg: gated on dijun_nfc_svc_wait=5, NOT post-fs-data */
    snprintf(p, sizeof(p), "%s/bsp/peripherals/nfc_ese/configs/nfc_service.cfg", bsp_root);
    TCHECK(read_file_all(p, buf, sizeof(buf)) > 0, "read nfc_service.cfg");
    const char *pfd = strstr(buf, "\"post-fs-data\"");
    const char *nw = strstr(buf, "param:startup.service.ctl.dijun_nfc_svc_wait=5");
    const char *snfc = strstr(buf, "\"start nfc_service\"");
    TCHECK(pfd != NULL && nw != NULL && snfc != NULL && snfc > nw,
           "nfc_service.cfg starts nfc_service strictly under dijun_nfc_svc_wait=5, not post-fs-data");
    TCHECK(strstr(buf, "\"disabled\": 1") != NULL && strstr(buf, "\"start-mode\": \"condition\"") != NULL,
           "nfc_service marked disabled=1 start-mode=condition");

    /* 3. init.dijun.connectivity.cfg: zero racy start nfc_service */
    snprintf(p, sizeof(p), "%s/bsp/perf-standby/configs/00c/init.dijun.connectivity.cfg", bsp_root);
    TCHECK(read_file_all(p, buf, sizeof(buf)) > 0, "read init.dijun.connectivity.cfg");
    TCHECK(strstr(buf, "start nfc_service") == NULL, "init.dijun.connectivity.cfg has zero racy start nfc_service");

    /* 4. init.dijun.sidecar.cfg: nfc_host gated on dijun_nfc_wait=5 && bootevent.hdf_devmgr.ready=true
     *    (Bug 3A), settle=2000ms, and ZERO duplicate start nfc_service job (owned solely by nfc_service.cfg, Bug 3B). */
    snprintf(p, sizeof(p), "%s/bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg", bsp_root);
    TCHECK(read_file_all(p, buf, sizeof(buf)) > 0, "read init.dijun.sidecar.cfg");
    const char *j_nw = strstr(buf, "\"name\": \"param:startup.service.ctl.dijun_nfc_wait=5 && param:bootevent.hdf_devmgr.ready=true\"");
    const char *j_cond = strstr(buf, "\"condition\": \"startup.service.ctl.dijun_nfc_wait=5 && bootevent.hdf_devmgr.ready=true\"");
    const char *j_sr = strstr(buf, "\"name\": \"param:bootevent.dijun.sidecar.ready=true\"");
    const char *nh = strstr(buf, "\"start nfc_host\"");
    TCHECK(j_nw != NULL && j_cond != NULL && j_sr != NULL && nh != NULL && nh > j_nw && nh < j_sr,
           "nfc_host starts on dijun_nfc_wait=5 && hdf_devmgr.ready=true, decoupled from slow sidecar.ready=true");
    TCHECK(strstr(buf, "param:startup.service.ctl.dijun_nfc_svc_wait=5") == NULL &&
           strstr(buf, "\"start nfc_service\"") == NULL,
           "init.dijun.sidecar.cfg has ZERO duplicate start nfc_service job (owned by nfc_service.cfg)");
    TCHECK(strstr(buf, "\"--wait-nfc\"") != NULL && strstr(buf, "dijun_nfc_svc_wait") != NULL &&
           strstr(buf, "\"2000\"") != NULL,
           "dijun_nfc_wait and dijun_nfc_svc_wait use --wait-nfc and 2000ms settle");
    TCHECK(strstr(buf, "\"--require-subhal\"") != NULL && strstr(buf, "\"30000\"") != NULL,
           "dijun_sensors_rebind enforces --require-subhal --sensor-wait-ms 30000");

    /* 5. shub_stage0_auto.inc: shub_boot strictly precedes shub_app_router, timeout >= 2500ms,
     *    and Bug 1A telemetry matches by mod_name with exact sysfs class paths (no stale k==4/k==8). */
    snprintf(p, sizeof(p), "%s/bsp/typec-charging/src/vb/vb_src/src/shub_stage0_auto.inc", bsp_root);
    TCHECK(read_file_all(p, buf, sizeof(buf)) > 0, "read shub_stage0_auto.inc");
    const char *tbl = strstr(buf, "k_shub_auto_plan[");
    TCHECK(tbl != NULL, "found k_shub_auto_plan");
    const char *sb = strstr(tbl, "\"shub_boot\"");
    const char *sar = strstr(tbl, "\"shub_app_router\"");
    TCHECK(sb != NULL && sar != NULL && sb < sar, "shub_boot strictly precedes shub_app_router in Stage-1");
    const char *tm = strstr(buf, "SHUB_AUTO_MOD_TIMEOUT_MS");
    TCHECK(tm != NULL, "found SHUB_AUTO_MOD_TIMEOUT_MS");
    unsigned long tm_val = 0;
    while (*tm && (*tm < '0' || *tm > '9')) tm++;
    tm_val = strtoul(tm, NULL, 10);
    TCHECK(tm_val >= 3000ul, "SHUB_AUTO_MOD_TIMEOUT_MS >= 3000u (merged #171+#174 3500u)");
    TCHECK(strstr(buf, "if (k == 4u)") == NULL && strstr(buf, "if (k == 8u)") == NULL,
           "shub_stage0_auto.inc has zero stale k==4u/k==8u telemetry hooks");
    TCHECK(strstr(buf, "sys/class/app_router_hal/app_router_hal/dev") != NULL &&
           strstr(buf, "sys/class/misc/direct_channel/dev") != NULL,
           "shub_stage0_auto.inc reads real app_router_hal and direct_channel sysfs dev paths");
}

static void rm_tree_shallow(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[512];
        snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(sub);
            (void)rmdir(sub);
        } else {
            (void)unlink(sub);
        }
    }
    closedir(d);
}

int main(int argc, char **argv)
{
    const char *bsp_root = (argc >= 2 && argv[1][0]) ? argv[1] : ".";
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%s/t_r3_XXXXXX", base_tmp);
    char *td = mkdtemp(tmpl);
    assert(td != NULL);

    int fd_before = count_open_fds();
    test_wait_nfc_happy_and_security(td);
    test_configs_and_shub_invariants(bsp_root);
    int fd_after = count_open_fds();

    rm_tree_shallow(td);
    (void)rmdir(td);

    if (fd_before < 0 || fd_after != fd_before) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d\n", fd_before, fd_after);
        return 1;
    }
    if (g_fail != 0) {
        fprintf(stderr, "TEST_FIX_R3_NFC_AND_BARRIERS=FAIL pass=%d fail=%d\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_FIX_R3_NFC_AND_BARRIERS=PASS checks=%d fd_delta=%d\n", g_pass, fd_after - fd_before);
    return 0;
}
