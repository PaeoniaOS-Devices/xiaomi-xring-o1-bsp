/* SPDX-License-Identifier: Apache-2.0
 * test_b000043_gnss_multiconst_supl_and_nlp_ap_filter.c
 *
 * Regression & verification suite for dijun b000043 Track B43-5:
 *   T1. Production nlp_config.json F6 single-writer & privacy gate:
 *       qepo_enabled=false, nlp_emit_hw_location=false, allow_container_assist=false,
 *       5 empty API keys.
 *   T2. dijun_gnss_sidecar_runner waitpid_eintr() real kernel SIGUSR1 EINTR retry.
 *   T3. dijun_gnss_sidecar_runner MNLD_REBOOT(1) replays SET_AGNSS_SERVER(301),
 *       SET_REF_LOCATION(302), and SET_SET_ID(303) when online, and strictly blocks
 *       replay when offline_privacy_mode=1.
 *   T4. dijun_gnss_sidecar_runner sap_ready=1 diagnostic push emits DIJUN_GNSS_EVT_MEASUREMENT
 *       (0x85) strictly before DIJUN_GNSS_EVT_SIDECAR_DIAG (0x87), and only once.
 *   T5. dijun_gnss_bridge privacy gate blocks SUPL seeding on ENABLE/START when
 *       offline_privacy_mode=1; reports agnss_dev_open, agnss_open_errno (-ENOENT),
 *       agps_ready_cnt, agnss_malformed, and epo_5files_mask=2 vs 31 (all 5 files).
 *   T6. dijun_location_engine online NLP AP filter:
 *       - Drops locally-administered random-MAC hotspots, hotspot SSIDs, and weak APs (< -88 dBm);
 *       - Keeps fixed routers sorted by RSSI descending;
 *       - Preserves single GCJ-02 -> WGS-84 conversion (zero double-shift);
 *       - Falls back gracefully to original sorted list when fixed APs < 2;
 *       - Exposes nlp_fixed_aps and nlp_filtered_rand_mac in engine.health & status mirror.
 *   T7. Global fd_delta == 0 check, zero PII, zero interpuncts.
 *
 * Args: <tmp_dir> <host_bridge_bin> <prod_nlp_config_json>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_GNSS_RUNNER_HOST_TEST 1
#include "../dijun_gnss_sidecar_runner.c"
#include "../../../../location-stack/engine/dijun_location_engine.h"
#include "../../parking/dijun_parking_core.h"

#include <pthread.h>
#include <stdatomic.h>

static _Atomic int g_pass = 0;
static _Atomic int g_fail = 0;
static volatile sig_atomic_t g_usr1_hits = 0;

#define TCHECK(cond, msg)                                                          \
    do {                                                                           \
        if (cond) {                                                                \
            atomic_fetch_add(&g_pass, 1);                                          \
        } else {                                                                   \
            atomic_fetch_add(&g_fail, 1);                                          \
            fprintf(stderr, "[B43_5_FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg);  \
        }                                                                          \
    } while (0)

static void usr1_handler(int sig)
{
    (void)sig;
    g_usr1_hits++;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static int write_text_mode(const char *path, const char *text, mode_t mode)
{
    (void)unlink(path);
    mode_t old = umask((mode_t)(0777 & ~mode));
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    umask(old);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, text + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -errno;
        }
        off += (size_t)n;
    }
    return (close(fd) == 0) ? 0 : -errno;
}

static int write_zero_file(const char *path, size_t nbytes, mode_t mode)
{
    (void)unlink(path);
    mode_t old = umask((mode_t)(0777 & ~mode));
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    umask(old);
    if (fd < 0) return -errno;
    uint8_t buf[256];
    memset(buf, 0x5A, sizeof(buf));
    size_t left = nbytes;
    while (left > 0U) {
        size_t chunk = (left > sizeof(buf)) ? sizeof(buf) : left;
        ssize_t n = write(fd, buf, chunk);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -errno;
        }
        left -= (size_t)n;
    }
    return (close(fd) == 0) ? 0 : -errno;
}

static ssize_t read_text_file(const char *path, char *buf, size_t cap)
{
    if (!buf || cap == 0U) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

static int make_unix_listener(const char *path)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_unix_retry(const char *path, int max_tries)
{
    for (int i = 0; i < max_tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) return fd;
        close(fd);
        usleep(25000);
    }
    return -1;
}

static int accept_retry(int lfd, int max_tries)
{
    for (int i = 0; i < max_tries; ++i) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 25);
        if (pr > 0) {
            int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) return cfd;
        }
    }
    return -1;
}

static int send_gnss_frame(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr;
    hdr.magic = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type = msg_type;
    hdr.payload_len = plen;
    if (send_all_nonblock(fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (plen > 0U && payload != NULL) {
        if (send_all_nonblock(fd, payload, plen) != 0) return -1;
    }
    return 0;
}

static int recv_exact_to(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    uint64_t deadline = monotonic_ms() + (uint64_t)timeout_ms;
    while (off < len) {
        uint64_t now = monotonic_ms();
        if (now >= deadline) return -1;
        int rem = (int)(deadline - now);
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem);
        if (pr <= 0) return -1;
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_gnss_frame_to(int fd, DijunGnssFrameHdr *hdr, uint8_t *pay, size_t cap, int tmo_ms)
{
    if (recv_exact_to(fd, hdr, sizeof(*hdr), tmo_ms) != 0) return -1;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC) return -1;
    if (hdr->payload_len > cap) return -1;
    if (hdr->payload_len > 0U) {
        if (recv_exact_to(fd, pay, hdr->payload_len, tmo_ms) != 0) return -1;
    }
    return 0;
}

static int wait_status_contains(const char *path, const char *needle, int max_ms,
                                char *out, size_t cap)
{
    int elapsed = 0;
    while (elapsed < max_ms) {
        if (read_text_file(path, out, cap) > 0 && strstr(out, needle) != NULL) {
            return 1;
        }
        usleep(25000);
        elapsed += 25;
    }
    return 0;
}

static void drain_dgram_events(int fd, int *cmds, size_t max_cmds, size_t *out_cnt, int *out_501_conn)
{
    size_t cnt = 0U;
    uint8_t buf[2048];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) break;
        size_t off = 0U;
        int32_t ver = 0, cmd = 0;
        if (mtk_get_int(buf, (size_t)n, &off, &ver) == 0 &&
            mtk_get_int(buf, (size_t)n, &off, &cmd) == 0) {
            if (cmds && cnt < max_cmds) cmds[cnt] = cmd;
            cnt++;
            if (cmd == MTK_HAL2MNL_UPDATE_NETWORK_STATE && out_501_conn) {
                int64_t nh = 0;
                uint8_t is_conn = 0;
                if (mtk_get_long(buf, (size_t)n, &off, &nh) == 0 &&
                    mtk_get_byte(buf, (size_t)n, &off, &is_conn) == 0) {
                    *out_501_conn = (int)is_conn;
                }
            }
        }
    }
    if (out_cnt) *out_cnt = cnt;
}

static int has_cmd(const int *cmds, size_t cnt, int target)
{
    for (size_t i = 0U; i < cnt; ++i) {
        if (cmds[i] == target) return 1;
    }
    return 0;
}

static void remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.' &&
                    (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
                    continue;
                }
                char child[640];
                int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) remove_tree(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* ==================== T1: Production nlp_config.json F6 gate ==================== */
static void test_t1_prod_nlp_config_f6(const char *cfg_path)
{
    char buf[8192];
    ssize_t n = read_text_file(cfg_path, buf, sizeof(buf));
    TCHECK(n > 0, "T1 read prod nlp_config.json");
    if (n <= 0) return;
    TCHECK(strstr(buf, "\"qepo_enabled\": false") != NULL ||
               strstr(buf, "\"qepo_enabled\":false") != NULL,
           "T1 qepo_enabled must stay false (b000030 F6 single writer)");
    TCHECK(strstr(buf, "\"nlp_emit_hw_location\": false") != NULL ||
               strstr(buf, "\"nlp_emit_hw_location\":false") != NULL,
           "T1 nlp_emit_hw_location must stay false");
    TCHECK(strstr(buf, "\"allow_container_assist\": false") != NULL ||
               strstr(buf, "\"allow_container_assist\":false") != NULL,
           "T1 allow_container_assist must stay false");
    TCHECK(strstr(buf, "\"geolocate_api_key\": \"\"") != NULL ||
               strstr(buf, "\"geolocate_api_key\":\"\"") != NULL,
           "T1 geolocate_api_key empty placeholder");
    TCHECK(strstr(buf, "\"amap_network_api_key\": \"\"") != NULL ||
               strstr(buf, "\"amap_network_api_key\":\"\"") != NULL,
           "T1 amap_network_api_key empty placeholder");
    TCHECK(strstr(buf, "\"tencent_network_api_key\": \"\"") != NULL ||
               strstr(buf, "\"tencent_network_api_key\":\"\"") != NULL,
           "T1 tencent_network_api_key empty placeholder");
    TCHECK(strstr(buf, "\"tencent_ip_api_key\": \"\"") != NULL ||
               strstr(buf, "\"tencent_ip_api_key\":\"\"") != NULL,
           "T1 tencent_ip_api_key empty placeholder");
    TCHECK(strstr(buf, "\"amap_ip_api_key\": \"\"") != NULL ||
               strstr(buf, "\"amap_ip_api_key\":\"\"") != NULL,
           "T1 amap_ip_api_key empty placeholder");
}

/* ==================== T2: waitpid_eintr() real SIGUSR1 EINTR retry ==================== */
typedef struct {
    pthread_t target;
} KillArg;

static void *killer_thread_fn(void *arg)
{
    KillArg *ka = (KillArg *)arg;
    usleep(30000);
    (void)pthread_kill(ka->target, SIGUSR1);
    usleep(20000);
    (void)pthread_kill(ka->target, SIGUSR1);
    return NULL;
}

static void test_t2_waitpid_eintr_retry(void)
{
    g_usr1_hits = 0;
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = usr1_handler;
    sa.sa_flags = 0; /* Deliberately NO SA_RESTART to force real EINTR */
    sigemptyset(&sa.sa_mask);
    TCHECK(sigaction(SIGUSR1, &sa, &old_sa) == 0, "T2 install SIGUSR1 without SA_RESTART");

    pid_t child = fork();
    TCHECK(child >= 0, "T2 fork sleeper child");
    if (child == 0) {
        usleep(120000);
        _exit(42);
    }
    KillArg ka = { .target = pthread_self() };
    pthread_t tid;
    TCHECK(pthread_create(&tid, NULL, killer_thread_fn, &ka) == 0, "T2 start SIGUSR1 thread");

    int st = 0;
    pid_t r = waitpid_eintr(child, &st, 0);
    (void)pthread_join(tid, NULL);
    (void)sigaction(SIGUSR1, &old_sa, NULL);

    TCHECK(r == child, "T2 waitpid_eintr retries through EINTR and reaps child");
    TCHECK(WIFEXITED(st) && WEXITSTATUS(st) == 42, "T2 child exit code preserved == 42");
    TCHECK(g_usr1_hits >= 1, "T2 at least one SIGUSR1 delivered during waitpid");
}

/* ==================== T3: MNLD_REBOOT(1) AGPS/SUPL replay & privacy block ==================== */
static void test_t3_runner_reboot_replay(const char *td)
{
    char dir[256], sock_name[100];
    snprintf(dir, sizeof(dir), "%s/t3_replay", td);
    (void)mkdir(dir, 0700);
    snprintf(sock_name, sizeof(sock_name), "dijun_b43_5_t3_%d", (int)getpid());
    int hfd = bind_abstract_dgram(sock_name);
    TCHECK(hfd >= 0, "T3 bind abstract hal2mnl dgram");
    if (hfd < 0) return;

    int sp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
           "T3 socketpair client");

    RunnerCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.data_dir = dir;
    cfg.hal2mnl_name = sock_name;

    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd = sp[0];
    bs.net_connected = 1u;
    bs.net_available = 1u;
    bs.offline_privacy_mode = 0;

    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_ENABLE, NULL, 0U);
    DijunGnssWireAgnssServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.agnss_type = 1u;
    srv.port = 7275;
    snprintf(srv.host, sizeof(srv.host), "%s", "supl.test.invalid");
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                      (const uint8_t *)&srv, (uint32_t)sizeof(srv));

    DijunGnssWireRefLoc ref;
    memset(&ref, 0, sizeof(ref));
    ref.mcc = 460u;
    ref.mnc = 1u;
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_REF_LOCATION,
                      (const uint8_t *)&ref, (uint32_t)sizeof(ref));

    DijunGnssWireSetId sid;
    memset(&sid, 0, sizeof(sid));
    sid.setid_type = 1u;
    snprintf(sid.setid, sizeof(sid.setid), "%s", "000000000000000");
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_SET_ID,
                      (const uint8_t *)&sid, (uint32_t)sizeof(sid));
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_START, NULL, 0U);

    int cmds[32];
    size_t cnt = 0U;
    int conn501 = -1;
    drain_dgram_events(hfd, cmds, 32U, &cnt, &conn501);
    TCHECK(has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID),
           "T3 initial ENABLE+AGNSS+START forwards 301/302/303");

    /* Simulate MNLD_REBOOT(1) while online */
    uint8_t rb[16];
    size_t off = 0U;
    (void)mtk_put_int(rb, sizeof(rb), &off, MTK_MNL_WIRE_VERSION);
    (void)mtk_put_int(rb, sizeof(rb), &off, MTK_MNL2HAL_MNLD_REBOOT);
    MtkGnssSvInfoWire sv_s;
    uint8_t sv_buf[64];
    OhosGnssMeasurementInfo meas_s;
    handle_mnl2hal_dgram(&bs, &cfg, rb, off, &sv_s, sv_buf, &meas_s);

    cnt = 0U;
    conn501 = -1;
    drain_dgram_events(hfd, cmds, 32U, &cnt, &conn501);
    TCHECK(bs.mnl2hal_1_reboot_cnt == 1u, "T3 reboot counter incremented");
    TCHECK(has_cmd(cmds, cnt, MTK_HAL2MNL_GPS_INIT) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_GPS_SET_POSITION_MODE) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_GPS_START),
           "T3 MNLD_REBOOT(1) online replays 101 + 301/302/303 + 108 + 102");
    TCHECK(conn501 == 1, "T3 online 501 reports connected=1");

    /* Toggle offline_privacy_mode=1 and simulate second MNLD_REBOOT(1) */
    DijunGnssWirePrivacyMode pm = { .offline_privacy_mode = 1u, .reserved = {0, 0, 0} };
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_PRIVACY_MODE,
                      (const uint8_t *)&pm, (uint32_t)sizeof(pm));
    drain_dgram_events(hfd, cmds, 32U, &cnt, &conn501);

    handle_mnl2hal_dgram(&bs, &cfg, rb, off, &sv_s, sv_buf, &meas_s);
    cnt = 0U;
    conn501 = -1;
    drain_dgram_events(hfd, cmds, 32U, &cnt, &conn501);
    TCHECK(conn501 == 0, "T3 privacy mode 501 masks connected=0");
    TCHECK(!has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               !has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               !has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID),
           "T3 MNLD_REBOOT(1) in offline_privacy_mode=1 blocks 301/302/303 replay");

    /* Direct SET_AGNSS_SERVER(301), SET_REF_LOCATION(302), SET_SET_ID(303) while privacy=1 must ALL be deferred */
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                      (const uint8_t *)&srv, (uint32_t)sizeof(srv));
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_REF_LOCATION,
                      (const uint8_t *)&ref, (uint32_t)sizeof(ref));
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_SET_ID,
                      (const uint8_t *)&sid, (uint32_t)sizeof(sid));
    cnt = 0U;
    drain_dgram_events(hfd, cmds, 32U, &cnt, NULL);
    TCHECK(!has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               !has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               !has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID),
           "T3 direct 301/302/303 blocked while offline_privacy_mode=1");

    /* Switching privacy back to 0 replays ALL cached AGNSS state (301/302/303) */
    pm.offline_privacy_mode = 0u;
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_PRIVACY_MODE,
                      (const uint8_t *)&pm, (uint32_t)sizeof(pm));
    cnt = 0U;
    drain_dgram_events(hfd, cmds, 32U, &cnt, NULL);
    TCHECK(has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID),
           "T3 clearing offline_privacy_mode replays cached 301/302/303");

    close_client(&bs, cfg.hal2mnl_name);
    TCHECK(bs.has_agnss_server == 0 && bs.has_ref_loc == 0 && bs.has_set_id == 0,
           "T3 close_client clears cached AGNSS state");

    /* R3 P1-3: Idle-state privacy=1 -> cache 301/302/303 -> privacy=0 (still idle) -> ENABLE must deliver all 3 */
    bs.offline_privacy_mode = 1;
    bs.enabled = 0;
    bs.started = 0;
    bs.client_fd = sp[0];
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                      (const uint8_t *)&srv, (uint32_t)sizeof(srv));
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_REF_LOCATION,
                      (const uint8_t *)&ref, (uint32_t)sizeof(ref));
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_SET_ID,
                      (const uint8_t *)&sid, (uint32_t)sizeof(sid));
    cnt = 0U;
    drain_dgram_events(hfd, cmds, 32U, &cnt, NULL);
    TCHECK(!has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               !has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               !has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID),
           "T3b idle privacy=1 blocks direct 301/302/303");
    pm.offline_privacy_mode = 0u;
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_SET_PRIVACY_MODE,
                      (const uint8_t *)&pm, (uint32_t)sizeof(pm));
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_ENABLE, NULL, 0u);
    cnt = 0U;
    drain_dgram_events(hfd, cmds, 32U, &cnt, NULL);
    TCHECK(has_cmd(cmds, cnt, MTK_HAL2MNL_AGPS_SET_SERVER) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_REF_LOCATION) &&
               has_cmd(cmds, cnt, MTK_HAL2MNL_SET_ID),
           "T3b idle privacy 1->0 then ENABLE delivers cached 301/302/303");
    close_client(&bs, cfg.hal2mnl_name);
    TCHECK(bs.has_agnss_server == 0 && bs.has_ref_loc == 0 && bs.has_set_id == 0,
           "T3b close_client clears cached AGNSS state after idle replay");
    close(sp[1]);
    close(hfd);
}

/* ==================== T4: sap_ready DIAG sent strictly after 0x85 ==================== */
static void test_t4_sap_ready_diag_after_meas(const char *td)
{
    char dir[256];
    snprintf(dir, sizeof(dir), "%s/t4_diag_order", td);
    (void)mkdir(dir, 0700);

    int sp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "T4 socketpair");

    RunnerCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.data_dir = dir;
    cfg.hal2mnl_name = "dijun_b43_5_t4_unused";

    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd = sp[0];
    bs.sap_ready = 0u;

    uint8_t *wire = (uint8_t *)calloc(1, sizeof(MnlGnssDataWire));
    uint8_t *dgram = (uint8_t *)calloc(1, sizeof(MnlGnssDataWire) + 64U);
    MtkGnssSvInfoWire *sv_s = (MtkGnssSvInfoWire *)calloc(1, sizeof(*sv_s));
    uint8_t *sv_buf = (uint8_t *)calloc(1, 4096U);
    OhosGnssMeasurementInfo *meas_s = (OhosGnssMeasurementInfo *)calloc(1, sizeof(*meas_s));
    TCHECK(wire && dgram && sv_s && sv_buf && meas_s, "T4 alloc scratch");
    if (!wire || !dgram || !sv_s || !sv_buf || !meas_s) {
        free(wire); free(dgram); free(sv_s); free(sv_buf); free(meas_s);
        close(sp[0]); close(sp[1]);
        return;
    }

    size_t off = 0U;
    (void)mtk_put_int(dgram, sizeof(MnlGnssDataWire) + 64U, &off, MTK_MNL_WIRE_VERSION);
    (void)mtk_put_int(dgram, sizeof(MnlGnssDataWire) + 64U, &off, MTK_MNL2HAL_GNSS_MEASUREMENT);
    (void)mtk_put_binary(dgram, sizeof(MnlGnssDataWire) + 64U, &off, wire, (uint32_t)sizeof(MnlGnssDataWire));

    handle_mnl2hal_dgram(&bs, &cfg, dgram, off, sv_s, sv_buf, meas_s);
    TCHECK(bs.sap_ready == 1u && bs.pending_sap_diag == 1u,
           "T4 sap_ready transitioned to 1 and deferred DIAG flush on meas108");

    DijunGnssFrameHdr h1, h2;
    uint8_t *pay = (uint8_t *)calloc(1, sizeof(OhosGnssMeasurementInfo) + 128U);
    TCHECK(pay != NULL, "T4 alloc rx buf");
    if (pay) {
        int r1 = recv_gnss_frame_to(sp[1], &h1, pay, sizeof(OhosGnssMeasurementInfo) + 128U, 1000);
        TCHECK(r1 == 0 && h1.msg_type == DIJUN_GNSS_EVT_MEASUREMENT,
               "T4 first frame is strictly DIJUN_GNSS_EVT_MEASUREMENT (0x85)");
        TCHECK(recv_gnss_frame_to(sp[1], &h2, pay, sizeof(OhosGnssMeasurementInfo) + 128U, 50) != 0,
               "T4 handle_mnl2hal_dgram itself injects zero stray DIAG frames (preserves b30_t2a)");
        flush_pending_sap_diag(&bs);
        TCHECK(bs.pending_sap_diag == 0u, "T4 flush_pending_sap_diag clears flag");
        int r2 = recv_gnss_frame_to(sp[1], &h2, pay, sizeof(OhosGnssMeasurementInfo) + 128U, 1000);
        DijunGnssWireSidecarDiagV2 dg;
        memset(&dg, 0, sizeof(dg));
        if (r2 == 0 && h2.payload_len >= sizeof(dg)) memcpy(&dg, pay, sizeof(dg));
        TCHECK(r2 == 0 && h2.msg_type == DIJUN_GNSS_EVT_SIDECAR_DIAG && dg.sap_ready == 1u,
               "T4 flushed frame is DIJUN_GNSS_EVT_SIDECAR_DIAG (0x87) with sap_ready=1");

        /* Second meas108 frame must NOT emit a duplicate DIAG */
        handle_mnl2hal_dgram(&bs, &cfg, dgram, off, sv_s, sv_buf, meas_s);
        flush_pending_sap_diag(&bs);
        int r3 = recv_gnss_frame_to(sp[1], &h1, pay, sizeof(OhosGnssMeasurementInfo) + 128U, 1000);
        TCHECK(r3 == 0 && h1.msg_type == DIJUN_GNSS_EVT_MEASUREMENT, "T4 second meas108 forwarded");
        int r4 = recv_gnss_frame_to(sp[1], &h2, pay, sizeof(OhosGnssMeasurementInfo) + 128U, 80);
        TCHECK(r4 != 0, "T4 no duplicate DIAG emitted when already sap_ready=1");
        free(pay);
    }

    free(wire); free(dgram); free(sv_s); free(sv_buf); free(meas_s);
    close(sp[0]); close(sp[1]);
}

/* ==================== T5: Bridge privacy SUPL block & AGNSS/EPO5 status ==================== */
static void run_bridge_case(const char *td, const char *tag, const char *bridge_bin,
                            int priv_mode, int create_all_5_epo, int expect_errno_enoent)
{
    char dir[256], b_sock[320], sc_sock[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], ready_p[320], miss_dev[320];
    char st[4096];
    snprintf(dir, sizeof(dir), "%s/%s", td, tag);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap.ready", dir);
    snprintf(miss_dev, sizeof(miss_dev), "%s/no_such_agnss_dev", dir);
    (void)mkdir(epo_dir, 0755);

    char ptxt[64];
    snprintf(ptxt, sizeof(ptxt), "offline_privacy_mode=%d\n", priv_mode);
    TCHECK(write_text_mode(priv_p, ptxt, 0644) == 0, "T5 priv conf");
    TCHECK(write_text_mode(net_p, "1\n", 0644) == 0, "T5 net state");
    TCHECK(write_text_mode(ready_p, "ready=1\n", 0644) == 0, "T5 sap ready marker");

    char cfg_txt[512];
    snprintf(cfg_txt, sizeof(cfg_txt),
             "{\"enabled\":true,\"qepo_enabled\":false,\"nlp_emit_hw_location\":false,"
             "\"allow_container_assist\":false,\"offline_privacy_mode\":%s,"
             "\"privacy_conf_path\":\"%s\",\"amap_web_key\":\"\",\"xm_sign_key\":\"\","
             "\"tencent_web_key\":\"\",\"baidu_web_ak\":\"\",\"beacondb_api_key\":\"\"}\n",
             priv_mode ? "true" : "false", priv_p);
    TCHECK(write_text_mode(cfg_p, cfg_txt, 0600) == 0, "T5 mock nlp cfg");

    char fpath[384];
    snprintf(fpath, sizeof(fpath), "%s/QEPOHAL.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 4032U, 0644) == 0, "T5 QEPOHAL.DAT");
    if (create_all_5_epo) {
        snprintf(fpath, sizeof(fpath), "%s/EPOHAL.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 72U, 0644) == 0, "T5 EPOHAL.DAT");
        snprintf(fpath, sizeof(fpath), "%s/QEPOTMP_BD.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 72U, 0644) == 0, "T5 QEPOTMP_BD.DAT");
        snprintf(fpath, sizeof(fpath), "%s/QEPOTMP_GA.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 72U, 0644) == 0, "T5 QEPOTMP_GA.DAT");
        snprintf(fpath, sizeof(fpath), "%s/MTKNAVHAL.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 128U, 0644) == 0, "T5 MTKNAVHAL.DAT");
    }

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "T5 mock sidecar listener");

    pid_t pid = fork();
    TCHECK(pid >= 0, "T5 fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", miss_dev, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_b43_5_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "T5 bridge & mock sidecar connected");

    if (cfd >= 0 && sc_cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T5 ENABLE");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5 START");

        int saw_set_agnss = 0;
        DijunGnssFrameHdr hdr;
        uint8_t pay[1024];
        while (recv_gnss_frame_to(sc_cfd, &hdr, pay, sizeof(pay), 250) == 0) {
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER) saw_set_agnss = 1;
        }
        if (priv_mode) {
            TCHECK(saw_set_agnss == 0, "T5 privacy=1 must NOT seed/send SET_AGNSS_SERVER");
            /* R2 P0-1: Direct 301/302/303 during privacy=1 must return -EPERM and NEVER reach sidecar */
            DijunGnssWireAgnssServer srv;
            memset(&srv, 0, sizeof(srv));
            srv.agnss_type = 1u;
            srv.port = 7275;
            snprintf(srv.host, sizeof(srv.host), "supl.example.invalid");
            DijunGnssWireRefLoc ref;
            memset(&ref, 0, sizeof(ref));
            ref.mcc = 460u;
            ref.mnc = 1u;
            DijunGnssWireSetId sid;
            memset(&sid, 0, sizeof(sid));
            sid.setid_type = 1u;
            snprintf(sid.setid, sizeof(sid.setid), "460001234567890");
            TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv, (uint32_t)sizeof(srv)) == 0 &&
                       send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_REF_LOCATION, &ref, (uint32_t)sizeof(ref)) == 0 &&
                       send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_SET_ID, &sid, (uint32_t)sizeof(sid)) == 0,
                   "T5 privacy=1 client sends 301/302/303");
            int ack_eperm = 0;
            for (int k = 0; k < 6; ++k) {
                if (recv_gnss_frame_to(cfd, &hdr, pay, sizeof(pay), 300) != 0) break;
                if (hdr.msg_type == DIJUN_GNSS_EVT_AGPS_ACK && hdr.payload_len >= sizeof(DijunGnssWireAgpsAck)) {
                    DijunGnssWireAgpsAck ack;
                    memcpy(&ack, pay, sizeof(ack));
                    if (ack.status == (int16_t)-EPERM) ack_eperm++;
                }
            }
            TCHECK(ack_eperm == 3, "T5 privacy=1 returns -EPERM ACK for 301/302/303");
            int leaked_301 = 0, leaked_302 = 0, leaked_303 = 0;
            while (recv_gnss_frame_to(sc_cfd, &hdr, pay, sizeof(pay), 200) == 0) {
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER) leaked_301 = 1;
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) leaked_302 = 1;
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) leaked_303 = 1;
            }
            TCHECK(!leaked_301 && !leaked_302 && !leaked_303,
                   "T5 bridge blocks 301/302/303 from reaching sidecar while privacy=1");

            /* Clear privacy=0 -> bridge must replay all three cached 301/302/303 */
            DijunGnssWirePrivacyMode pm_off = { .offline_privacy_mode = 0u, .reserved = {0, 0, 0} };
            TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm_off, (uint32_t)sizeof(pm_off)) == 0,
                   "T5 toggle privacy=0");
            int rep_301 = 0, rep_302 = 0, rep_303 = 0;
            while (recv_gnss_frame_to(sc_cfd, &hdr, pay, sizeof(pay), 300) == 0) {
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER) rep_301 = 1;
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) rep_302 = 1;
                if (hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) rep_303 = 1;
            }
            TCHECK(rep_301 && rep_302 && rep_303,
                   "T5 bridge replays cached 301/302/303 when privacy toggles 1->0");
        } else {
            TCHECK(saw_set_agnss == 1, "T5 privacy=0 seeds and sends SET_AGNSS_SERVER");
        }

        if (create_all_5_epo) {
            TCHECK(wait_status_contains(st_p, "epo_5files_mask=31 ", 1000, st, sizeof(st)) &&
                       strstr(st, "qepo_ready=1 ") != NULL &&
                       strstr(st, "qepo_bd_ready=1 ") != NULL &&
                       strstr(st, "qepo_ga_ready=1 ") != NULL &&
                       strstr(st, "mtknav_ready=1 ") != NULL &&
                       strstr(st, "epo_5diag=RRRRR ") != NULL &&
                       strstr(st, "epo_raw_mask=0 ") != NULL &&
                       strstr(st, "epo_dir_err=0") != NULL,
                   "T5 status reports epo_5files_mask=31 epo_5diag=RRRRR with all 5 files present");
        } else {
            TCHECK(wait_status_contains(st_p, "epo_5files_mask=2 ", 1000, st, sizeof(st)) &&
                       strstr(st, "qepo_ready=1 ") != NULL &&
                       strstr(st, "qepo_bd_ready=0 ") != NULL &&
                       strstr(st, "qepo_ga_ready=0 ") != NULL &&
                       strstr(st, "mtknav_ready=0 ") != NULL &&
                       strstr(st, "epo_5diag=MRMMM ") != NULL &&
                       strstr(st, "epo_raw_mask=0 ") != NULL &&
                       strstr(st, "epo_dir_err=0") != NULL,
                   "T5 status reports epo_5files_mask=2 epo_5diag=MRMMM when only QEPOHAL.DAT exists");
        }
        if (expect_errno_enoent) {
            TCHECK(wait_status_contains(st_p, "agnss_open_errno=-2 ", 1500, st, sizeof(st)) &&
                       strstr(st, "agnss_dev_open=0 ") != NULL &&
                       strstr(st, "agps_ready_cnt=0 ") != NULL &&
                       strstr(st, "agnss_malformed=0 ") != NULL &&
                       strstr(st, "agnss_malf_reason=none ") != NULL &&
                       strstr(st, "agnss_malf_head16=- ") != NULL,
                   "T5 status exposes agnss_dev_open=0 agnss_open_errno=-2 agps_ready_cnt=0 agnss_malformed=0");
        }
    }

    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int st_rc = 0;
    (void)waitpid_eintr(pid, &st_rc, 0);
}

/* R3 P1-3: Idle-state bridge privacy=1 -> 301/302/303 blocked -> privacy=0 (while idle) -> ENABLE/START */
static void run_bridge_idle_privacy_replay_case(const char *td, const char *tag, const char *bridge_bin)
{
    char dir[256], b_sock[320], sc_sock[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], ready_p[320], miss_dev[320];
    snprintf(dir, sizeof(dir), "%s/%s", td, tag);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap.ready", dir);
    snprintf(miss_dev, sizeof(miss_dev), "%s/no_such_agnss_dev", dir);
    (void)mkdir(epo_dir, 0755);

    TCHECK(write_text_mode(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T5i priv conf");
    TCHECK(write_text_mode(net_p, "1\n", 0644) == 0, "T5i net state");
    TCHECK(write_text_mode(ready_p, "ready=1\n", 0644) == 0, "T5i sap ready marker");
    char cfg_txt[512];
    snprintf(cfg_txt, sizeof(cfg_txt),
             "{\"enabled\":true,\"qepo_enabled\":false,\"nlp_emit_hw_location\":false,"
             "\"allow_container_assist\":false,\"offline_privacy_mode\":false,"
             "\"privacy_conf_path\":\"%s\",\"amap_web_key\":\"\",\"xm_sign_key\":\"\","
             "\"tencent_web_key\":\"\",\"baidu_web_ak\":\"\",\"beacondb_api_key\":\"\"}\n",
             priv_p);
    TCHECK(write_text_mode(cfg_p, cfg_txt, 0600) == 0, "T5i mock nlp cfg");

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "T5i mock sidecar listener");
    pid_t pid = fork();
    TCHECK(pid >= 0, "T5i fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", miss_dev, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_b43_5_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "T5i bridge & mock sidecar connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        DijunGnssFrameHdr hdr;
        uint8_t pay[1024];
        /* Stay strictly IDLE (no ENABLE/START sent yet!) */
        DijunGnssWirePrivacyMode pm_on = { .offline_privacy_mode = 1u, .reserved = {0, 0, 0} };
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm_on, (uint32_t)sizeof(pm_on)) == 0,
               "T5i idle privacy=1");
        DijunGnssWireAgnssServer srv;
        memset(&srv, 0, sizeof(srv));
        srv.agnss_type = 1u;
        srv.port = 7275;
        snprintf(srv.host, sizeof(srv.host), "supl.example.invalid");
        DijunGnssWireRefLoc ref;
        memset(&ref, 0, sizeof(ref));
        ref.mcc = 460u;
        ref.mnc = 1u;
        DijunGnssWireSetId sid;
        memset(&sid, 0, sizeof(sid));
        sid.setid_type = 1u;
        snprintf(sid.setid, sizeof(sid.setid), "460001234567890");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv, (uint32_t)sizeof(srv)) == 0 &&
                   send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_REF_LOCATION, &ref, (uint32_t)sizeof(ref)) == 0 &&
                   send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_SET_ID, &sid, (uint32_t)sizeof(sid)) == 0,
               "T5i idle privacy=1 sends 301/302/303");
        int ack_eperm = 0;
        for (int k = 0; k < 6; ++k) {
            if (recv_gnss_frame_to(cfd, &hdr, pay, sizeof(pay), 300) != 0) break;
            if (hdr.msg_type == DIJUN_GNSS_EVT_AGPS_ACK && hdr.payload_len >= sizeof(DijunGnssWireAgpsAck)) {
                DijunGnssWireAgpsAck ack;
                memcpy(&ack, pay, sizeof(ack));
                if (ack.status == (int16_t)-EPERM) ack_eperm++;
            }
        }
        TCHECK(ack_eperm == 3, "T5i idle privacy=1 returns -EPERM for 301/302/303");
        int leaked = 0;
        while (recv_gnss_frame_to(sc_cfd, &hdr, pay, sizeof(pay), 200) == 0) {
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER ||
                hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION ||
                hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) leaked++;
        }
        TCHECK(leaked == 0, "T5i idle privacy=1 leaks zero 301/302/303 to sidecar");

        /* Exit privacy while STILL IDLE, then send ENABLE/START */
        DijunGnssWirePrivacyMode pm_off = { .offline_privacy_mode = 0u, .reserved = {0, 0, 0} };
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm_off, (uint32_t)sizeof(pm_off)) == 0 &&
                   send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0 &&
                   send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0,
               "T5i idle privacy 1->0 then ENABLE/START");
        int got_301 = 0, got_302 = 0, got_303 = 0;
        while (recv_gnss_frame_to(sc_cfd, &hdr, pay, sizeof(pay), 350) == 0) {
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER) got_301 = 1;
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) got_302 = 1;
            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) got_303 = 1;
        }
        TCHECK(got_301 && got_302 && got_303,
               "T5i idle privacy 1->0 -> ENABLE/START delivers all 301/302/303 to sidecar");
    }

    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int st_rc = 0;
    (void)waitpid_eintr(pid, &st_rc, 0);
}

/* b000044 R6-4: epo_5diag URUZR + epo_5files_mask=18 + epo_raw_mask=3
 * (unaligned 1024B EPO.DAT -> U, valid QEPOHAL -> R, unaligned QEPOTMP_BD -> U,
 *  empty QEPOTMP_GA -> Z, promoted valid MTKNAV.DAT -> R) */
static void run_bridge_epo_diag_case(const char *td, const char *tag, const char *bridge_bin)
{
    char dir[256], b_sock[320], sc_sock[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], ready_p[320], miss_dev[320];
    char fpath[384], st[4096];
    snprintf(dir, sizeof(dir), "%s/%s", td, tag);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap.ready", dir);
    snprintf(miss_dev, sizeof(miss_dev), "%s/no_such_agnss_dev", dir);
    (void)mkdir(epo_dir, 0755);

    TCHECK(write_text_mode(priv_p, "offline_privacy_mode=1\n", 0644) == 0, "T5d priv conf");
    TCHECK(write_text_mode(net_p, "1\n", 0644) == 0, "T5d net state");
    TCHECK(write_text_mode(ready_p, "ready=1\n", 0644) == 0, "T5d sap ready");
    char cfg_txt[512];
    snprintf(cfg_txt, sizeof(cfg_txt),
             "{\"enabled\":true,\"qepo_enabled\":false,\"nlp_emit_hw_location\":false,"
             "\"allow_container_assist\":false,\"offline_privacy_mode\":true,"
             "\"privacy_conf_path\":\"%s\",\"amap_web_key\":\"\",\"xm_sign_key\":\"\","
             "\"tencent_web_key\":\"\",\"baidu_web_ak\":\"\",\"beacondb_api_key\":\"\"}\n",
             priv_p);
    TCHECK(write_text_mode(cfg_p, cfg_txt, 0600) == 0, "T5d mock nlp cfg");

    snprintf(fpath, sizeof(fpath), "%s/QEPOHAL.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 4032U, 0644) == 0, "T5d QEPOHAL.DAT");
    snprintf(fpath, sizeof(fpath), "%s/QEPOTMP_BD.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 73U, 0644) == 0, "T5d unaligned QEPOTMP_BD.DAT");
    snprintf(fpath, sizeof(fpath), "%s/QEPOTMP_GA.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 0U, 0644) == 0, "T5d empty QEPOTMP_GA.DAT");
    snprintf(fpath, sizeof(fpath), "%s/EPO.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 1024U, 0644) == 0, "T5d unaligned EPO.DAT");
    snprintf(fpath, sizeof(fpath), "%s/MTKNAV.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 512U, 0644) == 0, "T5d promoted MTKNAV.DAT");

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "T5d listener");
    pid_t pid = fork();
    TCHECK(pid >= 0, "T5d fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", miss_dev, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_b44_1_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "T5d connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T5d ENABLE");
        TCHECK(wait_status_contains(st_p, "epo_5diag=URUZR ", 1500, st, sizeof(st)) &&
                   strstr(st, "epo_5files_mask=18 ") != NULL &&
                   strstr(st, "qepo_ready=1 ") != NULL &&
                   strstr(st, "mtknav_ready=1 ") != NULL &&
                   strstr(st, "epo_raw_mask=3 ") != NULL &&
                   strstr(st, "epo_dir_err=0") != NULL,
               "T5d status exposes epo_5diag=URUZR epo_5files_mask=18 mtknav_ready=1 epo_raw_mask=3");
    }
    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int st_rc = 0;
    (void)waitpid_eintr(pid, &st_rc, 0);
}

/* b000044 R6-4: Live E2E bridge verification for R5 disk layout (EPO.DAT + QEPOHAL.DAT + MTKNAV.DAT
 * + MTKNAV.MD5 -> mask=19, RRMMR, raw_mask=7) and fully promoted 5-file layout (ZERO staging files ->
 * mask=31, RRRRR, raw_mask=63). */
static void run_bridge_epo_promoted_e2e_case(const char *td, const char *tag,
                                             const char *bridge_bin, int all_promoted)
{
    char dir[256], b_sock[320], sc_sock[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], ready_p[320], miss_dev[320];
    char fpath[384], st[4096];
    snprintf(dir, sizeof(dir), "%s/%s", td, tag);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap.ready", dir);
    snprintf(miss_dev, sizeof(miss_dev), "%s/no_such_agnss_dev", dir);
    (void)mkdir(epo_dir, 0755);

    TCHECK(write_text_mode(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T5e priv conf");
    TCHECK(write_text_mode(net_p, "1\n", 0644) == 0, "T5e net state");
    TCHECK(write_text_mode(ready_p, "ready=1\n", 0644) == 0, "T5e sap ready");
    char cfg_txt[512];
    snprintf(cfg_txt, sizeof(cfg_txt),
             "{\"enabled\":true,\"qepo_enabled\":false,\"nlp_emit_hw_location\":false,"
             "\"allow_container_assist\":false,\"offline_privacy_mode\":false,"
             "\"privacy_conf_path\":\"%s\",\"amap_web_key\":\"\",\"xm_sign_key\":\"\","
             "\"tencent_web_key\":\"\",\"baidu_web_ak\":\"\",\"beacondb_api_key\":\"\"}\n",
             priv_p);
    TCHECK(write_text_mode(cfg_p, cfg_txt, 0600) == 0, "T5e mock nlp cfg");

    snprintf(fpath, sizeof(fpath), "%s/EPO.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 69120U, 0644) == 0, "T5e promoted EPO.DAT 69120B");
    snprintf(fpath, sizeof(fpath), "%s/MTKNAV.DAT", epo_dir);
    TCHECK(write_zero_file(fpath, 4096U, 0644) == 0, "T5e promoted MTKNAV.DAT 4096B");
    snprintf(fpath, sizeof(fpath), "%s/MTKNAV.MD5", epo_dir);
    TCHECK(write_zero_file(fpath, 32U, 0644) == 0, "T5e MTKNAV.MD5 32B");
    if (all_promoted) {
        snprintf(fpath, sizeof(fpath), "%s/QEPO.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 6768U, 0644) == 0, "T5e promoted QEPO.DAT 6768B");
        snprintf(fpath, sizeof(fpath), "%s/QEPO_BD.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 2880U, 0644) == 0, "T5e promoted QEPO_BD.DAT 2880B");
        snprintf(fpath, sizeof(fpath), "%s/QEPO_GA.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 2160U, 0644) == 0, "T5e promoted QEPO_GA.DAT 2160B");
    } else {
        snprintf(fpath, sizeof(fpath), "%s/QEPOHAL.DAT", epo_dir);
        TCHECK(write_zero_file(fpath, 6768U, 0644) == 0, "T5e staging QEPOHAL.DAT 6768B");
    }

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "T5e listener");
    pid_t pid = fork();
    TCHECK(pid >= 0, "T5e fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", miss_dev, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_b44_r6_4_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "T5e connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T5e ENABLE");
        if (all_promoted) {
            TCHECK(wait_status_contains(st_p, "epo_5files_mask=31 ", 1500, st, sizeof(st)) &&
                       strstr(st, "epo_5diag=RRRRR ") != NULL &&
                       strstr(st, "epo_raw_mask=63 ") != NULL &&
                       strstr(st, "epo_ready=1 ") != NULL &&
                       strstr(st, "epo_rc=0 ") != NULL &&
                       strstr(st, "epo_bytes=85024 ") != NULL &&
                       strstr(st, "qepo_ready=1 ") != NULL &&
                       strstr(st, "qepo_bd_ready=1 ") != NULL &&
                       strstr(st, "qepo_ga_ready=1 ") != NULL &&
                       strstr(st, "mtknav_ready=1 ") != NULL &&
                       strstr(st, "epo_dir_err=0") != NULL,
                   "T5e all-promoted 5 files (zero staging) -> mask=31 RRRRR raw_mask=63 bytes=85024");
        } else {
            TCHECK(wait_status_contains(st_p, "epo_5files_mask=19 ", 1500, st, sizeof(st)) &&
                       strstr(st, "epo_5diag=RRMMR ") != NULL &&
                       strstr(st, "epo_raw_mask=7 ") != NULL &&
                       strstr(st, "epo_ready=1 ") != NULL &&
                       strstr(st, "epo_rc=0 ") != NULL &&
                       strstr(st, "epo_bytes=79984 ") != NULL &&
                       strstr(st, "qepo_ready=1 ") != NULL &&
                       strstr(st, "qepo_bd_ready=0 ") != NULL &&
                       strstr(st, "qepo_ga_ready=0 ") != NULL &&
                       strstr(st, "mtknav_ready=1 ") != NULL &&
                       strstr(st, "epo_dir_err=0") != NULL,
                   "T5e R5 disk snapshot (EPO.DAT+QEPOHAL+MTKNAV.DAT+MD5) -> mask=19 RRMMR raw_mask=7 bytes=79984");
        }
    }
    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int st_rc = 0;
    (void)waitpid_eintr(pid, &st_rc, 0);
}

/* ==================== T6: location_engine Wi-Fi AP filter & fallback ==================== */
typedef struct {
    char last_url[2560];
    int  calls;
} MockHttpCap;

static int mock_gd_http(const char *url, const char *post_body,
                        const char *content_type, uint32_t timeout_ms,
                        dijun_loc_http_rsp_t *rsp, void *ctx)
{
    (void)post_body; (void)content_type; (void)timeout_ms;
    MockHttpCap *m = (MockHttpCap *)ctx;
    m->calls++;
    snprintf(m->last_url, sizeof(m->last_url), "%s", url ? url : "");
    const char *j = "{\"status\":\"1\",\"result\":{\"location\":\"108.654321,35.123456\",\"radius\":\"45\"}}";
    memset(rsp, 0, sizeof(*rsp));
    rsp->http_status = 200;
    rsp->body = strdup(j);
    rsp->body_len = strlen(j);
    return 0;
}

static int parse_json_num(const char *json, const char *key, double *out)
{
    const char *p = strstr(json, key);
    if (!p) return 0;
    p += strlen(key);
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p) return 0;
    *out = v;
    return 1;
}

static void url_decode_inplace(const char *src, char *dst, size_t cap)
{
    size_t w = 0U;
    for (size_t i = 0U; src[i] != '\0' && w + 1U < cap; ++i) {
        if (src[i] == '%' && src[i + 1] != '\0' && src[i + 2] != '\0') {
            unsigned int v = 0U;
            if (sscanf(src + i + 1, "%2x", &v) == 1) {
                dst[w++] = (char)v;
                i += 2U;
                continue;
            }
        }
        dst[w++] = src[i];
    }
    dst[w] = '\0';
}

static void test_t6_location_ap_filter(const char *td)
{
    char dir[256], vault_p[320], status_p[320], cache_p[320], wifi_p[320], cell_p[320];
    snprintf(dir, sizeof(dir), "%s/t6_loc", td);
    (void)mkdir(dir, 0700);
    snprintf(vault_p, sizeof(vault_p), "%s/keys.json", dir);
    snprintf(status_p, sizeof(status_p), "%s/loc.status", dir);
    snprintf(cache_p, sizeof(cache_p), "%s/ap_cache.tsv", dir);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi.txt", dir);
    snprintf(cell_p, sizeof(cell_p), "%s/cell.txt", dir);

    TCHECK(write_text_mode(vault_p,
                           "{\"amap_web_key\":\"SYNTH_GD_KEY_B43_5\","
                           "\"offline_privacy_mode\":false,\"beacondb_enabled\":false}\n",
                           0600) == 0,
           "T6 write synthetic vault");
    TCHECK(write_text_mode(wifi_p, "", 0644) == 0, "T6 empty wifi file");
    TCHECK(write_text_mode(cell_p, "", 0644) == 0, "T6 empty cell file");

    MockHttpCap cap;
    memset(&cap, 0, sizeof(cap));
    dijun_loc_cfg_t cfg;
    dijun_loc_cfg_defaults(&cfg);
    snprintf(cfg.vault_path, sizeof(cfg.vault_path), "%s", vault_p);
    snprintf(cfg.status_path, sizeof(cfg.status_path), "%s", status_p);
    snprintf(cfg.ap_cache_path, sizeof(cfg.ap_cache_path), "%s", cache_p);
    snprintf(cfg.wifi_scan_path, sizeof(cfg.wifi_scan_path), "%s", wifi_p);
    snprintf(cfg.cell_info_path, sizeof(cfg.cell_info_path), "%s", cell_p);
    cfg.http_fn = mock_gd_http;
    cfg.http_ctx = &cap;

    dijun_loc_engine_t *eng = (dijun_loc_engine_t *)calloc(1, sizeof(*eng));
    TCHECK(eng != NULL, "T6 alloc engine");
    if (!eng) return;
    dijun_loc_engine_init(eng, &cfg);

    /* Case A: 2 strong fixed routers + 1 weak fixed AP (-92 dBm) + 2 hotspots (rand MAC & iPhone) */
    const char *req_mix =
        "{\"op\":\"loc.request\",\"params\":{\"aps\":["
        "{\"bssid\":\"00:11:22:33:44:02\",\"rssi\":-68,\"freq\":2412,\"ssid\":\"Office_2G\"},"
        "{\"bssid\":\"00:11:22:33:44:04\",\"rssi\":-45,\"freq\":5180,\"ssid\":\"Portable\"},"
        "{\"bssid\":\"00:11:22:33:44:03\",\"rssi\":-92,\"freq\":2462,\"ssid\":\"FarRouter\"},"
        "{\"bssid\":\"00:11:22:33:44:05\",\"rssi\":-42,\"freq\":5200,\"ssid\":\"iPhone_Test\"},"
        "{\"bssid\":\"00:11:22:33:44:01\",\"rssi\":-55,\"freq\":5180,\"ssid\":\"Office_5G\"}"
        "],\"cells\":[]}}";
    char rsp[4096];
    int n = dijun_loc_engine_dispatch_ex(eng, req_mix, 1797500000000LL, 10000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":true") != NULL && cap.calls == 1,
           "T6a mixed scan returns online gd fix");

    char dec_url[2560];
    url_decode_inplace(cap.last_url, dec_url, sizeof(dec_url));
    const char *p1 = strstr(dec_url, "00:11:22:33:44:01");
    const char *p2 = strstr(dec_url, "00:11:22:33:44:02");
    TCHECK(p1 != NULL && p2 != NULL && p1 < p2,
           "T6a fixed routers retained in RSSI descending order (-55 before -68)");
    TCHECK(strstr(dec_url, "00:11:22:33:44:04") == NULL &&
               strstr(dec_url, "00:11:22:33:44:05") == NULL &&
               strstr(dec_url, "00:11:22:33:44:03") == NULL,
           "T6a random-MAC hotspot, iPhone SSID hotspot, and weak AP (<-88 dBm) excluded");

    /* Verify single GCJ-02 -> WGS-84 conversion (zero double-shift) */
    double exp_lat = 0.0, exp_lon = 0.0, got_lat = 0.0, got_lon = 0.0;
    dijun_coord_gcj02_to_wgs84(35.123456, 108.654321, &exp_lat, &exp_lon);
    TCHECK(parse_json_num(rsp, "\"latitude\":", &got_lat) &&
               parse_json_num(rsp, "\"longitude\":", &got_lon) &&
               fabs(got_lat - exp_lat) < 1e-6 &&
               fabs(got_lon - exp_lon) < 1e-6,
           "T6a GCJ-02 -> WGS-84 matches single conversion (no double offset)");

    dijun_loc_write_status(eng);
    char st_txt[2048];
    TCHECK(read_text_file(status_p, st_txt, sizeof(st_txt)) > 0 &&
               strstr(st_txt, "nlp_fixed_aps=2 ") != NULL &&
               strstr(st_txt, "nlp_filtered_rand_mac=2") != NULL &&
               strstr(st_txt, "SYNTH_GD_KEY_B43_5") == NULL,
           "T6a status exposes nlp_fixed_aps=2 nlp_filtered_rand_mac=2 with zero key leak");

    n = dijun_loc_engine_dispatch_ex(eng, "{\"op\":\"engine.health\",\"params\":{}}",
                                     1797500001000LL, 11000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"nlp_fixed_aps\":2") != NULL &&
               strstr(rsp, "\"nlp_filtered_rand_mac\":2") != NULL,
           "T6a engine.health exposes nlp_fixed_aps=2 nlp_filtered_rand_mac=2");

    /* Case B: W4 zero-disaster-fallback: < 2 fixed APs MUST keep only SoloFixed & drop random-MAC hotspots */
    memset(&cap, 0, sizeof(cap));
    dijun_loc_engine_init(eng, &cfg);
    const char *req_fb =
        "{\"op\":\"loc.request\",\"params\":{\"aps\":["
        "{\"bssid\":\"00:11:22:33:44:11\",\"rssi\":-48,\"freq\":5180,\"ssid\":\"HotA\"},"
        "{\"bssid\":\"06:11:22:33:44:12\",\"rssi\":-60,\"freq\":2412,\"ssid\":\"HotB\"},"
        "{\"bssid\":\"00:11:22:33:44:10\",\"rssi\":-70,\"freq\":2437,\"ssid\":\"SoloFixed\"}"
        "],\"cells\":[]}}";
    n = dijun_loc_engine_dispatch_ex(eng, req_fb, 1797500002000LL, 12000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":true") != NULL && cap.calls == 1,
           "T6b <2 fixed APs still resolves cleanly via SoloFixed");
    url_decode_inplace(cap.last_url, dec_url, sizeof(dec_url));
    TCHECK(strstr(dec_url, "00:11:22:33:44:10") != NULL &&
               strstr(dec_url, "00:11:22:33:44:11") == NULL &&
               strstr(dec_url, "06:11:22:33:44:12") == NULL,
           "T6b ZERO fallback: randomized-MAC hotspots strictly excluded");
    TCHECK(eng->last_nlp_fixed_aps == 1U && eng->last_nlp_filtered_rand_mac == 2U,
           "T6b counters honestly record fixed=1 rand_filtered=2");

    dijun_loc_engine_zero_secrets(eng);
    free(eng);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <tmp_dir> <host_bridge_bin> <prod_nlp_config_json>\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    const char *bridge_bin = argv[2];
    const char *prod_cfg = argv[3];
    remove_tree(td);
    (void)mkdir(td, 0700);

    int fd0 = count_open_fds();
    test_t1_prod_nlp_config_f6(prod_cfg);
    test_t2_waitpid_eintr_retry();
    test_t3_runner_reboot_replay(td);
    test_t4_sap_ready_diag_after_meas(td);
    run_bridge_case(td, "t5_priv1_mask2", bridge_bin, 1, 0, 0);
    run_bridge_case(td, "t5_priv0_mask31", bridge_bin, 0, 1, 1);
    run_bridge_idle_privacy_replay_case(td, "t5_idle_priv", bridge_bin);
    run_bridge_epo_diag_case(td, "t5_epo_diag", bridge_bin);
    run_bridge_epo_promoted_e2e_case(td, "t5_epo_r5", bridge_bin, 0);
    run_bridge_epo_promoted_e2e_case(td, "t5_epo_prom5", bridge_bin, 1);
    test_t6_location_ap_filter(td);
    int fd1 = count_open_fds();
    TCHECK(fd0 >= 0 && fd1 == fd0, "T7 global fd_delta == 0");

    remove_tree(td);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("test_b000043_gnss_multiconst_supl_and_nlp_ap_filter: pass=%d fail=%d\n", p, f);
    return (f == 0) ? 0 : 1;
}
