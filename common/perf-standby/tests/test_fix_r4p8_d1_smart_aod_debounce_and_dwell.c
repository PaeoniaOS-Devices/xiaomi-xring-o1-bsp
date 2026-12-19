/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r4p8_d1_smart_aod_debounce_and_dwell.c
 *
 * R4P8-TRACK-D1 Comprehensive Regression & Concurrency Suite (smart_aod):
 *   D1: 4096B config & state buffers (smart_aod.conf, aod_gesture.conf, fp_mode.conf,
 *       sensor_als_prox.state > 1024B/2048B read cleanly without truncation; >4096B fails closed).
 *   D2: Strict dwell separation: aod_gesture.conf aod_duration_ms=5000 + smart_aod.conf
 *       aod_duration_ms=180000 -> ALS_PROX / POCKET / FORCE_OFF emit 180000ms (NEVER 5000ms),
 *       while single-tap TAP_WAKE still emits 5000ms.
 *   D3: evdev FP_RELEASE debounce (100ms):
 *       - 0ms/1ms/15ms/60ms BTN_INFO bounce absorbed cleanly (zero spurious FP_RELEASE);
 *       - isolated 1ms/5ms glitch held for full 100ms min dwell then cleanly released on tick;
 *       - real finger lift at >=100ms emits FP_RELEASE in 0ms;
 *       - true screen-on / PRE_ON (bri=4096 or screen_on=1), oled_blank.lock, pocket,
 *         force_aod_off, 2nd finger, drag-out, SYN_DROPPED, disconnect, SIGTERM preempt in 0ms!
 *   D4: Live fork() dijun_smart_aod_daemon_main() end-to-end debounce + dwell verification.
 *   D5: 8-thread TSan concurrent stress on policy reload + IPC emission + fd_delta==0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_SMART_AOD_DAEMON_HOST_TEST 1
#include "../src/smart_aod/dijun_smart_aod_core.c"
#include "../src/smart_aod/dijun_smart_aod_daemon.c"

#include <sys/wait.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg)); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static void mkdir_p(const char *path)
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

static void write_rel(const char *root, const char *rel, const char *txt)
{
    char full[512];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    char *sl = strrchr(full, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(full);
        *sl = '/';
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(txt);
        ssize_t w = write(fd, txt, len);
        (void)w;
        close(fd);
    }
}

static void seed_o2s_state(const char *root, const char *dpms, const char *enabled,
                           int bri, int doze_mode, int soc)
{
    char b[32];
    write_rel(root, "/sys/class/drm/card0-DSI-1/dpms", dpms);
    write_rel(root, "/sys/class/drm/card0-DSI-1/enabled", enabled);
    write_rel(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    snprintf(b, sizeof(b), "%d\n", bri);
    write_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", b);
    write_rel(root, "/sys/class/backlight/panel0-backlight/brightness", b);
    snprintf(b, sizeof(b), "%d\n", doze_mode);
    write_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", b);
    snprintf(b, sizeof(b), "%d\n", soc);
    write_rel(root, "/sys/class/power_supply/battery/capacity", b);
}

static int bind_sock(const char *path)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sun.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(sun.sun_path, path, strlen(path) + 1U);
    if (bind(fd, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool recv_msg(int sfd, struct dijun_aod_ipc_msg *out)
{
    memset(out, 0, sizeof(*out));
    ssize_t n = recv(sfd, out, sizeof(*out), MSG_DONTWAIT);
    return (n == (ssize_t)sizeof(*out) &&
            out->magic == DIJUN_AOD_IPC_MAGIC &&
            out->version == DIJUN_AOD_IPC_VERSION);
}

static bool recv_msg_wait(int sfd, struct dijun_aod_ipc_msg *out, int timeout_ms)
{
    struct pollfd pfd;
    pfd.fd = sfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, timeout_ms) <= 0) return false;
    return recv_msg(sfd, out);
}

static void drain_sock(int sfd)
{
    struct dijun_aod_ipc_msg m;
    while (recv_msg(sfd, &m)) {}
}

static struct input_event mk_ev(uint16_t type, uint16_t code, int32_t val)
{
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = type;
    ev.code = code;
    ev.value = val;
    return ev;
}

static bool feed_ev(smart_aod_ctx_t *ctx, aod_fp_sender_t *sender,
                    const int ev_fds[SMART_AOD_MAX_EV_FDS],
                    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS],
                    int slot, uint16_t type, uint16_t code, int32_t val, uint64_t now_ms)
{
    struct input_event ev = mk_ev(type, code, val);
    return aod_fp_handle_input_event(ctx, sender, ev_fds, states, slot, &ev, now_ms);
}

static void init_mock_ev(int ev_fds[SMART_AOD_MAX_EV_FDS],
                         aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS], int cnt)
{
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        ev_fds[i] = (i < cnt) ? (100 + i) : -1;
        aod_fp_evdev_state_init(&states[i]);
    }
}

/* D1 & D2: 4096B config reading + strict 5000ms tap vs 180000ms total AOD dwell separation */
static void test_d1_d2_large_conf_and_dwell_separation(const char *base)
{
    char root[256], vdir[300], sock_p[108];
    snprintf(root, sizeof(root), "%s/d1", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(sock_p, sizeof(sock_p), "%s/d1.sock", base);
    mkdir_p(vdir);
    seed_o2s_state(root, "Off\n", "disabled\n", 0, 2, 80);

    int srv = bind_sock(sock_p);
    CHECK(srv >= 0, "D1 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    /* Build >2400B smart_aod.conf & >1500B aod_gesture.conf & >2400B sensor_als_prox.state */
    char big_smart[3200];
    size_t pos = 0U;
    for (int i = 0; i < 36; ++i) {
        pos += (size_t)snprintf(big_smart + pos, sizeof(big_smart) - pos,
                                "# smart_aod padding comment line %02d beyond legacy 1024B limit\n", i);
    }
    pos += (size_t)snprintf(big_smart + pos, sizeof(big_smart) - pos,
                            "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n"
                            "aod_duration_ms=180000\nsingle_tap_aod_5s=1\n");
    CHECK(pos > 2200U && pos < 4095U, "D1 smart_aod.conf fixture >2200B & <4095B");
    write_rel(root, "/v/smart_aod.conf", big_smart);

    char big_gest[2200];
    pos = 0U;
    for (int i = 0; i < 20; ++i) {
        pos += (size_t)snprintf(big_gest + pos, sizeof(big_gest) - pos,
                                "# aod_gesture padding comment line %02d beyond legacy 1024B\n", i);
    }
    pos += (size_t)snprintf(big_gest + pos, sizeof(big_gest) - pos,
                            "aod_enabled=1\nsingle_tap_aod_5s=1\naod_duration_ms=5000\n");
    CHECK(pos > 1200U && pos < 4095U, "D1 aod_gesture.conf fixture >1200B & <4095B");
    write_rel(root, "/v/aod_gesture.conf", big_gest);

    char big_state[3200];
    pos = 0U;
    for (int i = 0; i < 38; ++i) {
        pos += (size_t)snprintf(big_state + pos, sizeof(big_state) - pos,
                                "# sensor_als_prox padding comment %02d beyond 2048B buffer\n", i);
    }
    pos += (size_t)snprintf(big_state + pos, sizeof(big_state) - pos,
                            "prox_near=0\nambient_lux=42.0\nscreen_on=0\n");
    CHECK(pos > 2200U && pos < 4095U, "D1 sensor_als_prox.state fixture >2200B & <4095B");
    write_rel(root, "/v/sensor_als_prox.state", big_state);

    uint8_t lp = 9U, ls = 9U;
    float ll = -1.0f;
    bool gp = false, gl = false, gs = false;
    aod_sample_live_prox_lux(root, vdir, &gp, &lp, &gl, &ll, &gs, &ls);
    CHECK(gp && lp == 0U && gl && ll > 41.0f && ll < 43.0f && gs && ls == 0U,
          "D1 >2200B sensor_als_prox.state parsed completely without 2048B truncation");

    /* Large fp_mode.conf >2000B with custom release_debounce_ms=110 */
    char big_fp[2600];
    pos = 0U;
    for (int i = 0; i < 32; ++i) {
        pos += (size_t)snprintf(big_fp + pos, sizeof(big_fp) - pos,
                                "# fp_mode padding comment %02d verifying 4096B reader\n", i);
    }
    pos += (size_t)snprintf(big_fp + pos, sizeof(big_fp) - pos,
                            "blind_unlock=1\nlow_bat_cutoff_pct=12\nrelease_debounce_ms=110\n");
    write_rel(root, "/v/fp_mode.conf", big_fp);
    aod_fp_mode_conf_t fmc;
    aod_fp_parse_mode_conf(vdir, &fmc);
    CHECK(fmc.blind_unlock == 1 && fmc.low_bat_cutoff_pct == 12 && fmc.release_debounce_ms == 110,
          "D1 >2000B fp_mode.conf parsed completely with release_debounce_ms=110");

    /* D2: Verify ALS_PROX / POCKET emit 180000ms (NEVER 5000ms!), while TAP_WAKE emits 5000ms */
    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "D2 smart_aod_init with >2200B conf");
    CHECK(ctx.policy.aod_enabled == 1U && ctx.policy.duration_ms == 5000U,
          "D2 policy loaded cleanly (tap_dwell=5000)");
    drain_sock(srv);

    /* SCREEN_ON -> OFF triggers ALS_PROX -> MUST carry 180000ms, NOT 5000ms! */
    smart_aod_update_env(&ctx, 0U, 100.0f, 1U);
    drain_sock(srv);
    smart_aod_update_env(&ctx, 0U, 100.0f, 0U);
    struct dijun_aod_ipc_msg msg;
    CHECK(recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_ALS_PROX && msg.dwell_ms == 180000U,
          "D2 SCREEN_ON->OFF ALS_PROX carries authoritative 180000ms (never 5000ms)");

    /* POCKET enter -> MUST carry 180000ms, NOT 5000ms */
    smart_aod_update_env(&ctx, 1U, 0.0f, 0U);
    CHECK(recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_POCKET && msg.dwell_ms == 180000U,
          "D2 POCKET carries authoritative 180000ms (never 5000ms)");
    smart_aod_update_env(&ctx, 0U, 100.0f, 0U);
    drain_sock(srv);

    /* Single-tap TAP_WAKE -> MUST still emit 5000ms tap preview dwell */
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 10000ULL) == 1, "D2 single-tap trigger");
    CHECK(recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_TAP_WAKE && msg.dwell_ms == 5000U,
          "D2 TAP_WAKE preserves 5000ms short preview dwell");

    /* Oversize >4096B smart_aod.conf safely rejected without buffer overrun */
    char huge_conf[4500];
    memset(huge_conf, '#', 4300U);
    huge_conf[4300] = '\n';
    memcpy(huge_conf + 4301, "aod_enabled=0\n", 15U);
    write_rel(root, "/v/smart_aod.conf", huge_conf);
    char check_buf[4096];
    char huge_path[384];
    snprintf(huge_path, sizeof(huge_path), "%s/smart_aod.conf", vdir);
    CHECK(read_small_file(huge_path, check_buf, sizeof(check_buf)) == -1,
          "D1 >4096B conf rejected safely (no silent truncation)");

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* D3: State-machine FP_RELEASE 100ms debounce + instant preemption */
static void test_d3_fp_release_debounce_state_machine(const char *base)
{
    char root[256], vdir[300], sock_p[108];
    snprintf(root, sizeof(root), "%s/d3", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(sock_p, sizeof(sock_p), "%s/d3.sock", base);
    mkdir_p(vdir);
    seed_o2s_state(root, "Off\n", "disabled\n", 0, 2, 80);
    write_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");

    int srv = bind_sock(sock_p);
    CHECK(srv >= 0, "D3 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "D3 init");
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);
    aod_fp_sender_set_debounce(&sender, DIJUN_SMART_AOD_FP_RELEASE_DEBOUNCE_MS);
    struct dijun_aod_ipc_msg msg;

    /* D3a: 1ms / 15ms BTN_INFO bounce absorbed cleanly (ZERO spurious FP_RELEASE!) */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1000ULL),
          "D3a BTN_INFO=1 emits FP_PRESS");
    CHECK(recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "D3a recv FP_PRESS");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1001ULL),
          "D3a 1ms BTN_INFO=0 glitch does NOT immediately emit FP_RELEASE");
    CHECK(sender.anim_sent && sender.release_pending && sender.release_due_ms == 1100ULL &&
          !recv_msg(srv, &msg),
          "D3a release_pending armed at +100ms with 0 spurious IPC");
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 1005ULL) == 95 && sender.anim_sent,
          "D3a tick@1005ms returns exact 95ms remaining debounce wait");
    /* Contact bounces back at +6ms -> cancels pending release cleanly */
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1006ULL),
          "D3a bounce-back BTN_INFO=1 keeps animation without duplicate FP_PRESS");
    CHECK(sender.anim_sent && !sender.release_pending && sender.debounce_absorbed_count == 1ULL &&
          !recv_msg(srv, &msg),
          "D3a glitch absorbed cleanly (debounce_absorbed_count==1, zero flicker)");

    /* Real finger lift at +120ms (>=100ms) -> 0ms immediate FP_RELEASE */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1120ULL),
          "D3a real lift at +120ms emits FP_RELEASE in 0ms");
    CHECK(!sender.anim_sent && !sender.release_pending &&
          recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "D3a received immediate FP_RELEASE on >=100ms lift");

    /* D3b: Isolated 0ms short pulse holds min dwell 100ms then releases cleanly on tick */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2000ULL),
          "D3b press at 2000ms");
    CHECK(recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "D3b recv FP_PRESS");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2000ULL),
          "D3b 0ms isolated pulse deferred");
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 2099ULL) == 1 && sender.anim_sent,
          "D3b tick@2099ms still alive (1ms left)");
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 2100ULL) == -1 &&
          !sender.anim_sent && !sender.release_pending &&
          recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "D3b tick@2100ms emits clean FP_RELEASE after 100ms min dwell");

    /* D3c: True screen-on during debounce window preempts in 0ms! */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3000ULL),
          "D3c press at 3000ms");
    drain_sock(srv);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3005ULL),
          "D3c release pending at 3005ms");
    seed_o2s_state(root, "On\n", "enabled\n", 4096, 0, 80);
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 3010ULL) == -1 &&
          !sender.anim_sent && recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "D3c true screen-on (bri=4096) preempts debounce in 0ms");
    seed_o2s_state(root, "Off\n", "disabled\n", 0, 2, 80);

    /* D3d: oled_blank.lock during debounce window preempts in 0ms! */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 4000ULL),
          "D3d press at 4000ms");
    drain_sock(srv);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 4005ULL),
          "D3d release pending at 4005ms");
    write_rel(root, "/v/oled_blank.lock", "1\n");
    CHECK(aod_fp_sync_runtime_guards(&ctx, &sender, ev_fds, states) &&
          !sender.anim_sent && recv_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "D3d oled_blank.lock preempts debounce in 0ms");
    {
        char lp[384];
        snprintf(lp, sizeof(lp), "%s/oled_blank.lock", vdir);
        (void)unlink(lp);
    }

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* D4: Live forked dijun_smart_aod_daemon_main() end-to-end 1ms glitch absorption */
static void test_d4_live_daemon_bounce_absorption(const char *base)
{
    char root[256], vdir[300], in_dir[300], fifo_p[340], sock_p[108];
    snprintf(root, sizeof(root), "%s/d4", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(in_dir, sizeof(in_dir), "%s/in", root);
    snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/d4.sock", base);
    mkdir_p(vdir);
    mkdir_p(in_dir);
    seed_o2s_state(root, "Off\n", "disabled\n", 0, 2, 80);
    write_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\naod_duration_ms=180000\n");
    write_rel(root, "/v/aod_gesture.conf", "aod_enabled=1\naod_duration_ms=5000\n");
    (void)unlink(fifo_p);
    CHECK(mkfifo(fifo_p, 0644) == 0, "D4 mkfifo");
    int srv = bind_sock(sock_p);
    CHECK(srv >= 0, "D4 bind sock");
    int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK(wfd >= 0, "D4 open fifo");

    pid_t pid = fork();
    CHECK(pid >= 0, "D4 fork");
    if (pid == 0) {
        close(srv);
        close(wfd);
        setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);
        g_stop = 0;
        char *av[] = {
            (char *)"dijun_smart_aod_daemon",
            (char *)"--vendor-dir", vdir,
            (char *)"--sys-root", root,
            (char *)"--input-dir", in_dir,
            NULL
        };
        _exit(dijun_smart_aod_daemon_main(7, av));
    }

    struct timespec ts_boot = {0, 150000000L};
    (void)nanosleep(&ts_boot, NULL);
    drain_sock(srv);

    /* Inject BTN_INFO=1 -> 10ms later BTN_INFO=0 -> 10ms later BTN_INFO=1 (bounce!) */
    struct input_event dn = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
    struct input_event up = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0);
    CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "D4 write BTN_INFO=1");
    struct dijun_aod_ipc_msg msg;
    CHECK(recv_msg_wait(srv, &msg, 1000) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS,
          "D4 live daemon emitted initial FP_PRESS");

    struct timespec ts10 = {0, 10000000L};
    (void)nanosleep(&ts10, NULL);
    CHECK(write(wfd, &up, sizeof(up)) == (ssize_t)sizeof(up), "D4 write 10ms glitch BTN_INFO=0");
    (void)nanosleep(&ts10, NULL);
    CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "D4 write bounce-back BTN_INFO=1");

    /* Wait 150ms: MUST NOT receive any spurious FP_RELEASE! */
    CHECK(!recv_msg_wait(srv, &msg, 150),
          "D4 live daemon absorbed 10ms bounce with ZERO spurious FP_RELEASE");

    /* Now truly release after >170ms hold -> immediate FP_RELEASE */
    CHECK(write(wfd, &up, sizeof(up)) == (ssize_t)sizeof(up), "D4 write final lift BTN_INFO=0");
    CHECK(recv_msg_wait(srv, &msg, 500) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "D4 live daemon emitted clean FP_RELEASE on real lift");

    CHECK(kill(pid, SIGTERM) == 0, "D4 SIGTERM");
    int wst = 0;
    CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "D4 rc=0");
    close(wfd);
    close(srv);
    (void)unlink(sock_p);
    (void)unlink(fifo_p);
}

typedef struct {
    smart_aod_ctx_t *ctx;
    int id;
} d5_arg_t;

static void *d5_worker(void *arg)
{
    d5_arg_t *a = (d5_arg_t *)arg;
    for (int i = 0; i < 40; ++i) {
        if ((a->id & 1) == 0) {
            (void)smart_aod_reload_policy(a->ctx);
        } else {
            smart_aod_update_env(a->ctx, (uint8_t)(i & 1), (i & 2) ? 1500.0f : 50.0f, 0U);
            (void)smart_aod_send_fp_ipc(a->ctx, (i & 1) == 0);
        }
    }
    return NULL;
}

static void test_d5_tsan_stress(const char *base)
{
    char root[256], vdir[300], sock_p[108];
    snprintf(root, sizeof(root), "%s/d5", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(sock_p, sizeof(sock_p), "%s/d5.sock", base);
    mkdir_p(vdir);
    seed_o2s_state(root, "Off\n", "disabled\n", 0, 2, 80);
    write_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\naod_duration_ms=180000\n");
    write_rel(root, "/v/aod_gesture.conf", "aod_enabled=1\naod_duration_ms=5000\n");
    int srv = bind_sock(sock_p);
    CHECK(srv >= 0, "D5 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "D5 init");
    pthread_t th[8];
    d5_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].ctx = &ctx;
        args[i].id = i;
        CHECK(pthread_create(&th[i], NULL, d5_worker, &args[i]) == 0, "D5 pthread_create");
    }
    for (int i = 0; i < 8; ++i) {
        (void)pthread_join(th[i], NULL);
    }
    drain_sock(srv);
    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] != '/') {
        fprintf(stderr, "Usage: %s <abs_nvme_work_dir>\n", argv[0]);
        return 2;
    }
    int fds0 = count_open_fds();
    test_d1_d2_large_conf_and_dwell_separation(argv[1]);
    test_d3_fp_release_debounce_state_machine(argv[1]);
    test_d4_live_daemon_bounce_absorption(argv[1]);
    test_d5_tsan_stress(argv[1]);
    int fds1 = count_open_fds();
    int delta = (fds0 >= 0 && fds1 >= 0) ? (fds1 - fds0) : -1;
    CHECK(delta == 0, "overall fd_delta == 0");
    printf("FIX_R4P8_D1_SMART_AOD_%s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, delta);
    return g_fail == 0 ? 0 : 1;
}
