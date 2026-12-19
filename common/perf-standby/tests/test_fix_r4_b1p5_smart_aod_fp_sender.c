/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r4_b1p5_smart_aod_fp_sender.c - Alpha R4-B1.5 (R4-08B) 5-Mode Verification Suite
 *
 * Verifies dijun_smart_aod_daemon off-screen / AOD fingerprint glow animation IPC sender:
 *   T1: 32B wire ABI, FOD geometry (720,2502 y=782, r<=110, box [616..824, 2388..2616]),
 *       coordinate scaling, multi-finger rejection, LPWG slot 9 & out-of-range slot safety.
 *   T2: Pure screen-off BTN_INFO(0x152)=1/0, dedup, aod_enabled=0 blind unlock, LPWG slot 9,
 *       and rejection of normal slot 0 MT in pure black OFF state.
 *   T3: AOD active window (DOZE / ACTIVE_1HZ) single-finger MT enter/stay/leave, multi-finger
 *       release, dual-source BTN_INFO+MT dedup, and blind_unlock=0 immunity in AOD.
 *   T4: Strict lit-screen blocking (DRM ON + latched doze=2, bri=0 wake ramp, stale
 *       sensor_als_prox screen_on=0, corrupt sysfs Fail-Closed) + screen-on forced release.
 *   T5: Safety shields (oled_blank.lock empty/1/0/symlink, force_aod_off/unattended_mode,
 *       smart_aod dark pocket vs daylight hover vs nonui_pocket_mode=2, fp_mode.conf
 *       blind_unlock=0 / low_bat_cutoff_pct / missing default / symlink Fail-Closed).
 *   T6: Symmetric release guarantees (SYN_DROPPED, evdev disconnect + multi-evdev isolation,
 *       3000ms client watchdog + latched_until_lift burn-in guard + poll timeout -1 restore,
 *       backward clock Fail-Closed).
 *   T7: Live subprocess dijun_smart_aod_daemon_main() end-to-end FIFO + Unix DGRAM + inotify
 *       oled_blank.lock + POLLHUP + SIGTERM teardown test.
 *   T8: 8-thread x 300 TSan concurrency stress on shared smart_aod_ctx_t + global fd_delta==0.
 *   T9: Self-cancel immunity on composer_vdi DOZE/PRE_ON bri<=327 wake + real-silicon edge cases.
 *   T10: Live BH13 idle CPU regression gate under force_aod_off=1 & aod_enabled=1.
 *   T11: Independent red-team hardening & dual-end #565 composer_vdi protocol parity (aod_enabled=0
 *        unseal/re-seal, pocket pullout clear, 1Hz MINUTE_TICK/DWELL_EXPIRE/KEY_GOTO non-disruption,
 *        poll_evdevs false->true latch clear, >1024 backlog drain, multi-evdev handoff, >63B lock,
 *        mid-press pocket FP_RELEASE-before-POCKET ordering).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_SMART_AOD_DAEMON_HOST_TEST 1

#include "../src/smart_aod/dijun_smart_aod_core.c"
#include "../src/smart_aod/dijun_smart_aod_daemon.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do {                                                        \
    if (cond) {                                                                      \
        atomic_fetch_add(&g_pass, 1);                                                \
    } else {                                                                         \
        atomic_fetch_add(&g_fail, 1);                                                \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg));            \
    }                                                                                \
} while (0)

static void *noop_warmup_thread(void *arg)
{
    (void)arg;
    return NULL;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            if (atoi(de->d_name) == dfd) continue;
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static void mkdir_p(const char *path)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return;
    for (size_t i = 1U; i < (size_t)n; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_rel(const char *root, const char *rel, const char *content)
{
    char full[512];
    int n = snprintf(full, sizeof(full), "%s%s", root, rel);
    if (n <= 0 || (size_t)n >= sizeof(full)) return;
    char *sl = strrchr(full, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(full);
        *sl = '/';
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(content);
        if (len > 0U) {
            ssize_t w = write(fd, content, len);
            (void)w;
        }
        close(fd);
    }
}

static void unlink_rel(const char *root, const char *rel)
{
    char full[512];
    int n = snprintf(full, sizeof(full), "%s%s", root, rel);
    if (n > 0 && (size_t)n < sizeof(full)) {
        (void)unlink(full);
    }
}

static int bind_mock_ipc_sock(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(sun.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    (void)unlink(sock_path);
    if (bind(fd, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void drain_sock(int fd)
{
    struct dijun_aod_ipc_msg m;
    while (recv(fd, &m, sizeof(m), MSG_DONTWAIT) > 0) {}
}

static bool recv_ipc_msg(int fd, struct dijun_aod_ipc_msg *out)
{
    memset(out, 0, sizeof(*out));
    ssize_t n = recv(fd, out, sizeof(*out), MSG_DONTWAIT);
    return (n == (ssize_t)sizeof(*out));
}

static bool recv_ipc_wait(int fd, struct dijun_aod_ipc_msg *out, int timeout_ms)
{
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int prc = poll(&pfd, 1, timeout_ms);
    if (prc <= 0 || (pfd.revents & POLLIN) == 0) return false;
    return recv_ipc_msg(fd, out);
}

static void seed_off_o2s_root(const char *root, int bat_pct)
{
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    char bb[32];
    snprintf(bb, sizeof(bb), "%d\n", bat_pct);
    write_file_rel(root, "/sys/class/power_supply/battery/capacity", bb);
}

static void seed_aod_o2s_root(const char *root, int bat_pct)
{
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "Suspend\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "35\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "35\n");
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    char bb[32];
    snprintf(bb, sizeof(bb), "%d\n", bat_pct);
    write_file_rel(root, "/sys/class/power_supply/battery/capacity", bb);
}

static void seed_lit_o2s_root(const char *root, int bri)
{
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    char bb[32];
    snprintf(bb, sizeof(bb), "%d\n", bri);
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", bb);
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", bb);
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
}

static struct input_event mk_ev(uint16_t type, uint16_t code, int32_t value)
{
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = type;
    ev.code = code;
    ev.value = value;
    return ev;
}

static bool feed_ev(smart_aod_ctx_t *ctx, aod_fp_sender_t *sender,
                    const int ev_fds[SMART_AOD_MAX_EV_FDS],
                    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS],
                    int slot, uint16_t type, uint16_t code, int32_t value, uint64_t now_ms)
{
    struct input_event ev = mk_ev(type, code, value);
    return aod_fp_handle_input_event(ctx, sender, ev_fds, states, slot, &ev, now_ms);
}

static void feed_mt_frame(smart_aod_ctx_t *ctx, aod_fp_sender_t *sender,
                          const int ev_fds[SMART_AOD_MAX_EV_FDS],
                          aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS],
                          int ev_slot, int mt_slot, int32_t tid,
                          int32_t x, int32_t y, uint64_t now_ms)
{
    (void)feed_ev(ctx, sender, ev_fds, states, ev_slot, EV_ABS, ABS_MT_SLOT, mt_slot, now_ms);
    (void)feed_ev(ctx, sender, ev_fds, states, ev_slot, EV_ABS, ABS_MT_TRACKING_ID, tid, now_ms);
    if (tid >= 0) {
        (void)feed_ev(ctx, sender, ev_fds, states, ev_slot, EV_ABS, ABS_MT_POSITION_X, x, now_ms);
        (void)feed_ev(ctx, sender, ev_fds, states, ev_slot, EV_ABS, ABS_MT_POSITION_Y, y, now_ms);
    }
    (void)feed_ev(ctx, sender, ev_fds, states, ev_slot, EV_SYN, SYN_REPORT, 0, now_ms);
}

static void init_mock_ev_arrays(int ev_fds[SMART_AOD_MAX_EV_FDS],
                                aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS],
                                int active_slots)
{
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        ev_fds[i] = (i < active_slots) ? (100 + i) : -1;
        aod_fp_evdev_state_init(&states[i]);
    }
}

/* T1: ABI, FOD geometry, scaling, multi-finger rejection, LPWG slot 9 & out-of-range slots */
static void test_t1_abi_geometry_and_mt_rules(void)
{
    CHECK(sizeof(struct dijun_aod_ipc_msg) == 32U, "T1 dijun_aod_ipc_msg == 32B");
    CHECK((uint16_t)DIJUN_AOD_CMD_FP_PRESS == 8U, "T1 FP_PRESS == 8");
    CHECK((uint16_t)DIJUN_AOD_CMD_FP_RELEASE == 9U, "T1 FP_RELEASE == 9");
    CHECK(DIJUN_SMART_AOD_KEY_FP_BTN_INFO == 0x152U, "T1 BTN_INFO == 0x152 (338)");
    CHECK(aod_fp_run_self_test() == 0, "T1 built-in --self-test returns 0");

    /* Target geometry: center (720, 2502) y=782, r<=110, box [616..824, 2388..2616] */
    CHECK(aod_fp_point_in_target_zone(720, 2502), "T1 center (720,2502) hits");
    CHECK(aod_fp_point_in_target_zone(616, 2388), "T1 box top-left (616,2388) hits");
    CHECK(aod_fp_point_in_target_zone(824, 2388), "T1 box top-right (824,2388) hits");
    CHECK(aod_fp_point_in_target_zone(616, 2616), "T1 box bottom-left (616,2616) hits");
    CHECK(aod_fp_point_in_target_zone(824, 2616), "T1 box bottom-right (824,2616) hits");
    CHECK(aod_fp_point_in_target_zone(610, 2502), "T1 circle left edge (r=110) hits");
    CHECK(aod_fp_point_in_target_zone(830, 2502), "T1 circle right edge (r=110) hits");
    CHECK(!aod_fp_point_in_target_zone(609, 2502), "T1 outside circle left (r=111) misses");
    CHECK(!aod_fp_point_in_target_zone(831, 2502), "T1 outside circle right (r=111) misses");
    CHECK(!aod_fp_point_in_target_zone(615, 2387), "T1 outside top-left misses");
    CHECK(!aod_fp_point_in_target_zone(825, 2617), "T1 outside bottom-right misses");
    CHECK(!aod_fp_point_in_target_zone(720, 2848), "T1 legacy wrong y=2848 strictly misses");
    CHECK(!aod_fp_point_in_target_zone(-1, 2502), "T1 negative x misses");
    CHECK(!aod_fp_point_in_target_zone(1440, 2502), "T1 x==1440 misses");
    CHECK(!aod_fp_point_in_target_zone(720, 3200), "T1 y==3200 misses");

    /* Coordinate scaling */
    CHECK(aod_fp_scale_coord(720, 0, 1439, 1440) == 720, "T1 1:1 x scale");
    CHECK(aod_fp_scale_coord(2502, 0, 3199, 3200) == 2502, "T1 1:1 y scale");
    CHECK(aod_fp_scale_coord(7200, 0, 14399, 1440) == 719, "T1 hi-res 10x x scale");
    CHECK(aod_fp_scale_coord(25020, 0, 31999, 3200) == 2501, "T1 hi-res 10x y scale");
    CHECK(aod_fp_scale_coord(-50, 0, 1439, 1440) == 0, "T1 scale lower clamp");
    CHECK(aod_fp_scale_coord(99999, 0, 1439, 1440) == 1439, "T1 scale upper clamp");

    /* Normal slot 0 + synthetic echo slot 9 stays single-finger; normal slot 0 + slot 1 rejects */
    aod_fp_evdev_state_t es;
    aod_fp_evdev_state_init(&es);
    es.slots[0].active = true; es.slots[0].tracking_id = 1;
    es.slots[0].raw_x = 720; es.slots[0].has_x = true;
    es.slots[0].raw_y = 2502; es.slots[0].has_y = true;
    es.slots[9].active = true; es.slots[9].tracking_id = 9;
    es.slots[9].raw_x = 720; es.slots[9].has_x = true;
    es.slots[9].raw_y = 2502; es.slots[9].has_y = true;
    aod_fp_recompute_slot_mt(&es);
    CHECK(es.mt_fod_hit_aod && !es.mt_fod_hit_lpwg,
          "T1 normal slot 0 + synthetic echo slot 9 remains single-finger AOD hit");

    /* Slot without Y coordinate never false-hits */
    aod_fp_evdev_state_reset_contact(&es);
    es.slots[0].active = true; es.slots[0].tracking_id = 1;
    es.slots[0].raw_x = 720; es.slots[0].has_x = true;
    es.slots[0].has_y = false;
    aod_fp_recompute_slot_mt(&es);
    CHECK(!es.mt_fod_hit_aod, "T1 incomplete X-only slot never false-hits");
}

/* T2: Pure screen-off BTN_INFO=1/0, dedup, aod_enabled=0 blind unlock, LPWG slot 9 vs normal slot 0 */
static void test_t2_screen_off_btn_info_and_dedup(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t2", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_off_o2s_root(root, 85);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t2.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T2 bind mock aod_ipc.sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T2 smart_aod_init");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);

    /* 2a: BTN_INFO=1 -> 1 FP_PRESS(8), duplicate 1 & 2 -> 0 extra, BTN_INFO=0 -> 1 FP_RELEASE(9) */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1000ULL),
          "T2a BTN_INFO=1 emits FP_PRESS");
    struct dijun_aod_ipc_msg msg;
    CHECK(recv_ipc_msg(srv, &msg) && msg.magic == DIJUN_AOD_IPC_MAGIC &&
          msg.version == DIJUN_AOD_IPC_VERSION && msg.cmd == DIJUN_AOD_CMD_FP_PRESS &&
          msg.force_off == 0U && msg.dwell_ms == 0U,
          "T2a received exact 32B DIJUN_AOD_CMD_FP_PRESS(8) force_off=0 dwell_ms=0");
    CHECK(!recv_ipc_msg(srv, &msg), "T2a exactly one packet on BTN_INFO=1");

    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1020ULL),
          "T2a duplicate BTN_INFO=1 suppressed");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 2, 1040ULL),
          "T2a repeat BTN_INFO=2 suppressed");
    CHECK(!recv_ipc_msg(srv, &msg) && sender.dedup_suppressed == 2ULL,
          "T2a zero duplicate IPC on repeated BTN_INFO");

    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1200ULL),
          "T2a BTN_INFO=0 emits FP_RELEASE");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE && msg.force_off == 0U,
          "T2a received exact 32B DIJUN_AOD_CMD_FP_RELEASE(9)");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1250ULL),
          "T2a duplicate BTN_INFO=0 is a no-op");
    CHECK(!recv_ipc_msg(srv, &msg) && !sender.anim_sent, "T2a zero extra release");

    /* 2b: Normal slot 0 MT in pure black OFF does NOT fire; LPWG slot 9 DOES fire */
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 10, 720, 2502, 2000ULL);
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg),
          "T2b normal slot 0 MT ignored in pure black OFF state");
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, -1, 0, 0, 2050ULL);

    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, SMART_AOD_FP_LPWG_SLOT, 99, 720, 2502, 2100ULL);
    CHECK(sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS,
          "T2b LPWG slot 9 in pure black OFF emits FP_PRESS(8)");
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, SMART_AOD_FP_LPWG_SLOT, -1, 0, 0, 2200ULL);
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T2b LPWG slot 9 lift emits FP_RELEASE(9)");

    /* 2c: aod_enabled=0, force_aod_off=0 (AOD clock off, blind unlock on):
     * MUST emit FORCE_OFF(0) prelude -> FP_PRESS(force_off=0, prox_near=0) ->
     * FP_RELEASE(force_off=0) -> FORCE_OFF(1) re-seal so #565 composer_vdi plays glow! */
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=0\nforce_aod_off=0\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0, "T2c reload aod_enabled=0");
    drain_sock(srv);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3000ULL),
          "T2c aod_enabled=0 blind unlock still emits FP_PRESS");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF &&
          msg.force_off == 0U && msg.dwell_ms == 0U,
          "T2c aod_enabled=0 prelude FORCE_OFF(0) unseals composer_vdi v->aod_force_off");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS &&
          msg.force_off == 0U && msg.prox_near == 0U && msg.dwell_ms == 0U,
          "T2c aod_enabled=0 FP_PRESS carries msg.force_off == 0U & prox_near == 0U");
    CHECK(!recv_ipc_msg(srv, &msg), "T2c no unexpected extra press packet");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3100ULL),
          "T2c aod_enabled=0 BTN_INFO=0 emits FP_RELEASE");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE && msg.force_off == 0U,
          "T2c aod_enabled=0 FP_RELEASE received");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U,
          "T2c aod_enabled=0 postlude FORCE_OFF(1) re-seals composer_vdi v->aod_force_off");
    CHECK(!recv_ipc_msg(srv, &msg), "T2c no unexpected extra release packet");

    /* 2d (R4P9-P2): aod.conf enable=0 (DijunControl soft off) must decouple AOD clock from
     * blind-unlock FP_PRESS (aod_enabled=0, force_aod_off=0 -> unseal -> FP_PRESS -> re-seal),
     * whereas aod.conf force_off=1 still sets hard force_aod_off=1 and blocks FP_PRESS! */
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_off=0\nforce_aod_off=0\n");
    write_file_rel(root, "/v/aod.conf", "enable=0\nforce_off=0\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0 &&
          ctx.policy.aod_enabled == 0U && ctx.policy.force_aod_off == 0U,
          "T2d aod.conf enable=0 sets aod_enabled=0 without hard force_aod_off=1");
    drain_sock(srv);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3500ULL),
          "T2d aod.conf enable=0 blind-unlock FP_PRESS succeeds");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 0U,
          "T2d prelude FORCE_OFF(0)");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS && msg.force_off == 0U,
          "T2d FP_PRESS delivered");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3600ULL),
          "T2d aod.conf enable=0 FP_RELEASE succeeds");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE && msg.force_off == 0U,
          "T2d FP_RELEASE delivered");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U,
          "T2d postlude FORCE_OFF(1) re-seals");
    write_file_rel(root, "/v/aod.conf", "force_off=1\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0 && ctx.policy.force_aod_off == 1U,
          "T2d aod.conf force_off=1 still enforces hard force_aod_off=1");
    drain_sock(srv);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3700ULL),
          "T2d aod.conf force_off=1 still blocks FP_PRESS");
    {
        char ac[400];
        snprintf(ac, sizeof(ac), "%s/v/aod.conf", root);
        (void)unlink(ac);
    }

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* T3: AOD active window single-finger MT enter/stay/leave, 2nd-finger release, BTN_INFO+MT dedup */
static void test_t3_aod_mt_fod_and_dual_dedup(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t3", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_aod_o2s_root(root, 70);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\n");
    /* In AOD mode, blind_unlock=0 MUST NOT block FP_PRESS! */
    write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=0\nlow_bat_cutoff_pct=15\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t3.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T3 bind mock aod_ipc.sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T3 smart_aod_init");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);
    struct dijun_aod_ipc_msg msg;

    /* 3a: Touch outside FOD -> drag into FOD -> stay -> BTN_INFO dedup -> drag out */
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 1, 200, 400, 1000ULL);
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg), "T3a outside FOD emits zero IPC");

    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 1, 720, 2502, 1020ULL);
    CHECK(sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS,
          "T3a AOD drag into FOD emits FP_PRESS even with blind_unlock=0");
    CHECK(!recv_ipc_msg(srv, &msg), "T3a exactly one FP_PRESS");

    /* Stay inside box edge & also receive BTN_INFO=1 -> zero duplicate FP_PRESS */
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 1, 824, 2616, 1040ULL);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1050ULL),
          "T3a concurrent BTN_INFO=1 deduplicated");
    CHECK(!recv_ipc_msg(srv, &msg), "T3a zero duplicate FP_PRESS across MT+BTN_INFO");

    /* BTN_INFO=0 while MT still in FOD -> stays active until MT leaves */
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1060ULL),
          "T3a BTN_INFO=0 waits while MT still held in FOD");
    CHECK(sender.anim_sent && !recv_ipc_msg(srv, &msg), "T3a still active");

    /* Drag out of FOD -> immediate FP_RELEASE */
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 1, 200, 2502, 1080ULL);
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T3a drag out of FOD emits FP_RELEASE(9)");
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, -1, 0, 0, 1100ULL);
    CHECK(!recv_ipc_msg(srv, &msg), "T3a lift after drag-out emits no duplicate release");

    /* 3b: Single-finger FOD press -> 2nd finger lands -> multi-finger immediately releases */
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 2, 720, 2502, 2000ULL);
    CHECK(sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS,
          "T3b single-finger FOD press");
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 1, 3, 100, 100, 2020ULL);
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T3b 2nd finger landing triggers immediate FP_RELEASE(9)");
    /* Out-of-range ABS_MT_SLOT=-1 and 15 safely ignored */
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_ABS, ABS_MT_SLOT, 15, 2030ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_ABS, ABS_MT_TRACKING_ID, 99, 2030ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_ABS, ABS_MT_SLOT, -1, 2035ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_ABS, ABS_MT_TRACKING_ID, 99, 2035ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, BTN_TOUCH, 0, 2040ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_SYN, SYN_REPORT, 0, 2040ULL);
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg), "T3b out-of-range slots & BTN_TOUCH=0 clean");

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* T4: Strict lit-screen blocking + corrupt sysfs Fail-Closed + screen-on forced release */
static void test_t4_lit_screen_blocking_and_release(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t4", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_lit_o2s_root(root, 600);
    write_file_rel(root, "/sys/class/power_supply/battery/capacity", "80\n");
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t4.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T4 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T4 init");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);
    struct dijun_aod_ipc_msg msg;

    /* 4a: Normal lit screen (with latched doze=2) blocks BTN_INFO & MT */
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1000ULL),
          "T4a lit screen blocks BTN_INFO=1");
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg) && sender.blocked_screen_on >= 1ULL,
          "T4a zero FP_PRESS on lit screen");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1050ULL);
    CHECK(!recv_ipc_msg(srv, &msg), "T4a zero FP_RELEASE on blocked lit release");

    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 1, 720, 2502, 1100ULL);
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg), "T4a lit screen blocks MT in FOD");
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, -1, 0, 0, 1150ULL);

    /* 4b: Wake ramp (dpms=On + enabled + bri=0 + latched doze=2) & stale sensor screen_on=0 -> BLOCKED */
    seed_lit_o2s_root(root, 0);
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=50.0\nscreen_on=0\n");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1200ULL),
          "T4b wake ramp bri=0 + stale sensor screen_on=0 STILL blocked by authoritative DRM ON");
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg), "T4b zero IPC on wake ramp");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1220ULL);
    unlink_rel(root, "/v/sensor_als_prox.state");

    /* 4c: Active FP_PRESS during OFF -> screen wakes to ON -> immediate FP_RELEASE + latch */
    seed_off_o2s_root(root, 80);
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2000ULL),
          "T4c OFF BTN_INFO=1 starts FP_PRESS");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T4c received FP_PRESS");

    seed_lit_o2s_root(root, 400);
    refresh_als_and_proximity(&ctx);
    CHECK(aod_fp_sync_runtime_guards(&ctx, &sender, ev_fds, states),
          "T4c screen turning ON forces immediate FP_RELEASE");
    CHECK(!sender.anim_sent && sender.latched_until_lift &&
          recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T4c received forced FP_RELEASE on screen ON");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2100ULL);
    CHECK(!sender.latched_until_lift && !recv_ipc_msg(srv, &msg), "T4c lift clears latch with 0 extra IPC");

    /* 4d: Corrupt/empty sysfs -> Fail-Closed blocks FP_PRESS */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "corrupt\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "corrupt\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "bad\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "bad\n");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3000ULL),
          "T4d corrupt sysfs fails closed");
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg), "T4d zero IPC on corrupt sysfs");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3050ULL);

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* T5: oled_blank.lock, force_aod_off, pocket (smart_aod + nonui_pocket_mode=2), fp_mode.conf & low bat */
static void test_t5_safety_shields(const char *base)
{
    char root[320], vdir[360], sock_p[108], lock_p[400], fpm_p[400];
    snprintf(root, sizeof(root), "%s/t5", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(lock_p, sizeof(lock_p), "%s/oled_blank.lock", vdir);
    snprintf(fpm_p, sizeof(fpm_p), "%s/fp_mode.conf", vdir);
    mkdir_p(vdir);
    seed_off_o2s_root(root, 50);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t5.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T5 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T5 init");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);
    struct dijun_aod_ipc_msg msg;

    /* 5a: oled_blank.lock empty, "1\n", symlink -> BLOCKED; "0\n" -> ALLOWED */
    write_file_rel(root, "/v/oled_blank.lock", "");
    CHECK(aod_is_oled_blank_locked(vdir), "T5a empty oled_blank.lock is LOCKED");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1000ULL),
          "T5a empty oled_blank.lock blocks FP_PRESS");
    CHECK(sender.blocked_oled_lock == 1ULL && !recv_ipc_msg(srv, &msg), "T5a zero IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1010ULL);

    write_file_rel(root, "/v/oled_blank.lock", "1\n");
    CHECK(aod_is_oled_blank_locked(vdir), "T5a '1' oled_blank.lock is LOCKED");
    (void)unlink(lock_p);
    CHECK(symlink("/etc/passwd", lock_p) == 0, "T5a create symlink oled_blank.lock");
    CHECK(aod_is_oled_blank_locked(vdir), "T5a symlink oled_blank.lock fails closed as LOCKED");
    (void)unlink(lock_p);

    write_file_rel(root, "/v/oled_blank.lock", "0\n");
    CHECK(!aod_is_oled_blank_locked(vdir), "T5a '0' oled_blank.lock is UNLOCKED");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1100ULL),
          "T5a '0' oled_blank.lock allows FP_PRESS");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T5a FP_PRESS received");
    /* Create lock mid-press -> immediate release */
    write_file_rel(root, "/v/oled_blank.lock", "1\n");
    CHECK(aod_fp_sync_runtime_guards(&ctx, &sender, ev_fds, states),
          "T5a mid-press oled_blank.lock forces immediate FP_RELEASE");
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T5a mid-press lock FP_RELEASE received");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1150ULL);
    (void)unlink(lock_p);

    /* 5b: Pocket occlusion: dark pocket blocks; bright hover (nonui=1) allows; nonui=2 blocks bright hover */
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=1\nambient_lux=1.0\n");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);
    CHECK(smart_aod_is_fp_pocket_blocked(&ctx), "T5b dark pocket blocked");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2000ULL),
          "T5b dark pocket blocks FP_PRESS");
    CHECK(sender.blocked_pocket >= 1ULL && !recv_ipc_msg(srv, &msg), "T5b dark pocket 0 IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2010ULL);

    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=1\nambient_lux=200.0\n");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);
    CHECK(!smart_aod_is_fp_pocket_blocked(&ctx), "T5b daylight hover allowed under nonui_pocket_mode=1");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2100ULL),
          "T5b daylight hover allows FP_PRESS");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T5b hover FP_PRESS");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2120ULL);
    drain_sock(srv);

    write_file_rel(root, "/v/aod_gesture.conf", "aod_enabled=1\nnonui_pocket_mode=2\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0 && smart_aod_get_nonui_pocket_mode(&ctx) == 2U,
          "T5b nonui_pocket_mode=2 loaded from aod_gesture.conf");
    CHECK(smart_aod_is_fp_pocket_blocked(&ctx), "T5b nonui=2 + prox_near=1 blocks even at 200 lux");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2200ULL),
          "T5b nonui=2 blocks FP_PRESS");
    CHECK(!recv_ipc_msg(srv, &msg), "T5b nonui=2 0 IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2210ULL);
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=200.0\n");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    /* 5c: fp_mode.conf blind_unlock=0 & low_bat_cutoff_pct (default 15%, custom 25%, symlink) */
    write_file_rel(root, "/sys/class/power_supply/battery/capacity", "14\n");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3000ULL),
          "T5c default cutoff 15% blocks at 14%");
    CHECK(sender.blocked_low_bat == 1ULL && !recv_ipc_msg(srv, &msg), "T5c low bat 14% 0 IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3010ULL);

    write_file_rel(root, "/sys/class/power_supply/battery/capacity", "15\n");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3100ULL),
          "T5c default cutoff 15% allows at 15%");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T5c 15% FP_PRESS");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3110ULL);
    drain_sock(srv);

    write_file_rel(root, "/v/fp_mode.conf", "# comment\nblind_unlock=0 # user off\nlow_bat_cutoff_pct=25\n");
    write_file_rel(root, "/sys/class/power_supply/battery/capacity", "80\n");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3200ULL),
          "T5c blind_unlock=0 blocks pure screen-off FP_PRESS");
    CHECK(sender.blocked_blind_off == 1ULL && !recv_ipc_msg(srv, &msg), "T5c blind_unlock=0 0 IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3210ULL);

    /* Custom low_bat_cutoff_pct=25 blocks AOD mode at 24% and allows at 25% */
    seed_aod_o2s_root(root, 24);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3300ULL),
          "T5c AOD mode still blocked at 24% < cutoff 25%");
    CHECK(!recv_ipc_msg(srv, &msg), "T5c AOD low bat 24% 0 IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3310ULL);
    seed_aod_o2s_root(root, 25);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3350ULL),
          "T5c AOD mode allowed at 25% even with blind_unlock=0");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T5c AOD 25% FP_PRESS");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3360ULL);
    drain_sock(srv);

    /* Symlink fp_mode.conf -> Fail-Closed blind_unlock=0 */
    (void)unlink(fpm_p);
    CHECK(symlink("/etc/hosts", fpm_p) == 0, "T5c symlink fp_mode.conf");
    aod_fp_mode_conf_t sc;
    aod_fp_parse_mode_conf(vdir, &sc);
    CHECK(sc.blind_unlock == 0, "T5c symlink fp_mode.conf fails closed blind_unlock=0");
    (void)unlink(fpm_p);

    /* 5d: unattended_mode=1 sets force_aod_off=1 -> blocks FP_PRESS */
    seed_off_o2s_root(root, 80);
    write_file_rel(root, "/v/unattended_mode", "1\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0 && ctx.policy.force_aod_off == 1U, "T5d unattended=1");
    drain_sock(srv);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 4000ULL),
          "T5d unattended_mode=1 blocks FP_PRESS");
    CHECK(sender.blocked_force_off >= 1ULL && !recv_ipc_msg(srv, &msg), "T5d unattended 0 IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 4010ULL);

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* T6: SYN_DROPPED, evdev disconnect + multi-evdev isolation, 3000ms watchdog + latch + sleep restore */
static void test_t6_symmetric_release_and_watchdog(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t6", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_off_o2s_root(root, 80);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t6.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T6 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T6 init");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 2);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);
    struct dijun_aod_ipc_msg msg;

    /* Idle tick MUST return -1 (deep-sleep compatible) */
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 10000ULL) == -1,
          "T6 idle tick returns -1 (s2idle / mem deep sleep preserved)");

    /* 6a: SYN_DROPPED releases immediately */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 10000ULL),
          "T6a press before SYN_DROPPED");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T6a FP_PRESS");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_SYN, SYN_DROPPED, 0, 10100ULL),
          "T6a SYN_DROPPED triggers immediate release");
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T6a SYN_DROPPED sent FP_RELEASE");
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 10150ULL) == -1,
          "T6a timeout restored to -1 after SYN_DROPPED");

    /* 6b: Unrelated slot 1 disconnect does NOT cancel slot 0; active slot 0 disconnect DOES release */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 20000ULL),
          "T6b slot 0 press");
    drain_sock(srv);
    ev_fds[1] = -1;
    CHECK(!aod_fp_on_evdev_disconnect(&ctx, &sender, ev_fds, states, 1),
          "T6b unrelated slot 1 disconnect does not cancel slot 0");
    CHECK(sender.anim_sent && !recv_ipc_msg(srv, &msg), "T6b slot 0 still active");

    ev_fds[0] = -1;
    CHECK(aod_fp_on_evdev_disconnect(&ctx, &sender, ev_fds, states, 0),
          "T6b active slot 0 disconnect triggers FP_RELEASE");
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T6b slot 0 disconnect sent FP_RELEASE");

    /* 6c: 3000ms watchdog + latched_until_lift burn-in protection + sleep timeout restore */
    ev_fds[0] = 100;
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 30000ULL),
          "T6c press for 3000ms watchdog test");
    drain_sock(srv);
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 30000ULL) == 3000, "T6c tick@0ms == 3000");
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 31500ULL) == 1500, "T6c tick@1500ms == 1500");
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 32999ULL) == 1, "T6c tick@2999ms == 1");
    CHECK(sender.anim_sent && !recv_ipc_msg(srv, &msg), "T6c still active at 2999ms");

    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 33000ULL) == -1,
          "T6c tick@3000ms fires watchdog and restores -1");
    CHECK(!sender.anim_sent && sender.watchdog_releases == 1ULL && sender.latched_until_lift &&
          recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T6c watchdog emitted FP_RELEASE and latched until lift");

    /* Held finger repeat after watchdog MUST NOT re-trigger FP_PRESS! */
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 2, 33100ULL),
          "T6c held finger after watchdog blocked by latch");
    CHECK(!sender.anim_sent && !recv_ipc_msg(srv, &msg), "T6c zero re-trigger while held");

    /* Lift clears latch cleanly, next fresh press works */
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 33200ULL),
          "T6c lift after watchdog emits no duplicate release");
    CHECK(!sender.latched_until_lift && !recv_ipc_msg(srv, &msg), "T6c latch cleared");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 34000ULL),
          "T6c fresh press after lift works again");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T6c fresh FP_PRESS");

    /* Backward clock Fail-Closed release */
    CHECK(aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 33999ULL) == -1,
          "T6c backward clock fails closed & restores -1");
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T6c backward clock emitted FP_RELEASE");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 34100ULL);

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* T7: Live subprocess dijun_smart_aod_daemon_main() FIFO + DGRAM + inotify lock + POLLHUP + SIGTERM */
static void test_t7_live_daemon_subprocess_e2e(const char *base)
{
    char root[320], vdir[360], in_dir[360], fifo_p[400], sock_p[108], lock_p[400];
    snprintf(root, sizeof(root), "%s/t7", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(in_dir, sizeof(in_dir), "%s/dev/input", root);
    snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/t7.sock", base);
    snprintf(lock_p, sizeof(lock_p), "%s/oled_blank.lock", vdir);

    mkdir_p(vdir);
    mkdir_p(in_dir);
    seed_off_o2s_root(root, 75);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");
    (void)unlink(fifo_p);
    CHECK(mkfifo(fifo_p, 0644) == 0, "T7 mkfifo event0");

    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T7 bind mock IPC socket");
    int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK(wfd >= 0, "T7 open FIFO writer");

    pid_t pid = fork();
    CHECK(pid >= 0, "T7 fork daemon");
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
        int rc = dijun_smart_aod_daemon_main(7, av);
        _exit(rc);
    }

    /* Let daemon open FIFO & enter poll() */
    struct timespec ts_boot = {0, 120000000L};
    (void)nanosleep(&ts_boot, NULL);
    drain_sock(srv);

    /* 7a: BTN_INFO=1 -> FP_PRESS(8), BTN_INFO=0 -> FP_RELEASE(9) */
    struct input_event ev_dn = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
    struct input_event ev_up = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0);
    CHECK(write(wfd, &ev_dn, sizeof(ev_dn)) == (ssize_t)sizeof(ev_dn), "T7a write BTN_INFO=1");
    struct dijun_aod_ipc_msg msg;
    CHECK(recv_ipc_wait(srv, &msg, 1500) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS && msg.force_off == 0U,
          "T7a live daemon emitted FP_PRESS(8)");
    CHECK(write(wfd, &ev_up, sizeof(ev_up)) == (ssize_t)sizeof(ev_up), "T7a write BTN_INFO=0");
    CHECK(recv_ipc_wait(srv, &msg, 1500) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T7a live daemon emitted FP_RELEASE(9)");

    /* 7b: BTN_INFO=1 -> create oled_blank.lock -> inotify triggers immediate FP_RELEASE(9) */
    CHECK(write(wfd, &ev_dn, sizeof(ev_dn)) == (ssize_t)sizeof(ev_dn), "T7b write BTN_INFO=1");
    CHECK(recv_ipc_wait(srv, &msg, 1500) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T7b FP_PRESS(8)");
    write_file_rel(root, "/v/oled_blank.lock", "1\n");
    CHECK(recv_ipc_wait(srv, &msg, 1500) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T7b inotify oled_blank.lock forced immediate FP_RELEASE(9)");
    CHECK(write(wfd, &ev_up, sizeof(ev_up)) == (ssize_t)sizeof(ev_up), "T7b write BTN_INFO=0");
    (void)unlink(lock_p);
    struct timespec ts_settle = {0, 80000000L};
    (void)nanosleep(&ts_settle, NULL);
    drain_sock(srv);

    /* 7c: BTN_INFO=1 -> close FIFO writer (EOF/POLLHUP) -> daemon emits immediate FP_RELEASE(9) */
    CHECK(write(wfd, &ev_dn, sizeof(ev_dn)) == (ssize_t)sizeof(ev_dn), "T7c write BTN_INFO=1");
    CHECK(recv_ipc_wait(srv, &msg, 1500) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T7c FP_PRESS(8)");
    close(wfd);
    wfd = -1;
    CHECK(recv_ipc_wait(srv, &msg, 1500) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T7c evdev FIFO EOF/POLLHUP forced immediate FP_RELEASE(9)");

    /* Clean SIGTERM exit */
    CHECK(kill(pid, SIGTERM) == 0, "T7 send SIGTERM");
    int st = 0;
    pid_t wr = waitpid(pid, &st, 0);
    CHECK(wr == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "T7 live daemon exited 0 on SIGTERM");

    if (wfd >= 0) close(wfd);
    close(srv);
    (void)unlink(sock_p);
    (void)unlink(fifo_p);
}

typedef struct {
    smart_aod_ctx_t *ctx;
    int tid;
} t8_arg_t;

static void *t8_worker(void *raw)
{
    const t8_arg_t *a = (const t8_arg_t *)raw;
    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);

    for (int i = 0; i < 300; ++i) {
        uint64_t ts = 100000ULL + (uint64_t)(a->tid * 10000 + i * 20);
        int m = (a->tid + i) % 4;
        if (m == 0) {
            (void)feed_ev(a->ctx, &sender, ev_fds, states, 0, EV_KEY,
                          DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, ts);
            (void)feed_ev(a->ctx, &sender, ev_fds, states, 0, EV_KEY,
                          DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, ts + 5ULL);
        } else if (m == 1) {
            (void)smart_aod_is_fp_pocket_blocked(a->ctx);
            (void)smart_aod_get_nonui_pocket_mode(a->ctx);
            (void)smart_aod_clear_stale_fp_pocket(a->ctx, true, 0U, true, 80.0f);
        } else if (m == 2) {
            smart_aod_update_env(a->ctx, (uint8_t)(i & 1), (i & 1) ? 0.0f : 80.0f, 0U);
        } else {
            (void)smart_aod_reload_policy(a->ctx);
        }
    }
    if (sender.anim_sent) {
        (void)aod_fp_emit_release(a->ctx, &sender, false);
    }
    return NULL;
}

/* T8: 8-thread x 300 TSan concurrency stress */
static void test_t8_tsan_concurrency(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t8", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_off_o2s_root(root, 80);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");
    write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=1\nlow_bat_cutoff_pct=15\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t8.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T8 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T8 init");

    pthread_t ths[8];
    t8_arg_t args[8];
    for (int t = 0; t < 8; ++t) {
        args[t].ctx = &ctx;
        args[t].tid = t;
        CHECK(pthread_create(&ths[t], NULL, t8_worker, &args[t]) == 0, "T8 spawn worker");
    }
    for (int t = 0; t < 8; ++t) {
        pthread_join(ths[t], NULL);
    }
    drain_sock(srv);
    CHECK(ctx.ipc_packets_sent >= 100ULL, "T8 concurrent IPC packets delivered cleanly");

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

/* T9: Self-cancel immunity on composer_vdi DOZE/PRE_ON bri<=327 wake + real-silicon edge cases */
static void test_t9_self_cancel_and_edge_cases(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t9", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_off_o2s_root(root, 75);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");
    write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=1\nlow_bat_cutoff_pct=15\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t9.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T9 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T9 init");
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 1);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);
    struct dijun_aod_ipc_msg msg;

    /* 9a: Screen-OFF FP_PRESS -> composer_vdi lights CRTC dpms=On + bri=300 (DIJUN_PRE_ON_ANIM_HW_BL):
     * MUST NOT self-cancel on follow-up SYN_REPORT / watchdog tick / refresh_als_and_proximity_ex! */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1000ULL),
          "T9a OFF BTN_INFO=1 sends FP_PRESS");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T9a received FP_PRESS");
    CHECK(sender.anim_sent && !sender.started_in_aod, "T9a anim_sent=1 started_in_aod=0");

    /* Simulate composer_vdi DOZE wake: card0-DSI-1 dpms=On + enabled=enabled + bri=300 (<= 327) */
    seed_lit_o2s_root(root, 300);
    CHECK(!aod_fp_is_true_screen_on_during_anim(&ctx),
          "T9a composer_vdi own bri=300 wake is NOT treated as true screen-on");
    for (int f = 0; f < 10; ++f) {
        (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_SYN, SYN_REPORT, 0, 1010ULL + (uint64_t)f * 8ULL);
    }
    refresh_als_and_proximity_ex(&ctx, true);
    int rem = aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 1100ULL);
    CHECK(sender.anim_sent && rem == 2900 && !recv_ipc_msg(srv, &msg),
          "T9a animation stays alive across own bri=300 CRTC wake (zero self-cancellation)");
    CHECK(ctx.state != SMART_AOD_STATE_SCREEN_ON, "T9a ctx.state not corrupted to SCREEN_ON");

    /* True unlock screen-on (bri=4096 > 327) -> immediate FP_RELEASE */
    seed_lit_o2s_root(root, 4096);
    CHECK(aod_fp_is_true_screen_on_during_anim(&ctx), "T9a bri=4096 IS true screen-on");
    CHECK(aod_fp_sync_runtime_guards(&ctx, &sender, ev_fds, states),
          "T9a true screen-on bri=4096 immediately releases FP anim");
    CHECK(!sender.anim_sent && sender.latched_until_lift &&
          recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T9a received FP_RELEASE on bri=4096");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1200ULL);
    CHECK(!sender.latched_until_lift && !recv_ipc_msg(srv, &msg), "T9a lift clears latch");

    /* 9b: True screen-on via sensor_als_prox.state screen_on=1 even when bri=200 <= 327 */
    seed_off_o2s_root(root, 75);
    refresh_als_and_proximity(&ctx);
    drain_sock(srv);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2000ULL),
          "T9b FP_PRESS");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS, "T9b recv FP_PRESS");
    seed_lit_o2s_root(root, 200);
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=100.0\nscreen_on=1\n");
    CHECK(aod_fp_is_true_screen_on_during_anim(&ctx),
          "T9b explicit sensor_als_prox screen_on=1 triggers release even at low bri=200");
    CHECK(aod_fp_sync_runtime_guards(&ctx, &sender, ev_fds, states), "T9b sync releases");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE, "T9b recv FP_RELEASE");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2050ULL);
    unlink_rel(root, "/v/sensor_als_prox.state");

    /* 9c: Linux key autorepeat (value=2) must NOT synthesize press when not pressed */
    seed_off_o2s_root(root, 75);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 2, 3000ULL),
          "T9c BTN_INFO autorepeat value=2 ignored when released");
    CHECK(!sender.anim_sent && !states[0].btn_info_down && !recv_ipc_msg(srv, &msg),
          "T9c zero IPC on autorepeat");

    /* 9d: BTN_TOUCH=0 when cur_slot==9 clears slot 0 as well (no stuck slot 0) */
    seed_aod_o2s_root(root, 75);
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 10, 720, 2502, 4000ULL);
    CHECK(sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS,
          "T9d AOD slot0 press");
    /* Switch cur_slot to LPWG slot 9 then emit BTN_TOUCH=0 + SYN_REPORT */
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_ABS, ABS_MT_SLOT, 9, 4010ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, BTN_TOUCH, 0, 4010ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_SYN, SYN_REPORT, 0, 4010ULL);
    CHECK(!states[0].slots[0].active && !sender.anim_sent &&
          recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T9d BTN_TOUCH=0 with cur_slot=9 clears slot 0 and emits FP_RELEASE");

    /* 9e: Live pocket pull-out clears stale pocket_latched & composer_vdi aod_pocket_occluded
     * via POCKET(prox_near=0, force_off=0) before FP_PRESS(prox_near=0); clean follow-up emits only FP_PRESS */
    seed_off_o2s_root(root, 75);
    smart_aod_update_env(&ctx, 1U, 0.0f, 0U); /* stale latched pocket in ctx */
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=80.0\nscreen_on=0\n");
    drain_sock(srv);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 5000ULL),
          "T9e live prox_near=0 overrides stale latched pocket immediately");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_POCKET &&
          msg.prox_near == 0U && msg.force_off == 0U && msg.dwell_ms == 0U,
          "T9e emits POCKET(prox_near=0, force_off=0) to clear composer_vdi aod_pocket_occluded");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS &&
          msg.prox_near == 0U && msg.force_off == 0U,
          "T9e follow-up FP_PRESS carries msg.prox_near == 0U");
    CHECK(!recv_ipc_msg(srv, &msg) && !smart_aod_is_fp_pocket_blocked(&ctx),
          "T9e ctx pocket latch cleared and no extra IPC emitted");
    /* Flip fp_mode.conf blind_unlock=0 mid-press -> immediate release */
    write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=0\nlow_bat_cutoff_pct=15\n");
    CHECK(aod_fp_sync_runtime_guards(&ctx, &sender, ev_fds, states),
          "T9e mid-press blind_unlock=0 forces FP_RELEASE");
    CHECK(!sender.anim_sent && recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_RELEASE,
          "T9e received FP_RELEASE on mid-press blind_unlock=0");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 5050ULL);
    write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=1\nlow_bat_cutoff_pct=15\n");
    /* Clean press (not stale-pocket) MUST emit ONLY 1 FP_PRESS with zero prelude */
    drain_sock(srv);
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 5200ULL),
          "T9e clean press after clear");
    CHECK(recv_ipc_msg(srv, &msg) && msg.cmd == DIJUN_AOD_CMD_FP_PRESS && msg.prox_near == 0U,
          "T9e clean press emits single FP_PRESS with zero prelude");
    CHECK(!recv_ipc_msg(srv, &msg), "T9e clean press zero extra IPC");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 5250ULL);
    drain_sock(srv);
    unlink_rel(root, "/v/sensor_als_prox.state");

    /* 9f: Missing peer socket (s_rc == 0) -> anim_sent stays false, watchdog=-1, latched_until_lift=true */
    smart_aod_update_env(&ctx, 0U, 80.0f, 0U);
    close(srv);
    srv = -1;
    (void)unlink(sock_p);
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 6000ULL),
          "T9f missing peer socket does not start bogus anim_sent");
    CHECK(!sender.anim_sent && sender.send_no_peer == 1ULL && sender.latched_until_lift &&
          aod_fp_sender_tick(&ctx, &sender, ev_fds, states, 6050ULL) == -1,
          "T9f zero bogus watchdog wakeup when peer socket absent");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 6100ULL);
    CHECK(!sender.latched_until_lift, "T9f lift clears latch cleanly");

    /* 9g: inotify IN_MOVED_FROM on oled_blank.lock triggers bit 4U */
    aod_ino_watch_t iw;
    aod_ino_init(&iw, vdir);
    CHECK(iw.fd >= 0 && iw.wd_vendor >= 0, "T9g inotify init");
    char lock_a[400], lock_b[400];
    snprintf(lock_a, sizeof(lock_a), "%s/oled_blank.lock", vdir);
    snprintf(lock_b, sizeof(lock_b), "%s/oled_blank.lock.bak", vdir);
    write_file_rel(root, "/v/oled_blank.lock", "1\n");
    bool dead = false;
    unsigned int fl1 = drain_aod_inotify(&iw, &dead);
    CHECK(!dead && (fl1 & 4U) != 0U, "T9g inotify detects oled_blank.lock create/write");
    CHECK(rename(lock_a, lock_b) == 0, "T9g rename oled_blank.lock away");
    unsigned int fl2 = drain_aod_inotify(&iw, &dead);
    CHECK(!dead && (fl2 & 4U) != 0U, "T9g inotify detects oled_blank.lock IN_MOVED_FROM");
    aod_ino_close(&iw);
    (void)unlink(lock_b);

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
}

/* T10: Live BH13 idle CPU gate under both force_aod_off=1 and aod_enabled=1 with unrelated inotify noise */
static void test_t10_bh13_idle_cpu_regression(const char *base)
{
    for (int mode = 0; mode < 2; ++mode) {
        char root[320], vdir[360], in_dir[360], fifo_p[400], metrics_p[400];
        snprintf(root, sizeof(root), "%s/t10_m%d", base, mode);
        snprintf(vdir, sizeof(vdir), "%s/v", root);
        snprintf(in_dir, sizeof(in_dir), "%s/in", root);
        snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
        snprintf(metrics_p, sizeof(metrics_p), "%s/metrics.txt", root);
        mkdir_p(vdir);
        mkdir_p(in_dir);
        seed_off_o2s_root(root, 80);
        if (mode == 0) {
            write_file_rel(root, "/v/aod.conf", "enable=0\n");
            write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=0\nforce_aod_off=1\n");
        } else {
            write_file_rel(root, "/v/aod.conf", "enable=1\n");
            write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\n");
            write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=1\nlow_bat_cutoff_pct=15\n");
        }
        CHECK(mkfifo(fifo_p, 0644) == 0, "T10 mkfifo event0");
        int keepalive = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(keepalive >= 0, "T10 keepalive open");
        write_file_rel(root, "/in/event9", "REGULAR_FILE_POLL_TRAP\n");

        pid_t pid = fork();
        CHECK(pid >= 0, "T10 fork");
        if (pid == 0) {
            g_stop = 0;
            char *av[] = {
                (char *)"dijun_smart_aod_daemon",
                (char *)"--vendor-dir", vdir,
                (char *)"--sys-root", root,
                (char *)"--input-dir", in_dir,
                (char *)"--metrics-out", metrics_p,
                NULL
            };
            int rc = dijun_smart_aod_daemon_main(9, av);
            _exit(rc);
        }

        /* Inject 6 rounds of unrelated inotify noise over ~900ms */
        for (int r = 0; r < 6; ++r) {
            char tmp_p[400], dst_p[400], nbuf[64];
            snprintf(tmp_p, sizeof(tmp_p), "%s/unrelated_peer.state.tmp", vdir);
            snprintf(dst_p, sizeof(dst_p), "%s/unrelated_peer.state", vdir);
            snprintf(nbuf, sizeof(nbuf), "peer_tick=%d\n", r);
            int fd = open(tmp_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (fd >= 0) {
                ssize_t w = write(fd, nbuf, strlen(nbuf));
                (void)w;
                close(fd);
                (void)rename(tmp_p, dst_p);
            }
            struct timespec ts = { 0, 150000000L };
            (void)nanosleep(&ts, NULL);
        }

        CHECK(kill(pid, SIGTERM) == 0, "T10 SIGTERM");
        int wst = 0;
        CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
              "T10 clean exit rc=0");
        close(keepalive);

        char mbuf[512];
        size_t mlen = 0U;
        CHECK(aod_read_reg_file_safe(metrics_p, mbuf, sizeof(mbuf), &mlen) == 0 && mlen > 0U,
              "T10 read metrics");
        unsigned long long loops = 9999ULL;
        double cpu_ms = 9999.0;
        const char *lp = strstr(mbuf, "loop_iterations=");
        const char *cp = strstr(mbuf, "cpu_time_ms=");
        if (lp) loops = strtoull(lp + 16, NULL, 10);
        if (cp) cpu_ms = strtod(cp + 12, NULL);
        CHECK(loops >= 1ULL && loops <= 5ULL, "T10 loop_iterations <= 5 (zero idle spin)");
        CHECK(cpu_ms < 20.0, "T10 cpu_time_ms < 20ms (<1% CPU)");
    }
}

/* T11: Independent Red-Team Hardening & Dual-End #565 composer_vdi Protocol Parity */
typedef struct {
    uint8_t aod_enabled;
    uint8_t aod_force_off;
    uint8_t aod_pocket_occluded;
    uint8_t aod_timed_out;
    uint8_t aod_active;
    uint8_t powered_on;
    uint8_t power_mode; /* 0=ON, 1=DOZE, 2=DOZE_SUSPEND, 3=OFF */
    uint8_t fp_anim_active;
    uint8_t fp_anim_restore_aod;
    uint8_t fp_anim_restore_off;
    int     fp_start_cnt;
    int     fp_stop_cnt;
    int     disrupted_minute;
    int     disrupted_dwell;
    int     disrupted_tap;
    int     disrupted_pocket;
    int     disrupted_als_prox;
    int     dwell_expire_after_release;
} t11_vdi_sim_t;

static void t11_vdi_apply(t11_vdi_sim_t *v, const struct dijun_aod_ipc_msg *m)
{
    switch (m->cmd) {
    case DIJUN_AOD_CMD_FORCE_OFF:
        if (m->force_off) {
            v->fp_anim_active = 0U;
            v->aod_force_off = 1U;
            v->aod_enabled = 0U;
            v->aod_active = 0U;
            if (v->power_mode == 1U || v->power_mode == 2U) {
                v->powered_on = 0U;
                v->power_mode = 3U;
            }
        } else {
            v->aod_force_off = 0U;
        }
        break;
    case DIJUN_AOD_CMD_POCKET:
    case DIJUN_AOD_CMD_ALS_PROX:
        if (m->force_off) {
            v->fp_anim_active = 0U;
            v->aod_force_off = 1U;
            v->aod_enabled = 0U;
            v->aod_active = 0U;
            break;
        }
        v->aod_pocket_occluded = m->prox_near ? 1U : 0U;
        if (v->aod_pocket_occluded && (v->power_mode == 1U || v->power_mode == 2U)) {
            if (v->fp_anim_active) v->disrupted_pocket++;
            v->aod_active = 0U;
            v->powered_on = 0U;
            v->power_mode = 3U;
            break;
        }
        /* Faithful model of #565 dijun_drm.c:7169-7183: ALS_PROX on timed-out DOZE powers off panel */
        if ((v->power_mode == 1U || v->power_mode == 2U) &&
            (v->aod_force_off || v->aod_timed_out)) {
            if (v->fp_anim_active) v->disrupted_als_prox++;
            v->fp_anim_active = 0U;
            v->aod_active = 0U;
            v->powered_on = 0U;
            v->power_mode = 3U;
        }
        break;
    case DIJUN_AOD_CMD_TAP_WAKE:
        if (m->force_off) { v->aod_force_off = 1U; break; }
        if (v->aod_force_off || v->aod_pocket_occluded) break;
        if (v->fp_anim_active) v->disrupted_tap++;
        v->aod_timed_out = 0U;
        v->aod_active = 1U;
        v->powered_on = 0U;
        v->power_mode = 2U;
        break;
    case DIJUN_AOD_CMD_MINUTE_TICK:
        if (m->force_off) { v->aod_force_off = 1U; break; }
        if ((v->power_mode == 1U || v->power_mode == 2U) && v->aod_active &&
            !v->aod_force_off && !v->aod_pocket_occluded) {
            if (v->fp_anim_active) v->disrupted_minute++;
            v->powered_on = 0U;
            v->power_mode = 2U;
        }
        break;
    case DIJUN_AOD_CMD_DWELL_EXPIRE:
        if (v->power_mode == 1U || v->power_mode == 2U) {
            if (v->fp_anim_active) v->disrupted_dwell++;
            else v->dwell_expire_after_release++;
            v->aod_timed_out = 1U;
            v->aod_active = 0U;
            v->powered_on = 0U;
            v->power_mode = 3U;
        }
        break;
    case DIJUN_AOD_CMD_FP_PRESS:
        if (m->force_off) { v->aod_force_off = 1U; v->fp_anim_active = 0U; break; }
        if (v->powered_on && v->power_mode == 0U) break;
        if (v->aod_force_off || v->aod_pocket_occluded) break;
        v->fp_anim_restore_aod = (v->aod_active || v->power_mode == 1U || v->power_mode == 2U) ? 1U : 0U;
        v->fp_anim_restore_off = (!v->fp_anim_restore_aod && !v->powered_on && v->power_mode == 3U) ? 1U : 0U;
        v->powered_on = 1U;
        v->power_mode = 1U;
        v->fp_anim_active = 1U;
        v->fp_start_cnt++;
        break;
    case DIJUN_AOD_CMD_FP_RELEASE:
        if (v->fp_anim_active) {
            uint8_t want_off = v->fp_anim_restore_off;
            uint8_t want_aod = v->fp_anim_restore_aod;
            v->fp_anim_active = 0U;
            v->fp_anim_restore_aod = 0U;
            v->fp_anim_restore_off = 0U;
            v->fp_stop_cnt++;
            if (want_off) { v->powered_on = 0U; v->power_mode = 3U; }
            else if (want_aod && !v->aod_force_off && !v->aod_pocket_occluded && !v->aod_timed_out) {
                v->powered_on = 0U; v->power_mode = 2U;
            }
        }
        break;
    default:
        break;
    }
}

static void t11_pump_vdi(int srv, t11_vdi_sim_t *v)
{
    struct dijun_aod_ipc_msg m;
    while (recv_ipc_msg(srv, &m)) {
        t11_vdi_apply(v, &m);
    }
}

/* Fork-based live daemon T11 subtests (run before pthreads for TSan safety) */
static void test_t11_live_daemon_redteam(const char *base)
{
    /* T11c: Active 1Hz AOD (tap_dwell=2000ms) + FP_PRESS held across 1Hz tick & dwell expiry + stray KEY_GOTO */
    {
        char root[320], vdir[360], in_dir[360], fifo_p[400], sock_p[108];
        snprintf(root, sizeof(root), "%s/t11c", base);
        snprintf(vdir, sizeof(vdir), "%s/v", root);
        snprintf(in_dir, sizeof(in_dir), "%s/in", root);
        snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
        snprintf(sock_p, sizeof(sock_p), "%s/t11c.sock", base);
        mkdir_p(vdir);
        mkdir_p(in_dir);
        seed_aod_o2s_root(root, 80);
        write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\nsingle_tap_aod_5s=1\ntap_dwell_ms=2000\n");
        (void)unlink(fifo_p);
        CHECK(mkfifo(fifo_p, 0644) == 0, "T11c mkfifo");
        int srv = bind_mock_ipc_sock(sock_p);
        CHECK(srv >= 0, "T11c bind sock");
        int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(wfd >= 0, "T11c open fifo");

        pid_t pid = fork();
        CHECK(pid >= 0, "T11c fork");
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
        struct timespec ts_short = {0, 150000000L};
        (void)nanosleep(&ts_short, NULL);
        t11_vdi_sim_t vdi;
        memset(&vdi, 0, sizeof(vdi));
        vdi.power_mode = 3U;
        t11_pump_vdi(srv, &vdi);

        /* Single-tap enters 1Hz AOD (tap_dwell=2000ms), then press FOD */
        struct input_event tap = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_SINGLE_TAP, 1);
        struct input_event dn  = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
        struct input_event up  = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0);
        CHECK(write(wfd, &tap, sizeof(tap)) == (ssize_t)sizeof(tap), "T11c write KEY_GOTO");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.aod_active == 1U, "T11c AOD activated via KEY_GOTO");

        CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "T11c write BTN_INFO=1");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 1U && vdi.power_mode == 1U, "T11c FP_PRESS active in DOZE");

        /* Hold finger for 2.1s across both 1Hz MINUTE_TICK and 2000ms DWELL_EXPIRE + stray KEY_GOTO */
        struct timespec ts_hold = {2, 100000000L};
        (void)nanosleep(&ts_hold, NULL);
        CHECK(write(wfd, &tap, sizeof(tap)) == (ssize_t)sizeof(tap), "T11c write stray KEY_GOTO during FP");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.disrupted_minute == 0 && vdi.disrupted_dwell == 0 && vdi.disrupted_tap == 0 &&
              vdi.fp_anim_active == 1U && vdi.power_mode == 1U,
              "T11c zero MINUTE_TICK/DWELL_EXPIRE/TAP_WAKE disruption while FP anim active");

        /* Release finger -> FP_RELEASE runs FIRST, then deferred DWELL_EXPIRE cleanly blanks AOD */
        CHECK(write(wfd, &up, sizeof(up)) == (ssize_t)sizeof(up), "T11c write BTN_INFO=0");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 0U && vdi.fp_stop_cnt == 1 &&
              vdi.dwell_expire_after_release == 1 && vdi.power_mode == 3U,
              "T11c clean FP_RELEASE followed by deferred DWELL_EXPIRE -> OFF");

        CHECK(kill(pid, SIGTERM) == 0, "T11c SIGTERM");
        int wst = 0;
        CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "T11c rc=0");
        close(wfd);
        close(srv);
        (void)unlink(sock_p);
        (void)unlink(fifo_p);
    }

    /* T11d: aod_enabled=0 latched_until_lift cleared across poll_evdevs false->true (oled_blank.lock cycle) */
    {
        char root[320], vdir[360], in_dir[360], fifo_p[400], sock_p[108], lock_p[400];
        snprintf(root, sizeof(root), "%s/t11d", base);
        snprintf(vdir, sizeof(vdir), "%s/v", root);
        snprintf(in_dir, sizeof(in_dir), "%s/in", root);
        snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
        snprintf(sock_p, sizeof(sock_p), "%s/t11d.sock", base);
        snprintf(lock_p, sizeof(lock_p), "%s/oled_blank.lock", vdir);
        mkdir_p(vdir);
        mkdir_p(in_dir);
        seed_off_o2s_root(root, 80);
        write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=0\nforce_aod_off=0\n");
        write_file_rel(root, "/v/fp_mode.conf", "blind_unlock=1\nlow_bat_cutoff_pct=15\n");
        (void)unlink(fifo_p);
        CHECK(mkfifo(fifo_p, 0644) == 0, "T11d mkfifo");
        int srv = bind_mock_ipc_sock(sock_p);
        CHECK(srv >= 0, "T11d bind sock");
        int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(wfd >= 0, "T11d open fifo");

        pid_t pid = fork();
        CHECK(pid >= 0, "T11d fork");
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
        struct timespec ts = {0, 140000000L};
        (void)nanosleep(&ts, NULL);
        t11_vdi_sim_t vdi;
        memset(&vdi, 0, sizeof(vdi));
        vdi.power_mode = 3U;
        vdi.aod_force_off = 1U;
        t11_pump_vdi(srv, &vdi);

        struct input_event dn = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
        struct input_event up = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0);
        CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "T11d press1");
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 1U && vdi.aod_force_off == 0U, "T11d press1 active under aod_enabled=0");

        /* Create oled_blank.lock mid-press -> releases & pauses evdev polling */
        write_file_rel(root, "/v/oled_blank.lock", "1\n");
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 0U && vdi.aod_force_off == 1U, "T11d lock stops FP & re-seals aod_force_off");

        /* Lift finger while unpolled, then remove lock */
        CHECK(write(wfd, &up, sizeof(up)) == (ssize_t)sizeof(up), "T11d lift while locked");
        (void)nanosleep(&ts, NULL);
        (void)unlink(lock_p);
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);

        /* Brand new press after unlock MUST succeed (no stuck latched_until_lift!) */
        CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "T11d fresh press2");
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 1U && vdi.fp_start_cnt == 2,
              "T11d fresh press2 after poll_evdevs false->true succeeds");

        CHECK(write(wfd, &up, sizeof(up)) == (ssize_t)sizeof(up), "T11d lift2");
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 0U && vdi.aod_force_off == 1U, "T11d lift2 re-seals aod_force_off");

        CHECK(kill(pid, SIGTERM) == 0, "T11d SIGTERM");
        int wst = 0;
        CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "T11d rc=0");
        close(wfd);
        close(srv);
        (void)unlink(sock_p);
        (void)unlink(fifo_p);
    }

    /* T11h: Mid-press pocket occlusion emits FP_RELEASE strictly BEFORE POCKET(1) */
    {
        char root[320], vdir[360], in_dir[360], fifo_p[400], sock_p[108];
        snprintf(root, sizeof(root), "%s/t11h", base);
        snprintf(vdir, sizeof(vdir), "%s/v", root);
        snprintf(in_dir, sizeof(in_dir), "%s/in", root);
        snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
        snprintf(sock_p, sizeof(sock_p), "%s/t11h.sock", base);
        mkdir_p(vdir);
        mkdir_p(in_dir);
        seed_off_o2s_root(root, 80);
        write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");
        write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=100.0\nscreen_on=0\n");
        (void)unlink(fifo_p);
        CHECK(mkfifo(fifo_p, 0644) == 0, "T11h mkfifo");
        int srv = bind_mock_ipc_sock(sock_p);
        CHECK(srv >= 0, "T11h bind sock");
        int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(wfd >= 0, "T11h open fifo");

        pid_t pid = fork();
        CHECK(pid >= 0, "T11h fork");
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
        struct timespec ts = {0, 140000000L};
        (void)nanosleep(&ts, NULL);
        t11_vdi_sim_t vdi;
        memset(&vdi, 0, sizeof(vdi));
        vdi.power_mode = 3U;
        t11_pump_vdi(srv, &vdi);

        struct input_event dn = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
        CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "T11h press");
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 1U, "T11h FP_PRESS active");

        write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=1\nambient_lux=0.0\nscreen_on=0\n");
        (void)nanosleep(&ts, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.disrupted_pocket == 0 && vdi.fp_anim_active == 0U && vdi.aod_pocket_occluded == 1U,
              "T11h mid-press pocket emits FP_RELEASE strictly before POCKET(1)");

        CHECK(kill(pid, SIGTERM) == 0, "T11h SIGTERM");
        int wst = 0;
        CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "T11h rc=0");
        close(wfd);
        close(srv);
        (void)unlink(sock_p);
        (void)unlink(fifo_p);
    }

    /* T11i (BUG-9): Timed-out AOD (v->aod_timed_out=1) + FP_PRESS + ALS lux crossing 5->2000 lux
     * MUST defer ALS_PROX until after FP_RELEASE so composer_vdi (dijun_drm.c:7173) does not kill FP anim. */
    {
        char root[320], vdir[360], in_dir[360], fifo_p[400], sock_p[108];
        snprintf(root, sizeof(root), "%s/t11i", base);
        snprintf(vdir, sizeof(vdir), "%s/v", root);
        snprintf(in_dir, sizeof(in_dir), "%s/in", root);
        snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
        snprintf(sock_p, sizeof(sock_p), "%s/t11i.sock", base);
        mkdir_p(vdir);
        mkdir_p(in_dir);
        seed_off_o2s_root(root, 80);
        write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\ntap_dwell_ms=2000\n");
        write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=5.0\nscreen_on=0\n");
        (void)unlink(fifo_p);
        CHECK(mkfifo(fifo_p, 0644) == 0, "T11i mkfifo");
        int srv = bind_mock_ipc_sock(sock_p);
        CHECK(srv >= 0, "T11i bind sock");
        int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(wfd >= 0, "T11i open fifo");

        pid_t pid = fork();
        CHECK(pid >= 0, "T11i fork");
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
        struct timespec ts_short = {0, 150000000L};
        (void)nanosleep(&ts_short, NULL);
        t11_vdi_sim_t vdi;
        memset(&vdi, 0, sizeof(vdi));
        vdi.power_mode = 3U;
        vdi.aod_timed_out = 1U;
        t11_pump_vdi(srv, &vdi);

        /* Press FOD -> composer_vdi enters DOZE (bri=300), fp_anim_active=1 with aod_timed_out=1 */
        struct input_event dn = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
        struct input_event up = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0);
        CHECK(write(wfd, &dn, sizeof(dn)) == (ssize_t)sizeof(dn), "T11i press");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.fp_anim_active == 1U && vdi.power_mode == 1U, "T11i FP_PRESS active on timed-out AOD");

        /* Simulate panel bri=300 and ALS lux jump 5.0 -> 2000.0 (crosses LBM->HBM hysteresis!) */
        write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
        write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
        write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "300\n");
        write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=2000.0\nscreen_on=0\n");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.disrupted_als_prox == 0 && vdi.fp_anim_active == 1U && vdi.power_mode == 1U,
              "T11i ALS lux 5->2000 deferred during FP_PRESS (0 ALS_PROX kills)");

        /* Lift finger -> FP_RELEASE stops anim cleanly -> deferred env refresh runs safely afterward */
        CHECK(write(wfd, &up, sizeof(up)) == (ssize_t)sizeof(up), "T11i lift");
        (void)nanosleep(&ts_short, NULL);
        t11_pump_vdi(srv, &vdi);
        CHECK(vdi.disrupted_als_prox == 0 && vdi.fp_anim_active == 0U && vdi.power_mode == 3U,
              "T11i FP_RELEASE stops anim cleanly and restores OFF");

        CHECK(kill(pid, SIGTERM) == 0, "T11i SIGTERM");
        int wst = 0;
        CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "T11i rc=0");
        close(wfd);
        close(srv);
        (void)unlink(sock_p);
        (void)unlink(fifo_p);
    }
}

/* In-process T11 dual-end & boundary hardening regressions */
static void test_t11_redteam_dual_end_and_edges(const char *base)
{
    char root[320], vdir[360], sock_p[108];
    snprintf(root, sizeof(root), "%s/t11", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    mkdir_p(vdir);
    seed_off_o2s_root(root, 80);
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=0\nforce_aod_off=0\npocket_guard=1\n");

    snprintf(sock_p, sizeof(sock_p), "%s/t11.sock", base);
    int srv = bind_mock_ipc_sock(sock_p);
    CHECK(srv >= 0, "T11 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T11 init");
    t11_vdi_sim_t vdi;
    memset(&vdi, 0, sizeof(vdi));
    vdi.power_mode = 3U;
    t11_pump_vdi(srv, &vdi);

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t states[SMART_AOD_MAX_EV_FDS];
    init_mock_ev_arrays(ev_fds, states, 2);
    aod_fp_sender_t sender;
    aod_fp_sender_init(&sender);

    /* T11a: aod_enabled=0 SCREEN_ON->OFF (v->aod_force_off=1) + dark pocket -> pullout -> blind unlock! */
    smart_aod_update_env(&ctx, 0U, 50.0f, 1U);
    smart_aod_update_env(&ctx, 1U, 0.0f, 0U);
    t11_pump_vdi(srv, &vdi);
    vdi.aod_pocket_occluded = 1U;
    CHECK(vdi.aod_force_off == 1U, "T11a composer_vdi has v->aod_force_off=1 from SCREEN_ON->OFF");
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=120.0\nscreen_on=0\n");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 1000ULL),
          "T11a combined aod_enabled=0 + pocket pullout emits FP_PRESS");
    t11_pump_vdi(srv, &vdi);
    CHECK(vdi.aod_pocket_occluded == 0U && vdi.aod_force_off == 0U &&
          vdi.fp_anim_active == 1U && vdi.fp_start_cnt == 1,
          "T11a composer_vdi clears pocket + force_off and starts FP animation");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 1200ULL),
          "T11a BTN_INFO=0 emits FP_RELEASE");
    t11_pump_vdi(srv, &vdi);
    CHECK(vdi.fp_anim_active == 0U && vdi.power_mode == 3U && vdi.aod_force_off == 1U,
          "T11a composer_vdi restores OFF & re-seals aod_force_off=1");
    unlink_rel(root, "/v/sensor_als_prox.state");

    /* T11b: Daylight hover pullout (prox_near=1, lux=200 > exit_max) clears stale pocket on composer_vdi */
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0, "T11b reload aod_enabled=1");
    smart_aod_update_env(&ctx, 1U, 0.0f, 0U);
    t11_pump_vdi(srv, &vdi);
    CHECK(vdi.aod_pocket_occluded == 1U, "T11b composer_vdi latched pocket");
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=1\nambient_lux=200.0\nscreen_on=0\n");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 2000ULL),
          "T11b daylight hover clears stale pocket");
    t11_pump_vdi(srv, &vdi);
    CHECK(vdi.aod_pocket_occluded == 0U && vdi.fp_anim_active == 1U,
          "T11b composer_vdi plays FP anim on daylight hover pullout");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 2100ULL);
    t11_pump_vdi(srv, &vdi);
    unlink_rel(root, "/v/sensor_als_prox.state");

    /* T11e: >1024 stale evdev backlog completely drained by aod_drain_stale_evdevs */
    {
        int pfd[2];
        CHECK(pipe(pfd) == 0, "T11e pipe");
        (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
        (void)fcntl(pfd[1], F_SETFL, O_NONBLOCK);
        struct input_event noise = mk_ev(EV_SYN, SYN_REPORT, 0);
        struct input_event ghost = mk_ev(EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1);
        for (int i = 0; i < 1200; ++i) {
            ssize_t w = write(pfd[1], &noise, sizeof(noise));
            (void)w;
        }
        ssize_t wg = write(pfd[1], &ghost, sizeof(ghost));
        (void)wg;
        int drain_fds[SMART_AOD_MAX_EV_FDS];
        for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) drain_fds[i] = (i == 0) ? pfd[0] : -1;
        aod_drain_stale_evdevs(drain_fds, 1);
        struct input_event rem;
        errno = 0;
        ssize_t left = read(pfd[0], &rem, sizeof(rem));
        CHECK(left < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
              "T11e >1024 stale backlog drained 100% (zero ghost FP_PRESS)");
        close(pfd[0]);
        close(pfd[1]);
    }

    /* T11f: Multi-evdev active_ev_slot handoff + idle slot0 disconnect/SYN_DROPPED + BTN_TOUCH=0 immediate clear */
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3000ULL),
          "T11f slot0 press");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 1, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 3010ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3020ULL);
    t11_pump_vdi(srv, &vdi);
    CHECK(sender.anim_sent && sender.active_ev_slot == 1, "T11f active_ev_slot handed off to slot1");
    CHECK(!feed_ev(&ctx, &sender, ev_fds, states, 0, EV_SYN, SYN_DROPPED, 0, 3030ULL) && sender.anim_sent,
          "T11f idle slot0 SYN_DROPPED does not cancel active slot1");
    ev_fds[0] = -1;
    CHECK(!aod_fp_on_evdev_disconnect(&ctx, &sender, ev_fds, states, 0) && sender.anim_sent,
          "T11f idle slot0 disconnect does not cancel active slot1");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 1, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 3040ULL),
          "T11f slot1 lift emits FP_RELEASE");
    t11_pump_vdi(srv, &vdi);
    CHECK(!sender.anim_sent && vdi.fp_anim_active == 0U, "T11f slot1 release stopped VDI anim");

    /* Atomic BTN_TOUCH=0 + BTN_INFO=0 in AOD clears MT immediately before SYN_REPORT */
    ev_fds[0] = 100;
    seed_aod_o2s_root(root, 80);
    feed_mt_frame(&ctx, &sender, ev_fds, states, 0, 0, 1, 720, 2502, 4000ULL);
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 1, 4005ULL);
    t11_pump_vdi(srv, &vdi);
    CHECK(sender.anim_sent && states[0].mt_fod_hit_aod && states[0].btn_info_down, "T11f AOD MT+BTN_INFO active");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, BTN_TOUCH, 0, 4020ULL);
    CHECK(!states[0].mt_fod_hit_aod && !states[0].mt_fod_hit_lpwg,
          "T11f BTN_TOUCH=0 clears mt_fod_hit immediately");
    CHECK(feed_ev(&ctx, &sender, ev_fds, states, 0, EV_KEY, DIJUN_SMART_AOD_KEY_FP_BTN_INFO, 0, 4020ULL),
          "T11f BTN_INFO=0 immediately emits FP_RELEASE without waiting for SYN_REPORT");
    (void)feed_ev(&ctx, &sender, ev_fds, states, 0, EV_SYN, SYN_REPORT, 0, 4020ULL);
    t11_pump_vdi(srv, &vdi);
    CHECK(!sender.anim_sent && vdi.fp_anim_active == 0U, "T11f atomic release clean");

    /* T11g: oled_blank.lock >63B truncation attack fails closed */
    {
        char big[80];
        big[0] = '0';
        memset(big + 1, ' ', 65);
        big[66] = '1';
        big[67] = '\n';
        big[68] = '\0';
        write_file_rel(root, "/v/oled_blank.lock", big);
        CHECK(aod_is_oled_blank_locked(vdir), "T11g oversized oled_blank.lock >63B fails closed as LOCKED");
        unlink_rel(root, "/v/oled_blank.lock");
    }

    smart_aod_destroy(&ctx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(srv);
    (void)unlink(sock_p);
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] != '/') {
        fprintf(stderr, "Usage: %s <abs_tmp_dir>\n", argv[0]);
        return 2;
    }
    const char *base = argv[1];
    mkdir_p(base);

    /* Run fork-based live daemon subprocesses BEFORE spawning any pthreads (TSan-safe) */
    int fds_pre_fork = count_open_fds();
    test_t7_live_daemon_subprocess_e2e(base);
    test_t10_bh13_idle_cpu_regression(base);
    test_t11_live_daemon_redteam(base);
    int fds_post_fork = count_open_fds();
    CHECK(fds_pre_fork >= 0 && fds_post_fork == fds_pre_fork, "T7+T10+T11 live subprocess fd_delta == 0");

    pthread_t warm;
    if (pthread_create(&warm, NULL, noop_warmup_thread, NULL) == 0) {
        pthread_join(warm, NULL);
    }
    int fds_before = count_open_fds();

    test_t1_abi_geometry_and_mt_rules();
    test_t2_screen_off_btn_info_and_dedup(base);
    test_t3_aod_mt_fod_and_dual_dedup(base);
    test_t4_lit_screen_blocking_and_release(base);
    test_t5_safety_shields(base);
    test_t6_symmetric_release_and_watchdog(base);
    test_t9_self_cancel_and_edge_cases(base);
    test_t11_redteam_dual_end_and_edges(base);
    test_t8_tsan_concurrency(base);

    int fds_after = count_open_fds();
    int fd_delta = (fds_before >= 0 && fds_after >= 0) ? (fds_after - fds_before) : -999;
    CHECK(fd_delta == 0, "global fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("FIX_R4_B1P5_SMART_AOD_FP_SENDER_%s pass=%d fail=%d fd_delta=%d\n",
           (f == 0) ? "PASS" : "FAIL", p, f, fd_delta);
    return (f == 0) ? 0 : 1;
}
