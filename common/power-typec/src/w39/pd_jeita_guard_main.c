/* SPDX-License-Identifier: Apache-2.0
 * pd_jeita_guard_main.c - CLI & daemon entrypoint for dijun_pd_jeita_guard.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Frozen Linux UAPI netlink ABI (avoids OHOS SDK linux/socket.h sockaddr_storage collision) */
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
#define DIJUN_NETLINK_KOBJECT_UEVENT 15
struct dijun_sockaddr_nl {
    sa_family_t nl_family;
    unsigned short nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};
_Static_assert(sizeof(struct dijun_sockaddr_nl) == 12U, "Linux sockaddr_nl ABI must be 12 bytes");

static volatile sig_atomic_t g_stop = 0;
static int g_sig_pipe[2] = {-1, -1};

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1U;
        ssize_t w = write(g_sig_pipe[1], &b, 1U);
        (void)w;
    }
}

static int open_uevent_socket_nonblock(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, DIJUN_NETLINK_KOBJECT_UEVENT);
    if (fd < 0) return -1;
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct dijun_sockaddr_nl nl;
    memset(&nl, 0, sizeof(nl));
    nl.nl_family = AF_NETLINK;
    nl.nl_groups = 1U; /* kernel uevents */
    if (bind(fd, (struct sockaddr *)&nl, sizeof(nl)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

enum {
    W39_WAKE_NONE = 0,
    W39_WAKE_COALESCE = 1,   /* High-frequency telemetry (power_supply/backlight/drm/perf_daemon.status) */
    W39_WAKE_IMMEDIATE = 2,  /* Policy/config files or USB/Type-C hotplug or LPD/antiburn safety events */
};

#define W39_FD_REOPEN_BACKOFF_MS        15000ULL
#define W39_FD_REOPEN_BACKOFF_MAX_MS    60000ULL
#define W39_IPC_ACCEPT_BACKOFF_INIT_MS  100ULL
#define W39_IPC_ACCEPT_BACKOFF_MAX_MS   5000ULL
#define W39_IPC_ACCEPT_WARN_INTERVAL_MS 5000ULL
#define W39_UEVENT_MAX_BATCH     256U
#define W39_UEVENT_MAX_ENOBUFS   8U
#define W39_INOTIFY_MAX_BATCH    64U

static int uevent_buf_wake_kind(const char *buf, ssize_t len)
{
    /* R4P10 P2-01: strictly bounded NUL-delimited netlink parsing; reject truncated packets */
    if (!buf || len <= 0 || buf[len - 1] != '\0') return W39_WAKE_NONE;
    int kind = W39_WAKE_NONE;
    size_t ulen = (size_t)len;
    size_t off = 0U;
    while (off < ulen) {
        const char *s = buf + off;
        const char *nul = (const char *)memchr(s, '\0', ulen - off);
        if (!nul) return W39_WAKE_NONE;
        size_t slen = (size_t)(nul - s);
        if (strstr(s, "SUBSYSTEM=usb") != NULL ||
            strstr(s, "SUBSYSTEM=typec") != NULL ||
            strstr(s, "SUBSYSTEM=extcon") != NULL ||
            strstr(s, "SUBSYSTEM=sound") != NULL ||
            strstr(s, "SUBSYSTEM=xm_power") != NULL ||
            strstr(s, "mca_event") != NULL ||
            strstr(s, "LPD_STATUS=") != NULL ||
            strstr(s, "POWER_SUPPLY_NTC_ALARM") != NULL ||
            strstr(s, "POWER_SUPPLY_CONNECTOR_TEMP=") != NULL ||
            strstr(s, "POWER_SUPPLY_ADAPTER_RESET_VSAFE0V") != NULL ||
            strstr(s, "POWER_SUPPLY_REVERSE_CHG_STATE=") != NULL ||
            strstr(s, "POWER_SUPPLY_REVERSE_CHG_MODE=") != NULL ||
            strstr(s, "POWER_SUPPLY_REVERSE_FOD=") != NULL ||
            strstr(s, "xr_usb") != NULL) {
            return W39_WAKE_IMMEDIATE;
        }
        if (strstr(s, "power_supply") != NULL ||
            strstr(s, "SUBSYSTEM=backlight") != NULL ||
            strstr(s, "SUBSYSTEM=drm") != NULL) {
            kind = W39_WAKE_COALESCE;
        }
        off += slen + 1U;
    }
    return kind;
}
static int open_guard_inotify_watch(const char *sysroot)
{
    char watch_dir[W39_PATH_MAX];
    if (w39_join_root(watch_dir, sizeof(watch_dir), sysroot, "/data/vendor/dijun") != W39_OK) {
        return -1;
    }
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) return -1;
    if (inotify_add_watch(fd, watch_dir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int inotify_name_wake_kind(const char *name)
{
    if (!name || !name[0]) return W39_WAKE_NONE;
    if (strcmp(name, "unattended_mode") == 0 ||
        strcmp(name, "charging_policy.conf") == 0 ||
        strcmp(name, "charge_policy.cfg") == 0 ||
        strcmp(name, "chg_policy.conf") == 0 ||
        strcmp(name, "revchg_req") == 0 ||
        strcmp(name, "pd_jeita_policy.conf") == 0 ||
        strcmp(name, "typec_otg_drp.conf") == 0 ||
        strcmp(name, "game_bridge.state") == 0) {
        return W39_WAKE_IMMEDIATE;
    }
    if (strcmp(name, "perf_daemon.status") == 0 ||
        strcmp(name, "thermal_scene.state") == 0) {
        return W39_WAKE_COALESCE;
    }
    return W39_WAKE_NONE;
}

static void unlink_ipc_sock_if_socket(const char *sock_path)
{
    if (!sock_path || sock_path[0] == '\0') {
        return;
    }
    struct stat sst;
    if (lstat(sock_path, &sst) == 0 && S_ISSOCK(sst.st_mode)) {
        (void)unlink(sock_path);
    }
}

static uint64_t bump_ipc_reopen_delay_ms(uint64_t cur_ms, uint64_t max_ms)
{
    if (cur_ms >= max_ms) {
        return max_ms;
    }
    uint64_t next_ms = (cur_ms > max_ms / 2ULL) ? max_ms : (cur_ms * 2ULL);
    return (next_ms < cur_ms) ? max_ms : next_ms;
}

static w39_chg_policy_t parse_policy(const char *s)
{
    if (!s) return W39_CHG_POLICY_AUTO;
    if (strcmp(s, "normal") == 0)   return W39_CHG_POLICY_NORMAL;
    if (strcmp(s, "fast90w") == 0)  return W39_CHG_POLICY_FAST90W;
    if (strcmp(s, "dp") == 0 || strcmp(s, "desktop") == 0) return W39_CHG_POLICY_DP_DESK;
    if (strcmp(s, "bypass80") == 0) return W39_CHG_POLICY_BYPASS80;
    if (strcmp(s, "drp-daily") == 0 || strcmp(s, "drp_daily") == 0) return W39_CHG_POLICY_DRP_DAILY;
    return W39_CHG_POLICY_AUTO;
}

static void print_snap(const w39_guard_snapshot_t *s, bool as_json)
{
    if (as_json) {
        printf("{\"active_fuses\":%u,\"port_mode\":\"%s\",\"xr_force_role\":%d,"
               "\"iin_ma\":%d,\"ichg_ma\":%d,\"wired_chg_ua\":%d,\"wired_ctrl_lvl\":%d,"
               "\"wls_ctrl_lvl\":%d,\"charge_enable\":%d,\"input_suspend\":%d,"
               "\"revchg_mode\":%d,\"wls_rx_sleep\":%d,\"capacity\":%d,"
               "\"eff_temp_dc\":%d,\"vbat_mv\":%d,\"fod_detected\":%d,"
               "\"wireless_escape_online\":%s,\"escape_lost_ms\":%llu,"
               "\"fallback_trips\":%llu,\"card0_fd_violations\":%u,"
               "\"wireless_tx_status\":%d,\"reverse10w\":%s,\"reverse10w_state\":\"%s\","
               "\"reverse10w_available\":%s,\"reverse10w_reason\":\"%s\"}\n",
               s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
               s->eff_iin_ma, s->eff_ichg_ma, s->eff_wired_chg_ua, s->eff_wired_ctrl_lvl,
               s->eff_wls_ctrl_lvl, s->eff_charge_enable, s->eff_input_suspend,
               s->eff_revchg_mode, s->eff_wls_rx_sleep, s->capacity_pct,
               s->eff_temp_dc, s->vbat_mv, s->fod_detected,
               s->wireless_escape_online ? "true" : "false",
               (unsigned long long)s->escape_lost_ms,
               (unsigned long long)s->fallback_trip_count,
               s->card0_fd_violations,
               s->wireless_tx_status,
               (s->wireless_tx_status == W39_WLS_TX_STATUS_STANDBY ||
                s->wireless_tx_status == W39_WLS_TX_STATUS_TRANSFERRING) ? "true" : "false",
               w39_wls_tx_status_name(s->wireless_tx_status),
               s->reverse10w_available ? "true" : "false",
               s->reverse10w_reason[0] ? s->reverse10w_reason : "none");
    } else {
        printf("pd_jeita_guard fuses=0x%x mode=%s role=%d iin=%dmA ichg=%dmA chg_en=%d "
               "susp=%d revchg=%d fod=%d cap=%d%% temp=%.1fC esc=%d(lost=%llums)\n",
               s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
               s->eff_iin_ma, s->eff_ichg_ma, s->eff_charge_enable,
               s->eff_input_suspend, s->eff_revchg_mode, s->fod_detected,
               s->capacity_pct, (double)s->eff_temp_dc / 10.0,
               s->wireless_escape_online ? 1 : 0,
               (unsigned long long)s->escape_lost_ms);
    }
    fflush(stdout);
}

int main(int argc, char **argv)
{
    /* Ensure atomic status files created with 0644 remain readable without fchmod() */
    umask(0022);
    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "/");
    cfg.policy = W39_CHG_POLICY_AUTO;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = W39_DEFAULT_HB_MAX_AGE_MS;
    cfg.escape_watchdog_timeout_ms = W39_DEFAULT_WATCHDOG_TIMEOUT_MS;
    cfg.magic_close_on_shutdown = true;
    cfg.enable_escape_watchdog = false;

    bool oneshot = true;
    bool json_out = false;
    int interval_ms = 1000;
    int standby_override_ms = -1; /* -1 = auto (30s unplugged / 15s steady), 0 = disable backoff */
    int64_t override_uptime_ms = -1;
    uint64_t now_ms = 0;
    char sock_override[W39_PATH_MAX];
    sock_override[0] = '\0';
#ifdef DIJUN_HOST_TEST
    bool has_test_uid = false;
    uint32_t test_uid = 0U;
    int test_accept_err = 0;
    int test_ipc_revents = 0;
    uint64_t test_ipc_reopen_ms = 0ULL;
    char test_accept_cnt_path[W39_PATH_MAX];
    test_accept_cnt_path[0] = '\0';
#endif

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--watchdog-dev") == 0 && i + 1 < argc) {
            snprintf(cfg.watchdog_path, sizeof(cfg.watchdog_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            cfg.policy = parse_policy(argv[++i]);
        } else if (strcmp(argv[i], "--max-ma") == 0 && i + 1 < argc) {
            cfg.requested_max_ma = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--revchg") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "1") == 0 || strcmp(v, "on") == 0) cfg.revchg_request = 1;
            else if (strcmp(v, "0") == 0 || strcmp(v, "off") == 0) cfg.revchg_request = 0;
            else cfg.revchg_request = -1;
        } else if (strcmp(argv[i], "--watchdog-timeout-ms") == 0 && i + 1 < argc) {
            cfg.escape_watchdog_timeout_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-hb-age-ms") == 0 && i + 1 < argc) {
            cfg.hb_max_age_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--boot-uptime-ms") == 0 && i + 1 < argc) {
            override_uptime_ms = strtoll(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--now-ms") == 0 && i + 1 < argc) {
            now_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
            interval_ms = atoi(argv[++i]);
            if (interval_ms < 100) interval_ms = 100;
        } else if (strcmp(argv[i], "--standby-interval-ms") == 0 && i + 1 < argc) {
            standby_override_ms = atoi(argv[++i]);
            if (standby_override_ms < 0) standby_override_ms = 0;
            if (standby_override_ms > 60000) standby_override_ms = 60000;
        } else if (strcmp(argv[i], "--daemon") == 0) {
            oneshot = false;
        } else if (strcmp(argv[i], "--oneshot") == 0) {
            oneshot = true;
        } else if (strcmp(argv[i], "--no-magic-close") == 0) {
            cfg.magic_close_on_shutdown = false;
        } else if (strcmp(argv[i], "--enable-escape-watchdog") == 0) {
            cfg.enable_escape_watchdog = true;
        } else if (strcmp(argv[i], "--wireless-loss-action") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "periph") == 0 || strcmp(v, "lock-periph") == 0) {
                cfg.drp_wireless_loss_action = W39_DRP_WLOSS_LOCK_PERIPHERAL;
            } else {
                cfg.drp_wireless_loss_action = W39_DRP_WLOSS_SAFE_500MA;
            }
        } else if (strcmp(argv[i], "--cap-pct") == 0 && i + 1 < argc) {
            cfg.custom_cap_pct = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ui-normalize") == 0 && i + 1 < argc) {
            cfg.ui_normalize_cap = (atoi(argv[++i]) != 0) ? 1 : 2;
        } else if (strcmp(argv[i], "--auto-bypass") == 0 && i + 1 < argc) {
            cfg.auto_bypass_master = (atoi(argv[++i]) != 0) ? 1 : -1;
        } else if (strcmp(argv[i], "--power-tier") == 0 && i + 1 < argc) {
            cfg.power_tier_w = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            snprintf(sock_override, sizeof(sock_override), "%s", argv[++i]);
#ifdef DIJUN_HOST_TEST
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            test_uid = (uint32_t)strtoul(argv[++i], NULL, 10);
            has_test_uid = true;
        } else if (strcmp(argv[i], "--test-accept-err") == 0 && i + 1 < argc) {
            test_accept_err = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--test-ipc-revents") == 0 && i + 1 < argc) {
            test_ipc_revents = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--test-ipc-reopen-ms") == 0 && i + 1 < argc) {
            unsigned long long v = strtoull(argv[++i], NULL, 10);
            if (v < 10ULL) v = 10ULL;
            if (v > W39_FD_REOPEN_BACKOFF_MAX_MS) v = W39_FD_REOPEN_BACKOFF_MAX_MS;
            test_ipc_reopen_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--test-accept-count-file") == 0 && i + 1 < argc) {
            snprintf(test_accept_cnt_path, sizeof(test_accept_cnt_path), "%s", argv[++i]);
#endif
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_pd_jeita_guard [--sysroot DIR] "
                   "[--mode auto|normal|fast90w|dp|bypass80|drp-daily] "
                   "[--enable-escape-watchdog] [--wireless-loss-action safe500|periph] "
                   "[--max-ma 500..16200] [--revchg 0|1|auto] [--watchdog-timeout-ms 20000] "
                   "[--watchdog-dev PATH] [--socket PATH] [--oneshot|--daemon] [--interval-ms N] [--json]\n");
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    if (pipe(g_sig_pipe) == 0) {
        for (int k = 0; k < 2; ++k) {
            int fl = fcntl(g_sig_pipe[k], F_GETFL, 0);
            if (fl >= 0) (void)fcntl(g_sig_pipe[k], F_SETFL, fl | O_NONBLOCK);
            (void)fcntl(g_sig_pipe[k], F_SETFD, FD_CLOEXEC);
        }
    }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);

    w39_guard_ctx_t ctx;
    if (w39_guard_init(&ctx, &cfg) != W39_OK) {
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        return 1;
    }
#ifdef DIJUN_HOST_TEST
    if (has_test_uid) {
        w39_guard_set_test_peer_uid(&ctx, true, test_uid);
    }
    w39_guard_reset_test_accept4_calls();
    w39_guard_set_test_accept4_err(test_accept_err);
#endif

    char sock_path[W39_PATH_MAX];
    sock_path[0] = '\0';
    int ipc_lfd = -1;
    int uevent_fd = -1;
    int ino_fd = -1;
    uint64_t last_uevent_try_ms = 0ULL;
    uint64_t last_ino_try_ms = 0ULL;
    uint64_t last_ipc_try_ms = 0ULL;
    uint64_t ipc_reopen_base_ms = W39_FD_REOPEN_BACKOFF_MS;
#ifdef DIJUN_HOST_TEST
    if (test_ipc_reopen_ms > 0ULL) {
        ipc_reopen_base_ms = test_ipc_reopen_ms;
    }
#endif
    uint64_t ipc_reopen_max_ms = (ipc_reopen_base_ms > W39_FD_REOPEN_BACKOFF_MAX_MS / 4ULL)
                                     ? W39_FD_REOPEN_BACKOFF_MAX_MS
                                     : (ipc_reopen_base_ms * 4ULL);
    if (ipc_reopen_max_ms < ipc_reopen_base_ms) {
        ipc_reopen_max_ms = ipc_reopen_base_ms;
    }
    uint64_t ipc_reopen_delay_ms = ipc_reopen_base_ms;
    bool ipc_ever_reopened = false;
    uint64_t ipc_backoff_until_ms = 0ULL;
    uint64_t ipc_backoff_ms = 0ULL;
    uint64_t ipc_last_warn_ms = 0ULL;
    uint64_t ipc_err_suppressed = 0ULL;
    int ipc_last_err = 0;
    if (!oneshot) {
        uint64_t init_ms = w39_now_mono_ms();
        if (sock_override[0] != '\0') {
            snprintf(sock_path, sizeof(sock_path), "%s", sock_override);
        } else if (w39_join_root(sock_path, sizeof(sock_path), cfg.sysroot,
                                 W39_PD_JEITA_SOCK_REL) != W39_OK) {
            sock_path[0] = '\0';
        }
        if (sock_path[0] != '\0') {
            ipc_lfd = w39_pd_jeita_ipc_listen_open(sock_path);
            last_ipc_try_ms = init_ms;
            if (ipc_lfd < 0) {
                fprintf(stderr, "WARN: pd_jeita.v1 listen failed (%s rc=%d); will retry\n",
                        sock_path, ipc_lfd);
                if (ipc_lfd == W39_ERR_ARG || ipc_lfd == W39_ERR_NAMETOOLONG) {
                    sock_path[0] = '\0';
                }
            }
        }
        uevent_fd = open_uevent_socket_nonblock();
        last_uevent_try_ms = init_ms;
        ino_fd = open_guard_inotify_watch(cfg.sysroot);
        last_ino_try_ms = init_ms;
    }

    w39_guard_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    do {
        uint64_t step_start_ms = w39_now_mono_ms();
        uint64_t eff_now = (now_ms > 0) ? now_ms : step_start_ms;
        int rc = w39_guard_step(&ctx, override_uptime_ms, eff_now, &snap);
        if (rc != W39_OK) {
            fprintf(stderr, "ERR: guard_step failed rc=%d\n", rc);
            if (oneshot) {
                w39_guard_destroy(&ctx);
                if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
                if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
                return 1;
            }
        } else {
            print_snap(&snap, json_out);
        }
        if (oneshot || g_stop) {
            break;
        }
        uint64_t after_step_ms = w39_now_mono_ms();
        if (uevent_fd < 0 &&
            (after_step_ms < last_uevent_try_ms ||
             (after_step_ms - last_uevent_try_ms) >= W39_FD_REOPEN_BACKOFF_MS)) {
            uevent_fd = open_uevent_socket_nonblock();
            last_uevent_try_ms = after_step_ms;
        }
        if (ino_fd < 0 &&
            (after_step_ms < last_ino_try_ms ||
             (after_step_ms - last_ino_try_ms) >= W39_FD_REOPEN_BACKOFF_MS)) {
            ino_fd = open_guard_inotify_watch(cfg.sysroot);
            last_ino_try_ms = after_step_ms;
        }
        if (ipc_lfd < 0 && sock_path[0] != '\0' &&
            (after_step_ms < last_ipc_try_ms ||
             (after_step_ms - last_ipc_try_ms) >= ipc_reopen_delay_ms)) {
            /* Piggyback on the natural outer-loop cadence; never shorten deep-sleep poll intervals. */
            ipc_lfd = w39_pd_jeita_ipc_listen_open(sock_path);
            last_ipc_try_ms = after_step_ms;
            if (ipc_lfd >= 0) {
                ipc_ever_reopened = true;
                fprintf(stderr, "INFO: pd_jeita.v1 listen fd reopened (%s)\n", sock_path);
            } else {
                fprintf(stderr,
                        "WARN: pd_jeita.v1 listen reopen failed (%s rc=%d backoff_ms=%llu)\n",
                        sock_path, ipc_lfd, (unsigned long long)ipc_reopen_delay_ms);
                if (ipc_lfd == W39_ERR_ARG || ipc_lfd == W39_ERR_NAMETOOLONG) {
                    sock_path[0] = '\0';
                } else {
                    ipc_reopen_delay_ms = bump_ipc_reopen_delay_ms(ipc_reopen_delay_ms, ipc_reopen_max_ms);
                }
            }
        } else if (ipc_lfd >= 0 && ipc_reopen_delay_ms > ipc_reopen_base_ms &&
                   after_step_ms >= last_ipc_try_ms &&
                   (after_step_ms - last_ipc_try_ms) >= ipc_reopen_base_ms) {
            ipc_reopen_delay_ms = ipc_reopen_base_ms;
        }
        int eff_interval_ms = w39_guard_compute_poll_interval_ms(&ctx, &snap, interval_ms);
        if (standby_override_ms == 0) {
            eff_interval_ms = interval_ms;
        } else if (standby_override_ms > 0 && eff_interval_ms > interval_ms) {
            eff_interval_ms = (standby_override_ms > interval_ms) ? standby_override_ms : interval_ms;
        }
        uint64_t base_iv = (interval_ms >= 100) ? (uint64_t)interval_ms : 100ULL;
        uint64_t coalesce_ms = (base_iv > 2000ULL) ? 2000ULL : base_iv;
        uint64_t deadline = after_step_ms + (uint64_t)eff_interval_ms;
        while (!g_stop) {
            uint64_t cur_ms = w39_now_mono_ms();
            if (cur_ms >= deadline) {
                break;
            }
            uint64_t rem = deadline - cur_ms;
            int wait_ms = (rem > 60000ULL) ? 60000 : (int)rem;
            struct pollfd pfds[4];
            nfds_t nfds = 0;
            int sig_idx = -1, ipc_idx = -1, uev_idx = -1, ino_idx = -1;
            if (g_sig_pipe[0] >= 0) {
                sig_idx = (int)nfds;
                pfds[nfds].fd = g_sig_pipe[0];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (ipc_lfd >= 0) {
                if (ipc_backoff_until_ms != 0ULL && cur_ms < ipc_backoff_until_ms) {
                    if (ipc_backoff_until_ms - cur_ms > W39_IPC_ACCEPT_BACKOFF_MAX_MS) {
                        ipc_backoff_until_ms = cur_ms + W39_IPC_ACCEPT_BACKOFF_MAX_MS;
                    }
                    uint64_t brem = ipc_backoff_until_ms - cur_ms;
                    if (brem < (uint64_t)wait_ms) {
                        wait_ms = (int)brem;
                    }
                } else {
                    ipc_idx = (int)nfds;
                    pfds[nfds].fd = ipc_lfd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }
            }
            if (uevent_fd >= 0) {
                uev_idx = (int)nfds;
                pfds[nfds].fd = uevent_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (ino_fd >= 0) {
                ino_idx = (int)nfds;
                pfds[nfds].fd = ino_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (nfds == 0) {
                struct timespec ts;
                ts.tv_sec = wait_ms / 1000;
                ts.tv_nsec = (long)(wait_ms % 1000) * 1000000L;
                (void)nanosleep(&ts, NULL);
                break;
            }
            int pr = poll(pfds, nfds, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) {
                if (w39_now_mono_ms() < deadline) {
                    continue;
                }
                break;
            }
            if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN) != 0) {
                break;
            }
            if (ipc_idx >= 0) {
                short ipc_rev = pfds[ipc_idx].revents;
#ifdef DIJUN_HOST_TEST
                if (test_ipc_revents != 0 && (ipc_rev & POLLIN) != 0) {
                    ipc_rev |= (short)test_ipc_revents;
                    test_ipc_revents = 0;
                }
#endif
                if ((ipc_rev & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    /* Always close broken listen fd before checking POLLIN so compound
                     * POLLIN|POLLERR or POLLIN|POLLHUP cannot trap deep sleep in 5s backoff wakes. */
                    fprintf(stderr,
                            "WARN: pd_jeita.v1 listen fd error revents=0x%x; closing ipc_lfd\n",
                            (unsigned)(unsigned short)ipc_rev);
                    if ((ipc_rev & POLLNVAL) == 0 && ipc_lfd >= 0) {
                        close(ipc_lfd);
                    }
                    ipc_lfd = -1;
                    unlink_ipc_sock_if_socket(sock_path);
                    uint64_t fail_ms = w39_now_mono_ms();
                    if (ipc_ever_reopened && fail_ms >= last_ipc_try_ms &&
                        (fail_ms - last_ipc_try_ms) < ipc_reopen_base_ms) {
                        ipc_reopen_delay_ms = bump_ipc_reopen_delay_ms(ipc_reopen_delay_ms, ipc_reopen_max_ms);
                    }
                    last_ipc_try_ms = fail_ms;
                    ipc_backoff_ms = 0ULL;
                    ipc_backoff_until_ms = 0ULL;
                    ipc_err_suppressed = 0ULL;
                    ipc_last_err = 0;
                    continue;
                } else if ((ipc_rev & POLLIN) != 0) {
                    uint64_t mono_now = w39_now_mono_ms();
                    uint64_t req_now = (now_ms > 0) ? now_ms : mono_now;
                    int arc = w39_pd_jeita_ipc_accept_pending(&ctx, ipc_lfd, override_uptime_ms, req_now, 8);
                    if (arc < 0) {
                        int err = -arc;
                        if (err == EBADF || err == ENOTSOCK || err == EOPNOTSUPP || err == EINVAL) {
                            fprintf(stderr,
                                    "WARN: pd_jeita.v1 listen fd fatal accept4 err=%d; closing ipc_lfd\n",
                                    err);
                            if (err != EBADF && ipc_lfd >= 0) {
                                close(ipc_lfd);
                            }
                            ipc_lfd = -1;
                            unlink_ipc_sock_if_socket(sock_path);
                            if (ipc_ever_reopened && mono_now >= last_ipc_try_ms &&
                                (mono_now - last_ipc_try_ms) < ipc_reopen_base_ms) {
                                ipc_reopen_delay_ms = bump_ipc_reopen_delay_ms(ipc_reopen_delay_ms, ipc_reopen_max_ms);
                            }
                            last_ipc_try_ms = mono_now;
                            ipc_backoff_ms = 0ULL;
                            ipc_backoff_until_ms = 0ULL;
                            ipc_err_suppressed = 0ULL;
                            ipc_last_err = 0;
                            continue;
                        }
                        if (ipc_backoff_ms == 0ULL) {
                            ipc_backoff_ms = W39_IPC_ACCEPT_BACKOFF_INIT_MS;
                        } else {
                            ipc_backoff_ms *= 2ULL;
                            if (ipc_backoff_ms > W39_IPC_ACCEPT_BACKOFF_MAX_MS) {
                                ipc_backoff_ms = W39_IPC_ACCEPT_BACKOFF_MAX_MS;
                            }
                        }
                        ipc_backoff_until_ms = mono_now + ipc_backoff_ms;
                        if (ipc_last_warn_ms == 0ULL || err != ipc_last_err ||
                            mono_now < ipc_last_warn_ms ||
                            (mono_now - ipc_last_warn_ms) >= W39_IPC_ACCEPT_WARN_INTERVAL_MS) {
                            fprintf(stderr,
                                    "WARN: pd_jeita.v1 accept4 err=%d backoff_ms=%llu suppressed=%llu\n",
                                    err, (unsigned long long)ipc_backoff_ms,
                                    (unsigned long long)ipc_err_suppressed);
                            ipc_last_warn_ms = mono_now;
                            ipc_err_suppressed = 0ULL;
                            ipc_last_err = err;
                        } else {
                            ipc_err_suppressed++;
                        }
                    } else {
                        ipc_backoff_ms = 0ULL;
                        ipc_backoff_until_ms = 0ULL;
                        ipc_err_suppressed = 0ULL;
                        ipc_last_err = 0;
                    }
                }
            }
            int wake_kind = W39_WAKE_NONE;
            if (uev_idx >= 0 && (pfds[uev_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
                if ((pfds[uev_idx].revents & POLLNVAL) != 0) {
                    uevent_fd = -1;
                    last_uevent_try_ms = w39_now_mono_ms();
                    if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
                } else {
                    char ubuf[2048];
                    unsigned batch = 0U;
                    unsigned enobufs_cnt = 0U;
                    while (batch < W39_UEVENT_MAX_BATCH) {
                        ssize_t ur = recv(uevent_fd, ubuf, sizeof(ubuf), MSG_DONTWAIT | MSG_TRUNC);
                        if (ur > 0) {
                            batch++;
                            if ((size_t)ur > sizeof(ubuf) || ubuf[ur - 1] != '\0') {
                                /* Reject truncated/unterminated netlink packet; coalesce safe rescan */
                                if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
                                continue;
                            }
                            uint64_t uev_now = (now_ms > 0) ? now_ms : w39_now_mono_ms();
                            if (w39_guard_ingest_uevent(&ctx, ubuf, (size_t)ur, uev_now)) {
                                wake_kind = W39_WAKE_IMMEDIATE;
                            }
                            int uk = uevent_buf_wake_kind(ubuf, ur);
                            if (uk > wake_kind) wake_kind = uk;
                            continue;
                        }
                        if (ur < 0 && errno == EINTR) continue;
                        if (ur < 0 && errno == ENOBUFS) {
                            /* Netlink overrun cleared sk_err; coalesce re-sample without spinning */
                            if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
                            if (++enobufs_cnt >= W39_UEVENT_MAX_ENOBUFS) break;
                            continue;
                        }
                        if (ur < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        /* Fatal socket error/EOF -> close & reopen with backoff to prevent poll spin */
                        close(uevent_fd);
                        uevent_fd = -1;
                        last_uevent_try_ms = w39_now_mono_ms();
                        if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
                        break;
                    }
                    if (uevent_fd >= 0 && batch == 0U && enobufs_cnt == 0U &&
                        (pfds[uev_idx].revents & (POLLERR | POLLHUP)) != 0) {
                        close(uevent_fd);
                        uevent_fd = -1;
                        last_uevent_try_ms = w39_now_mono_ms();
                        if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
                    }
                }
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                if ((pfds[ino_idx].revents & POLLNVAL) == 0 && ino_fd >= 0) {
                    close(ino_fd);
                }
                ino_fd = -1;
                last_ino_try_ms = w39_now_mono_ms();
                if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
            }
            if (ino_idx >= 0 && ino_fd >= 0 && (pfds[ino_idx].revents & POLLIN) != 0) {
                char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
                bool watch_lost = false;
                ssize_t nr = 0;
                unsigned ino_batch = 0U;
                while (ino_batch < W39_INOTIFY_MAX_BATCH) {
                    nr = read(ino_fd, ibuf, sizeof(ibuf));
                    if (nr < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) watch_lost = true;
                        break;
                    }
                    if (nr == 0) {
                        watch_lost = true;
                        break;
                    }
                    ino_batch++;
                    size_t off = 0U;
                    while (off + sizeof(struct inotify_event) <= (size_t)nr) {
                        const struct inotify_event *ev =
                            (const struct inotify_event *)(const void *)(ibuf + off);
                        size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
                        if (step == 0U || off + step > (size_t)nr) break;
                        if ((ev->mask & IN_IGNORED) != 0U) {
                            watch_lost = true;
                        }
                        if (ev->len > 0U) {
                            int ik = inotify_name_wake_kind(ev->name);
                            if (ik > wake_kind) wake_kind = ik;
                        }
                        off += step;
                    }
                }
                if (watch_lost) {
                    close(ino_fd);
                    ino_fd = -1;
                    last_ino_try_ms = w39_now_mono_ms();
                    if (wake_kind < W39_WAKE_COALESCE) wake_kind = W39_WAKE_COALESCE;
                }
            }
            if (wake_kind == W39_WAKE_IMMEDIATE) {
                break;
            }
            if (wake_kind == W39_WAKE_COALESCE) {
                /* Coalesce rapid power_supply/backlight/drm/perf_daemon.status notifications
                 * to at most 1 step per coalesce_ms (still wakes out of 15s/30s standby!). */
                uint64_t earliest = after_step_ms + coalesce_ms;
                if (earliest < deadline) {
                    deadline = earliest;
                }
                if (w39_now_mono_ms() >= deadline) {
                    break;
                }
            }
        }
    } while (!g_stop);

    if (ino_fd >= 0) close(ino_fd);
    if (uevent_fd >= 0) close(uevent_fd);
    if (ipc_lfd >= 0) {
        close(ipc_lfd);
        ipc_lfd = -1;
    }
    if (sock_path[0] != '\0') {
        unlink_ipc_sock_if_socket(sock_path);
    }
    int exit_rc = 0;
    if (!oneshot) {
        int sd_rc = w39_guard_shutdown(&ctx, &snap);
        if (sd_rc != W39_OK || snap.pps_demote_failed ||
            snap.pps_txn_state == W39_PPS_TXN_DEMOTING ||
            snap.shutdown_clamp_write_failed) {
            fprintf(stderr,
                    "ERR: guard_shutdown fail-closed rc=%d pps_txn_state=%d "
                    "pps_demote_failed=%d shutdown_clamp_write_failed=%d wired_chg_ua=%d\n",
                    sd_rc, (int)snap.pps_txn_state,
                    snap.pps_demote_failed ? 1 : 0,
                    snap.shutdown_clamp_write_failed ? 1 : 0,
                    snap.eff_wired_chg_ua);
            exit_rc = 1;
        }
    } else if (snap.pps_demote_failed || snap.pps_txn_state == W39_PPS_TXN_DEMOTING) {
        fprintf(stderr,
                "ERR: guard oneshot ended in DEMOTING pps_txn_state=%d "
                "pps_demote_failed=%d wired_chg_ua=%d\n",
                (int)snap.pps_txn_state, snap.pps_demote_failed ? 1 : 0,
                snap.eff_wired_chg_ua);
        exit_rc = 1;
    }
    w39_guard_destroy(&ctx);
#ifdef DIJUN_HOST_TEST
    if (test_accept_cnt_path[0] != '\0') {
        FILE *cf = fopen(test_accept_cnt_path, "wb");
        if (cf) {
            fprintf(cf, "%llu\n", (unsigned long long)w39_guard_get_test_accept4_calls());
            fclose(cf);
        }
    }
#endif
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
    return exit_rc;
}
