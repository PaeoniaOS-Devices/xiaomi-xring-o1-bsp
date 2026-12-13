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

static bool uevent_buf_is_power_or_usb(const char *buf, ssize_t len)
{
    if (!buf || len <= 0) return false;
    /* uevent buffer is NUL-delimited key=val strings */
    ssize_t off = 0;
    while (off < len) {
        const char *s = buf + off;
        size_t slen = strnlen(s, (size_t)(len - off));
        if (strstr(s, "power_supply") != NULL ||
            strstr(s, "SUBSYSTEM=usb") != NULL ||
            strstr(s, "SUBSYSTEM=typec") != NULL ||
            strstr(s, "SUBSYSTEM=extcon") != NULL ||
            strstr(s, "SUBSYSTEM=backlight") != NULL ||
            strstr(s, "SUBSYSTEM=drm") != NULL ||
            strstr(s, "xr_usb") != NULL) {
            return true;
        }
        off += (ssize_t)slen + 1;
    }
    return false;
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

static bool inotify_name_wakes_guard(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "perf_daemon.status") == 0 ||
            strcmp(name, "unattended_mode") == 0 ||
            strcmp(name, "charging_policy.conf") == 0 ||
            strcmp(name, "charge_policy.cfg") == 0 ||
            strcmp(name, "chg_policy.conf") == 0 ||
            strcmp(name, "revchg_req") == 0 ||
            strcmp(name, "pd_jeita_policy.conf") == 0);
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
               "\"fallback_trips\":%llu,\"card0_fd_violations\":%u}\n",
               s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
               s->eff_iin_ma, s->eff_ichg_ma, s->eff_wired_chg_ua, s->eff_wired_ctrl_lvl,
               s->eff_wls_ctrl_lvl, s->eff_charge_enable, s->eff_input_suspend,
               s->eff_revchg_mode, s->eff_wls_rx_sleep, s->capacity_pct,
               s->eff_temp_dc, s->vbat_mv, s->fod_detected,
               s->wireless_escape_online ? "true" : "false",
               (unsigned long long)s->escape_lost_ms,
               (unsigned long long)s->fallback_trip_count,
               s->card0_fd_violations);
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
#endif

    char sock_path[W39_PATH_MAX];
    sock_path[0] = '\0';
    int ipc_lfd = -1;
    int uevent_fd = -1;
    int ino_fd = -1;
    if (!oneshot) {
        if (sock_override[0] != '\0') {
            snprintf(sock_path, sizeof(sock_path), "%s", sock_override);
        } else if (w39_join_root(sock_path, sizeof(sock_path), cfg.sysroot,
                                 W39_PD_JEITA_SOCK_REL) != W39_OK) {
            sock_path[0] = '\0';
        }
        if (sock_path[0] != '\0') {
            ipc_lfd = w39_pd_jeita_ipc_listen_open(sock_path);
            if (ipc_lfd < 0) {
                fprintf(stderr, "WARN: pd_jeita.v1 listen skipped (%s rc=%d)\n", sock_path, ipc_lfd);
                sock_path[0] = '\0';
            }
        }
        uevent_fd = open_uevent_socket_nonblock();
        ino_fd = open_guard_inotify_watch(cfg.sysroot);
    }

    w39_guard_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    do {
        uint64_t eff_now = (now_ms > 0) ? now_ms : w39_now_mono_ms();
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
        if (uevent_fd < 0) {
            uevent_fd = open_uevent_socket_nonblock();
        }
        if (ino_fd < 0) {
            ino_fd = open_guard_inotify_watch(cfg.sysroot);
        }
        int eff_interval_ms = w39_guard_compute_poll_interval_ms(&ctx, &snap, interval_ms);
        if (standby_override_ms == 0) {
            eff_interval_ms = interval_ms;
        } else if (standby_override_ms > 0 && eff_interval_ms > interval_ms) {
            eff_interval_ms = (standby_override_ms > interval_ms) ? standby_override_ms : interval_ms;
        }
        uint64_t deadline = w39_now_mono_ms() + (uint64_t)eff_interval_ms;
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
                ipc_idx = (int)nfds;
                pfds[nfds].fd = ipc_lfd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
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
                break;
            }
            if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN) != 0) {
                break;
            }
            if (ipc_idx >= 0) {
                if ((pfds[ipc_idx].revents & POLLIN) != 0) {
                    uint64_t req_now = (now_ms > 0) ? now_ms : w39_now_mono_ms();
                    (void)w39_pd_jeita_ipc_accept_pending(&ctx, ipc_lfd, override_uptime_ms, req_now, 8);
                } else if ((pfds[ipc_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    if ((pfds[ipc_idx].revents & POLLNVAL) != 0) {
                        ipc_lfd = -1;
                    }
                    break;
                }
            }
            bool wake_now = false;
            if (uev_idx >= 0 && (pfds[uev_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
                if ((pfds[uev_idx].revents & POLLNVAL) != 0) {
                    close(uevent_fd);
                    uevent_fd = -1;
                    wake_now = true;
                } else {
                    char ubuf[2048];
                    for (;;) {
                        ssize_t ur = recv(uevent_fd, ubuf, sizeof(ubuf), MSG_DONTWAIT);
                        if (ur > 0) {
                            if (uevent_buf_is_power_or_usb(ubuf, ur)) {
                                wake_now = true;
                            }
                            continue;
                        }
                        if (ur < 0 && errno == EINTR) continue;
                        if (ur < 0 && errno == ENOBUFS) {
                            /* Netlink receive overrun cleared sk_err; re-sample safety immediately */
                            wake_now = true;
                            continue;
                        }
                        if (ur < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        /* Fatal socket error/EOF -> close & reopen next cycle to prevent poll spin */
                        close(uevent_fd);
                        uevent_fd = -1;
                        wake_now = true;
                        break;
                    }
                }
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(ino_fd);
                ino_fd = -1;
                break;
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & POLLIN) != 0) {
                char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
                bool watch_lost = false;
                ssize_t nr;
                while ((nr = read(ino_fd, ibuf, sizeof(ibuf))) > 0) {
                    size_t off = 0U;
                    while (off + sizeof(struct inotify_event) <= (size_t)nr) {
                        const struct inotify_event *ev =
                            (const struct inotify_event *)(const void *)(ibuf + off);
                        size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
                        if (step == 0U || off + step > (size_t)nr) break;
                        if ((ev->mask & IN_IGNORED) != 0U) {
                            watch_lost = true;
                        }
                        if (ev->len > 0U && inotify_name_wakes_guard(ev->name)) {
                            wake_now = true;
                        }
                        off += step;
                    }
                }
                if (watch_lost) {
                    close(ino_fd);
                    ino_fd = -1;
                    break;
                }
            }
            if (wake_now) {
                break;
            }
        }
    } while (!g_stop);

    if (ino_fd >= 0) close(ino_fd);
    if (uevent_fd >= 0) close(uevent_fd);
    if (ipc_lfd >= 0) {
        close(ipc_lfd);
        if (sock_path[0] != '\0') {
            struct stat sst;
            if (lstat(sock_path, &sst) == 0 && S_ISSOCK(sst.st_mode)) {
                (void)unlink(sock_path);
            }
        }
    }
    if (!oneshot) {
        (void)w39_guard_shutdown(&ctx, &snap);
    }
    w39_guard_destroy(&ctx);
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
    return 0;
}
