/* SPDX-License-Identifier: Apache-2.0
 * dijun_cam_provider_ctl_main.c - ARM64 OHOS musl & host standalone control /
 * preflight / Layer-4 daemon utility for CAM-S1 Stock Camera AIDL Provider.
 */
#define _GNU_SOURCE
#include "cam_provider_sidecar_ctrl.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t g_ctl_stop = 0;

static void ctl_sig_handler(int sig)
{
    (void)sig;
    g_ctl_stop = 1;
}

static void print_usage(void)
{
    printf(
        "Usage: dijun_cam_provider_ctl [mode] [options]\n"
        "Modes:\n"
        "  --preflight [--config PATH]        Verify config + MIVI/Provider assets (Fail-Closed)\n"
        "  --status    [--socket PATH] [--config PATH] [--timeout-ms MS]\n"
        "                                     Query Layer-4 camera provider controller status\n"
        "  --acquire   [--hold] [--socket PATH] [--config PATH] [--tag TAG] [--timeout-ms MS]\n"
        "                                     Acquire lease (detached by default; --hold binds to conn)\n"
        "  --release ID [--socket PATH] [--config PATH] [--timeout-ms MS]\n"
        "                                     Release detached lease ID\n"
        "  --reclaim   [--socket PATH] [--config PATH] [--timeout-ms MS]\n"
        "                                     Trigger immediate idle reclaim (when active=0)\n"
        "  --serve     [--config PATH] [--socket PATH] [--adopt-fd] [--idle-exit]\n"
    );
}

static bool parse_timeout_ms_arg(const char *s, uint32_t *out)
{
    if (!s || !s[0] || !out) return false;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v < 100ul || v > 60000ul) return false;
    *out = (uint32_t)v;
    return true;
}

static uint32_t resolve_client_timeout_ms(const char *conf_path,
                                          bool conf_overridden,
                                          bool timeout_overridden,
                                          uint32_t explicit_timeout_ms)
{
    if (timeout_overridden) return explicit_timeout_ms;
    uint32_t def_ms = CAM_PROV_DEFAULT_START_TIMEOUT_MS + 1000u;
    struct cam_prov_config cfg;
    int rc = conf_overridden
                 ? cam_prov_config_load_file(conf_path, &cfg)
                 : cam_prov_config_load_with_override(CAM_PROV_OVERRIDE_CONF_PATH, conf_path, &cfg, NULL);
    if (rc == 0) {
        uint32_t cfg_ms = cfg.start_timeout_ms + 1000u;
        if (cfg_ms > def_ms) def_ms = cfg_ms;
    }
    return def_ms;
}

int main(int argc, char **argv)
{
    const char *mode = NULL;
    const char *conf_path = CAM_PROV_DEFAULT_CONF_PATH;
    const char *sock_path = CAM_PROV_DEFAULT_SOCK_PATH;
    const char *tag = "cli";
    const char *release_id = NULL;
    bool conf_overridden = false;
    bool sock_overridden = false;
    bool timeout_overridden = false;
    uint32_t explicit_timeout_ms = CAM_PROV_DEFAULT_START_TIMEOUT_MS + 1000u;
    bool hold_lease = false;
    bool adopt_fd = false;
    bool idle_exit = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--preflight") == 0 ||
            strcmp(argv[i], "--status") == 0 ||
            strcmp(argv[i], "--acquire") == 0 ||
            strcmp(argv[i], "--reclaim") == 0 ||
            strcmp(argv[i], "--serve") == 0) {
            mode = argv[i];
        } else if (strcmp(argv[i], "--release") == 0 && i + 1 < argc) {
            mode = "--release";
            release_id = argv[++i];
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            conf_path = argv[++i];
            conf_overridden = true;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
            sock_overridden = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            if (!parse_timeout_ms_arg(argv[++i], &explicit_timeout_ms)) {
                fprintf(stderr, "invalid --timeout-ms (expected 100..60000)\n");
                return 2;
            }
            timeout_overridden = true;
        } else if (strcmp(argv[i], "--tag") == 0 && i + 1 < argc) {
            tag = argv[++i];
        } else if (strcmp(argv[i], "--hold") == 0) {
            hold_lease = true;
        } else if (strcmp(argv[i], "--adopt-fd") == 0) {
            adopt_fd = true;
        } else if (strcmp(argv[i], "--idle-exit") == 0) {
            idle_exit = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (!mode) {
        print_usage();
        return 2;
    }

    if (strcmp(mode, "--preflight") == 0) {
        struct cam_prov_config cfg;
        const char *used_path = conf_path;
        int lrc = conf_overridden
                      ? cam_prov_config_load_file(conf_path, &cfg)
                      : cam_prov_config_load_with_override(CAM_PROV_OVERRIDE_CONF_PATH,
                                                           conf_path, &cfg, &used_path);
        if (lrc != 0) {
            printf("PREFLIGHT=FAIL rc=%d reason=config_load_failed path=%s\n",
                   lrc, used_path ? used_path : conf_path);
            return 1;
        }
        struct cam_prov_preflight_report rep;
        int prc = cam_prov_preflight_assets(&cfg, &rep);
        printf("PREFLIGHT=%s rc=%d reason=%s plugins=%u suite=%u bg_mode=%d pp_mode=%d\n",
               rep.ok ? "PASS" : "FAIL",
               prc, rep.reason,
               rep.mivi_plugin_count, rep.mivi_suite_count,
               (int)rep.bgservice_mode, (int)rep.postproc_mode);
        return rep.ok ? 0 : 1;
    }

    if (strcmp(mode, "--acquire") == 0 && hold_lease) {
        signal(SIGPIPE, SIG_IGN);
        signal(SIGTERM, ctl_sig_handler);
        signal(SIGINT, ctl_sig_handler);
        if (!cam_prov_path_is_safe(sock_path)) return 2;
        struct sockaddr_un addr;
        size_t slen = strlen(sock_path);
        if (slen >= sizeof(addr.sun_path)) return 2;
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) return 1;
        uint32_t wait_ms = resolve_client_timeout_ms(conf_path, conf_overridden,
                                                     timeout_overridden, explicit_timeout_ms);
        struct timeval tv;
        tv.tv_sec = (time_t)(wait_ms / 1000u);
        tv.tv_usec = (suseconds_t)((wait_ms % 1000u) * 1000u);
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, sock_path, slen + 1u);
        if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
            close(fd);
            return 1;
        }
        char req[128], resp[256];
        snprintf(req, sizeof(req), "ACQUIRE %s", tag);
        if (send(fd, req, strlen(req), MSG_NOSIGNAL) != (ssize_t)strlen(req)) {
            close(fd);
            return 1;
        }
        ssize_t rn = recv(fd, resp, sizeof(resp) - 1u, 0);
        if (rn <= 0) {
            close(fd);
            return 1;
        }
        resp[(size_t)rn] = '\0';
        printf("%s\n", resp);
        fflush(stdout);
        if (strncmp(resp, "OK ", 3) != 0) {
            close(fd);
            return 1;
        }
        while (!g_ctl_stop) {
            struct pollfd pfd = { .fd = fd, .events = POLLIN | POLLHUP, .revents = 0 };
            int pr = poll(&pfd, 1, 500);
            if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) break;
        }
        close(fd);
        return 0;
    }

    if (strcmp(mode, "--status") == 0 ||
        strcmp(mode, "--acquire") == 0 ||
        strcmp(mode, "--release") == 0 ||
        strcmp(mode, "--reclaim") == 0) {
        char req[128];
        if (strcmp(mode, "--status") == 0) {
            snprintf(req, sizeof(req), "STATUS");
        } else if (strcmp(mode, "--acquire") == 0) {
            snprintf(req, sizeof(req), "ACQUIRE_DETACHED %s", tag);
        } else if (strcmp(mode, "--release") == 0) {
            snprintf(req, sizeof(req), "RELEASE %s", release_id ? release_id : "0");
        } else {
            snprintf(req, sizeof(req), "RECLAIM");
        }
        char resp[256];
        uint32_t wait_ms = resolve_client_timeout_ms(conf_path, conf_overridden,
                                                     timeout_overridden, explicit_timeout_ms);
        int rc = cam_prov_ctl_client_request(sock_path, req, resp, sizeof(resp), wait_ms);
        if (rc != 0) {
            fprintf(stderr, "ctl request failed rc=%d sock=%s\n", rc, sock_path);
            return 1;
        }
        printf("%s\n", resp);
        return (strncmp(resp, "OK ", 3) == 0) ? 0 : 1;
    }

    /* --serve mode */
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, ctl_sig_handler);
    signal(SIGINT, ctl_sig_handler);

    struct cam_prov_config cfg;
    const char *used_path = conf_path;
    int lrc = conf_overridden
                  ? cam_prov_config_load_file(conf_path, &cfg)
                  : cam_prov_config_load_with_override(CAM_PROV_OVERRIDE_CONF_PATH,
                                                       conf_path, &cfg, &used_path);
    if (lrc != 0) {
        fprintf(stderr, "cam_provider_ctl: config load failed rc=%d (%s)\n",
                lrc, used_path ? used_path : conf_path);
        return 1;
    }
    if (sock_overridden) {
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", sock_path);
    }

    struct cam_prov_ctrl ctrl;
    int irc = cam_prov_ctrl_init(&ctrl, &cfg, NULL, NULL);
    if (irc != 0) {
        fprintf(stderr, "cam_provider_ctl: init failed rc=%d\n", irc);
        return 1;
    }

    int lfd = -1;
    int lock_fd = -1;
    bool owns_fd = true;
    if (adopt_fd) {
        const char *env_fd = getenv(CAM_PROV_LISTEN_FD_ENV);
        if (!env_fd || !env_fd[0]) {
            cam_prov_ctrl_destroy(&ctrl);
            return 2;
        }
        char *endp = NULL;
        errno = 0;
        long parsed_fd = strtol(env_fd, &endp, 10);
        if (errno != 0 || !endp || *endp != '\0' || parsed_fd < 0 || parsed_fd > 65535L) {
            cam_prov_ctrl_destroy(&ctrl);
            return 2;
        }
        lfd = (int)parsed_fd;
        owns_fd = false;
    } else {
        lfd = cam_prov_open_listen_socket_locked(cfg.control_sock_path, true, &lock_fd);
        if (lfd < 0) {
            fprintf(stderr, "cam_provider_ctl: listen failed rc=%d (%s)\n", lfd, cfg.control_sock_path);
            cam_prov_ctrl_destroy(&ctrl);
            return 1;
        }
    }

    struct cam_prov_sock_server srv;
    if (cam_prov_sock_server_init_locked(&srv, &ctrl, lfd, owns_fd, lock_fd, cfg.control_sock_path) != 0) {
        if (owns_fd && lfd >= 0) close(lfd);
        if (lock_fd >= 0) close(lock_fd);
        cam_prov_ctrl_destroy(&ctrl);
        return 1;
    }

    bool served_once = false;
    while (!g_ctl_stop) {
        int poll_ms = cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl);
        (void)cam_prov_sock_server_poll_once(&srv, poll_ms);
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        if (snap.start_count > 0ULL) served_once = true;
        if (idle_exit && served_once && snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u) {
            break;
        }
    }

    cam_prov_sock_server_close(&srv);
    cam_prov_ctrl_destroy(&ctrl);
    return 0;
}
