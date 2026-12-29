/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_net_slad_main.c - Daemon entrypoint for WaveH4-B9 net-sla-guard.
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_pipe_wfd = -1;

static void handle_stop_signal(int signo)
{
    (void)signo;
    int fd = (int)g_stop_pipe_wfd;
    if (fd >= 0) {
        uint8_t b = 1U;
        ssize_t unused = write(fd, &b, 1);
        (void)unused;
    }
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--config <path>] [--socket <path>] [--mode <0600|0660|0666>] [--admin-uid <uid>]\n",
            prog ? prog : "dijun_net_slad");
}

int main(int argc, char **argv)
{
    const char *cfg_path = DIJUN_NET_SLA_DEFAULT_POLICY;
    const char *sock_path = DIJUN_NET_SLA_DEFAULT_SOCK;
    mode_t sock_mode = 0660;
    uid_t admin_uid = geteuid();
    bool has_explicit_cfg = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
            has_explicit_cfg = true;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "0600") == 0) {
                sock_mode = 0600;
            } else if (strcmp(m, "0660") == 0) {
                sock_mode = 0660;
            } else if (strcmp(m, "0666") == 0) {
                sock_mode = 0666;
            } else {
                fprintf(stderr, "dijun_net_slad: invalid socket mode: %s\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--admin-uid") == 0 && i + 1 < argc) {
            char *endp = NULL;
            errno = 0;
            unsigned long u = strtoul(argv[++i], &endp, 10);
            if (errno != 0 || !endp || *endp != '\0' || u > (unsigned long)UINT32_MAX) {
                fprintf(stderr, "dijun_net_slad: invalid admin-uid\n");
                return 2;
            }
            admin_uid = (uid_t)u;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    dijun_sla_policy_t policy;
    dijun_sla_policy_init_default(&policy);
    int rc = dijun_sla_policy_load_file(cfg_path, &policy);
    if (rc < 0) {
        if (has_explicit_cfg) {
            fprintf(stderr, "dijun_net_slad: failed to load policy %s: %d\n", cfg_path, rc);
            return 1;
        }
        /* Stay Fail-Closed (enabled=0) when default policy file is absent */
        fprintf(stderr, "dijun_net_slad: default policy unavailable (%d), staying disabled\n", rc);
    }

    dijun_sla_uds_cfg_t ucfg;
    memset(&ucfg, 0, sizeof(ucfg));
    int n = snprintf(ucfg.sock_path, sizeof(ucfg.sock_path), "%s", sock_path);
    if (n < 0 || (size_t)n >= sizeof(ucfg.sock_path)) {
        fprintf(stderr, "dijun_net_slad: socket path too long\n");
        return 2;
    }
    ucfg.sock_mode = sock_mode;
    ucfg.admin_uid = admin_uid;
    ucfg.client_idle_timeout_ms = 1000U;
    ucfg.max_request_lifetime_ms = 2000U;
    ucfg.max_clients_per_unpriv_uid = 4U;
    ucfg.max_poll_wait_ms = 50U;

    dijun_sla_fsm_t *fsm = dijun_sla_fsm_create(&policy, NULL, dijun_sla_now_monotonic_ns());
    if (!fsm) {
        fprintf(stderr, "dijun_net_slad: fsm create failed\n");
        return 1;
    }

    dijun_sla_uds_server_t *srv = dijun_sla_uds_create(&ucfg, fsm);
    if (!srv) {
        fprintf(stderr, "dijun_net_slad: uds create failed on %s\n", sock_path);
        dijun_sla_fsm_destroy(fsm);
        return 1;
    }

    /* P1-6: Attach read-only Generic Netlink multicast listeners when enabled (degrade cleanly if absent) */
    if (policy.enabled) {
        const struct {
            const char *fam;
            const char *grp;
            int kind;
        } mc_specs[3] = {
            { DIJUN_MIICMP_GENL_NAME, DIJUN_MIICMP_MCGRP_EVENT, DIJUN_SLA_NL_LISTEN_MIICMP },
            { DIJUN_MINET_GENL_NAME, DIJUN_MINET_MCGRP_EVENT, DIJUN_SLA_NL_LISTEN_MINET },
            { DIJUN_MIWILL_GENL_NAME, DIJUN_MIWILL_MCGRP_EVENT, DIJUN_SLA_NL_LISTEN_MIWILL },
        };
        for (size_t i = 0; i < 3; i++) {
            int nfd = dijun_sla_nl_open_mcgrp_listener(mc_specs[i].fam, mc_specs[i].grp);
            if (nfd >= 0) {
                if (dijun_sla_uds_attach_nl_fd(srv, nfd, mc_specs[i].kind) < 0) {
                    (void)dijun_sla_close_fd(&nfd);
                }
            }
        }
    }

    g_stop_pipe_wfd = (sig_atomic_t)dijun_sla_uds_get_stop_fd(srv);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    (void)sigaction(SIGPIPE, &sa_ign, NULL);

    rc = dijun_sla_uds_run(srv);

    g_stop_pipe_wfd = -1;
    dijun_sla_uds_destroy(srv);
    dijun_sla_fsm_destroy(fsm);
    return (rc == 0) ? 0 : 1;
}
