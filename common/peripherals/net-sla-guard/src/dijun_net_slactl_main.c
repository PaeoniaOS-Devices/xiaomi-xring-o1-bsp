/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_net_slactl_main.c - Control CLI for dijun_net_slad.
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--socket <path>] [--timeout-ms <ms>] "
            "<ping|status|screen on|off|game-add <uid>|game-del <uid>|game-clear|"
            "dual-link on|off|reset|shutdown>\n",
            prog ? prog : "dijun_net_slactl");
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_NET_SLA_DEFAULT_SOCK;
    uint32_t timeout_ms = 1000U;
    int idx = 1;

    while (idx < argc) {
        if (strcmp(argv[idx], "--socket") == 0 && idx + 1 < argc) {
            sock_path = argv[idx + 1];
            idx += 2;
        } else if (strcmp(argv[idx], "--timeout-ms") == 0 && idx + 1 < argc) {
            char *endp = NULL;
            errno = 0;
            unsigned long t = strtoul(argv[idx + 1], &endp, 10);
            if (errno != 0 || !endp || *endp != '\0' || t == 0 || t > 60000UL) {
                fprintf(stderr, "dijun_net_slactl: invalid timeout-ms\n");
                return 2;
            }
            timeout_ms = (uint32_t)t;
            idx += 2;
        } else if (strcmp(argv[idx], "--help") == 0 || strcmp(argv[idx], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        print_usage(argv[0]);
        return 2;
    }

    const char *cmd_name = argv[idx++];
    uint16_t cmd = 0;
    uint8_t req[8];
    uint32_t req_len = 0;

    if (strcmp(cmd_name, "ping") == 0 && idx == argc) {
        cmd = DIJUN_SLA_CMD_PING;
    } else if (strcmp(cmd_name, "status") == 0 && idx == argc) {
        cmd = DIJUN_SLA_CMD_STATUS;
    } else if (strcmp(cmd_name, "screen") == 0 && idx + 1 == argc) {
        cmd = DIJUN_SLA_CMD_SET_SCREEN;
        if (strcmp(argv[idx], "on") == 0) {
            req[0] = 1U;
        } else if (strcmp(argv[idx], "off") == 0) {
            req[0] = 0U;
        } else {
            print_usage(argv[0]);
            return 2;
        }
        req_len = 1U;
    } else if ((strcmp(cmd_name, "game-add") == 0 || strcmp(cmd_name, "game-del") == 0) &&
               idx + 1 == argc) {
        char *endp = NULL;
        errno = 0;
        unsigned long u = strtoul(argv[idx], &endp, 10);
        if (errno != 0 || !endp || *endp != '\0' || u == 0 || u >= (unsigned long)UINT32_MAX) {
            fprintf(stderr, "dijun_net_slactl: invalid target uid\n");
            return 2;
        }
        cmd = (strcmp(cmd_name, "game-add") == 0) ? DIJUN_SLA_CMD_GAME_ADD
                                                  : DIJUN_SLA_CMD_GAME_DEL;
        put_le32(req, (uint32_t)u);
        req_len = 4U;
    } else if (strcmp(cmd_name, "game-clear") == 0 && idx == argc) {
        cmd = DIJUN_SLA_CMD_GAME_CLEAR;
    } else if (strcmp(cmd_name, "dual-link") == 0 && idx + 1 == argc) {
        cmd = DIJUN_SLA_CMD_SET_DUAL_LINK;
        if (strcmp(argv[idx], "on") == 0) {
            req[0] = 1U;
        } else if (strcmp(argv[idx], "off") == 0) {
            req[0] = 0U;
        } else {
            print_usage(argv[0]);
            return 2;
        }
        req_len = 1U;
    } else if (strcmp(cmd_name, "reset") == 0 && idx == argc) {
        cmd = DIJUN_SLA_CMD_RESET;
    } else if (strcmp(cmd_name, "shutdown") == 0 && idx == argc) {
        cmd = DIJUN_SLA_CMD_SHUTDOWN;
    } else {
        print_usage(argv[0]);
        return 2;
    }

    int32_t status = 0;
    uint8_t resp[DIJUN_NET_SLA_UDS_MAX_PAYLOAD];
    size_t resp_len = 0;
    int rc = dijun_sla_uds_client_call(sock_path, cmd,
                                       (req_len > 0) ? req : NULL, req_len,
                                       timeout_ms, &status,
                                       resp, sizeof(resp), &resp_len);
    if (rc < 0) {
        fprintf(stderr, "dijun_net_slactl: rpc failed: %d\n", rc);
        return 1;
    }
    if (status < 0) {
        fprintf(stderr, "dijun_net_slactl: command error: %d\n", status);
        return 1;
    }

    if (cmd == DIJUN_SLA_CMD_PING) {
        if (resp_len != 4 || memcmp(resp, "PONG", 4) != 0) {
            fprintf(stderr, "dijun_net_slactl: unexpected ping reply\n");
            return 1;
        }
        printf("PONG\n");
    } else if (cmd == DIJUN_SLA_CMD_STATUS) {
        if (resp_len != sizeof(dijun_sla_status_snapshot_t)) {
            fprintf(stderr, "dijun_net_slactl: bad status size %zu\n", resp_len);
            return 1;
        }
        dijun_sla_status_snapshot_t snap;
        memcpy(&snap, resp, sizeof(snap));
        printf("state=%u screen_on=%u dual_link_req=%u dual_link_active=%u "
               "icmp_guard=%u game_uids=%u transitions=%llu rollbacks=%llu "
               "err_miicmp=%d err_minet=%d err_miwill=%d err_sla=%d\n",
               snap.state, snap.screen_on, snap.dual_link_requested,
               snap.dual_link_active, snap.icmp_guard_active,
               snap.active_game_uid_cnt,
               (unsigned long long)snap.transitions,
               (unsigned long long)snap.clock_rollbacks,
               snap.last_miicmp_err, snap.last_minet_err,
               snap.last_miwill_err, snap.last_sla_err);
    } else {
        printf("OK\n");
    }
    return 0;
}
