/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_idle_maint.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t bounded_len(const char *s, size_t max_len)
{
    size_t n = 0u;
    if (!s) {
        return 0u;
    }
    while (n <= max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

static bool copy_cli_arg(char *dst, size_t cap, const char *src)
{
    size_t n = bounded_len(src, cap - 1u);
    if (n == 0u || n >= cap) {
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
    return true;
}

static void print_usage(void)
{
    static const char msg[] =
        "Usage: dijun_idle_maintctl [--socket <path>] "
        "<ping|version|status|trigger|cancel|reset-cooldown|set-screen-off-sec N>\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1u);
}

int main(int argc, char **argv)
{
    char sock[DIJUN_IM_SOCK_PATH_MAX];
    if (!copy_cli_arg(sock, sizeof(sock), DIJUN_IM_DEFAULT_SOCK_PATH)) {
        return 1;
    }

    int idx = 1;
    while (idx < argc) {
        if (strcmp(argv[idx], "--socket") == 0) {
            if (idx + 1 >= argc || !copy_cli_arg(sock, sizeof(sock), argv[idx + 1])) {
                return 2;
            }
            idx += 2;
        } else if (strcmp(argv[idx], "--help") == 0 || strcmp(argv[idx], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        print_usage();
        return 2;
    }

    char cmd[DIJUN_IM_UDS_MAX_REQ];
    cmd[0] = '\0';
    const char *op = argv[idx];
    if (strcmp(op, "ping") == 0 && idx + 1 == argc) {
        (void)snprintf(cmd, sizeof(cmd), "PING");
    } else if (strcmp(op, "version") == 0 && idx + 1 == argc) {
        (void)snprintf(cmd, sizeof(cmd), "VERSION");
    } else if (strcmp(op, "status") == 0 && idx + 1 == argc) {
        (void)snprintf(cmd, sizeof(cmd), "STATUS");
    } else if (strcmp(op, "trigger") == 0 && idx + 1 == argc) {
        (void)snprintf(cmd, sizeof(cmd), "TRIGGER");
    } else if (strcmp(op, "cancel") == 0 && idx + 1 == argc) {
        (void)snprintf(cmd, sizeof(cmd), "CANCEL");
    } else if (strcmp(op, "reset-cooldown") == 0 && idx + 1 == argc) {
        (void)snprintf(cmd, sizeof(cmd), "RESET_COOLDOWN");
    } else if (strcmp(op, "set-screen-off-sec") == 0 && idx + 2 == argc) {
        size_t vlen = bounded_len(argv[idx + 1], 16u);
        if (vlen == 0u || vlen > 10u) {
            return 2;
        }
        for (size_t i = 0u; i < vlen; ++i) {
            if (argv[idx + 1][i] < '0' || argv[idx + 1][i] > '9') {
                return 2;
            }
        }
        int n = snprintf(cmd, sizeof(cmd), "SET_SCREEN_OFF_SEC %s", argv[idx + 1]);
        if (n <= 0 || n >= (int)sizeof(cmd)) {
            return 2;
        }
    } else {
        print_usage();
        return 2;
    }

    char resp[DIJUN_IM_UDS_MAX_RESP];
    int rc = dijun_im_uds_client_request(sock, cmd, DIJUN_IM_DEF_UDS_TIMEOUT_MS,
                                         resp, sizeof(resp));
    if (rc != 0) {
        char line[96];
        int n = snprintf(line, sizeof(line), "request failed rc=%d\n", rc);
        if (n > 0) {
            size_t wn = (n < (int)sizeof(line)) ? (size_t)n : sizeof(line) - 1u;
            (void)write(STDERR_FILENO, line, wn);
        }
        return 1;
    }

    size_t rlen = bounded_len(resp, sizeof(resp) - 1u);
    if (rlen > 0u) {
        (void)write(STDOUT_FILENO, resp, rlen);
        (void)write(STDOUT_FILENO, "\n", 1u);
    }
    return (rlen >= 3u && memcmp(resp, "OK ", 3u) == 0) ? 0 : 1;
}
