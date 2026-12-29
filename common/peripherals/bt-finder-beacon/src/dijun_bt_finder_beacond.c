/* SPDX-License-Identifier: Apache-2.0
 * dijun_bt_finder_beacond.c - On-demand MT6639 powered-off BLE finder beacon daemon.
 *
 * Default disabled: exits 0 immediately without binding a socket when policy enabled=false
 * unless --serve is explicitly passed for isolated IPC testing.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bt_finder_beacon.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static dijun_btf_ctx_t * volatile g_ctx = NULL;

static void on_term_sig(int sig)
{
    (void)sig;
    dijun_btf_ctx_t *c = g_ctx;
    if (c) {
        dijun_btf_server_request_stop(c);
    }
}

static int parse_uid_strict(const char *s, uid_t *out)
{
    size_t len = 0U;
    if (dijun_btf_strnlen_checked(s, 16U, &len) != 0 || len == 0U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    uint64_t acc = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return DIJUN_BTF_ERR_INVAL;
        }
        acc = acc * 10ULL + (uint64_t)(s[i] - '0');
        if (acc >= 0xffffffffULL) {
            return DIJUN_BTF_ERR_RANGE;
        }
    }
    *out = (uid_t)acc;
    return DIJUN_BTF_OK;
}

static void stdout_log(void *ctx, const char *line)
{
    (void)ctx;
    if (line) {
        fprintf(stderr, "%s\n", line);
    }
}

int main(int argc, char **argv)
{
    const char *policy_path = DIJUN_BTF_DEFAULT_POLICY_PATH;
    const char *sock_path = DIJUN_BTF_DEFAULT_SOCK;
    const char *stpbt_dev = DIJUN_BTF_DEFAULT_STPBT_DEV;
    int force_serve = 0;
    int health_once = 0;
    int allow_same_uid = 0;
    uid_t extra_uid = 0U;
    int has_extra_uid = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("%s\n", DIJUN_BTF_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
            policy_path = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--stpbt-dev") == 0 && i + 1 < argc) {
            stpbt_dev = argv[++i];
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            if (parse_uid_strict(argv[++i], &extra_uid) != 0) {
                fprintf(stderr, "bt_finder err=invalid_allow_uid\n");
                return 2;
            }
            has_extra_uid = 1;
        } else if (strcmp(argv[i], "--allow-same-uid") == 0) {
            allow_same_uid = 1;
        } else if (strcmp(argv[i], "--serve") == 0) {
            force_serve = 1;
        } else if (strcmp(argv[i], "--health-once") == 0) {
            health_once = 1;
        } else {
            fprintf(stderr, "bt_finder err=invalid_arg\n");
            return 2;
        }
    }

    if (dijun_btf_validate_safe_path(policy_path, 0) != DIJUN_BTF_OK ||
        dijun_btf_validate_safe_path(sock_path, 1) != DIJUN_BTF_OK ||
        dijun_btf_validate_safe_path(stpbt_dev, 0) != DIJUN_BTF_OK) {
        fprintf(stderr, "bt_finder err=blocked_fail_closed\n");
        return 3;
    }

    dijun_btf_policy_t pol;
    dijun_btf_policy_init_default(&pol);
    int prc = dijun_btf_load_policy_file(policy_path, &pol);
    if (prc != DIJUN_BTF_OK) {
        fprintf(stderr, "bt_finder err=policy_load rc=%d\n", prc);
        return 4;
    }

    dijun_btf_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    size_t slen = 0U, dlen = 0U;
    if (dijun_btf_strnlen_checked(sock_path, sizeof(cfg.sock_path), &slen) != DIJUN_BTF_OK ||
        dijun_btf_strnlen_checked(stpbt_dev, sizeof(cfg.stpbt_dev_path), &dlen) != DIJUN_BTF_OK) {
        fprintf(stderr, "bt_finder err=path_too_long\n");
        return 2;
    }
    memcpy(cfg.sock_path, sock_path, slen + 1U);
    memcpy(cfg.stpbt_dev_path, stpbt_dev, dlen + 1U);
    cfg.allow_same_uid = (uint8_t)(allow_same_uid ? 1U : 0U);
    cfg.extra_allowed_uid = extra_uid;
    cfg.has_extra_allowed_uid = (uint8_t)(has_extra_uid ? 1U : 0U);
    cfg.log_fn = stdout_log;

    dijun_btf_ctx_t *ctx = dijun_btf_create(&cfg, &pol);
    if (!ctx) {
        fprintf(stderr, "bt_finder err=create_failed\n");
        return 5;
    }

    if (health_once) {
        dijun_btf_status_t st;
        (void)dijun_btf_get_status(ctx, &st);
        printf("{\"ok\":true,\"state\":\"%s\",\"enabled\":%s,\"hci_profile_verified\":%s}\n",
               dijun_btf_state_name(st.state),
               st.enabled ? "true" : "false",
               st.hci_profile_verified ? "true" : "false");
        dijun_btf_destroy(ctx);
        return 0;
    }

    const char *init_sock_env = getenv("OHOS_SOCKET_dijun_bt_finder_beacon.v1");
    int init_activated = (init_sock_env && init_sock_env[0] != '\0');
    if (!pol.enabled && !force_serve && !init_activated) {
        /* Zero resident background overhead when disabled */
        dijun_btf_destroy(ctx);
        return 0;
    }

    int orc = dijun_btf_server_open(ctx);
    if (orc != DIJUN_BTF_OK) {
        fprintf(stderr, "bt_finder err=server_open rc=%d\n", orc);
        dijun_btf_destroy(ctx);
        return 6;
    }

    struct sigaction sa_pipe;
    memset(&sa_pipe, 0, sizeof(sa_pipe));
    sa_pipe.sa_handler = SIG_IGN;
    sigemptyset(&sa_pipe.sa_mask);
    (void)sigaction(SIGPIPE, &sa_pipe, NULL);

    g_ctx = ctx;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_sig;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    int rrc = dijun_btf_server_run(ctx);
    g_ctx = NULL;
    dijun_btf_destroy(ctx);
    return (rrc == DIJUN_BTF_OK) ? 0 : 7;
}
