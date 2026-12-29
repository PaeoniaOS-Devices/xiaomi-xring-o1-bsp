/* SPDX-License-Identifier: Apache-2.0
 * dijun_ble_wake_main.c - CLI & Daemon entrypoint for BLE Car-Key Wake Whitelist.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ble_wake.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_int g_stop_flag = 0;

static void on_stop_sig(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_stop_flag, 1, memory_order_relaxed);
}

static bool copy_cli_path(char *dst, size_t cap, const char *src)
{
    if (!dst || !src || cap == 0u) return false;
    int n = snprintf(dst, cap, "%s", src);
    return (n > 0 && (size_t)n < cap);
}

static bool parse_cli_rssi(const char *s, int *out)
{
    if (!s || !out || s[0] == '\0') return false;
    const char *p = s;
    if (*p == '-') p++;
    if (*p == '\0') return false;
    for (const char *q = p; *q != '\0'; ++q) {
        if (*q < '0' || *q > '9') return false;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || !endp || *endp != '\0' || v < -127L || v > 20L) {
        return false;
    }
    *out = (int)v;
    return true;
}

int main(int argc, char **argv)
{
    const char *cfg_path   = BLE_WAKE_DEFAULT_CONFIG_PATH;
    const char *event_sock = BLE_WAKE_DEFAULT_EVENT_SOCK;
    const char *match_uuid = NULL;
    const char *match_pkg  = NULL;
    bool check_only = false;
    bool daemon_mode = false;
    int  rssi_val = -55;

    ble_wake_cfg_t cfg;
    ble_wake_cfg_defaults(&cfg);

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_uwb_ble_wake %s\n", DIJUN_BLE_WAKE_VERSION);
            return 0;
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--lease-file") == 0 && i + 1 < argc) {
            if (!copy_cli_path(cfg.lease_file, sizeof(cfg.lease_file), argv[++i])) {
                fprintf(stderr, "ERR --lease-file too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--boot-id-file") == 0 && i + 1 < argc) {
            if (!copy_cli_path(cfg.boot_id_file, sizeof(cfg.boot_id_file), argv[++i])) {
                fprintf(stderr, "ERR --boot-id-file too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--wake-sock") == 0 && i + 1 < argc) {
            if (!copy_cli_path(cfg.wake_sock, sizeof(cfg.wake_sock), argv[++i])) {
                fprintf(stderr, "ERR --wake-sock too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--event-sock") == 0 && i + 1 < argc) {
            event_sock = argv[++i];
        } else if (strcmp(argv[i], "--enable-lease-file") == 0) {
            cfg.enable_lease_file = true;
        } else if (strcmp(argv[i], "--no-lease-file") == 0) {
            cfg.enable_lease_file = false;
        } else if (strcmp(argv[i], "--no-wake-sock") == 0) {
            cfg.enable_wake_sock = false;
        } else if (strcmp(argv[i], "--check-config") == 0) {
            check_only = true;
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = true;
        } else if (strcmp(argv[i], "--match-uuid") == 0 && i + 1 < argc) {
            match_uuid = argv[++i];
        } else if (strcmp(argv[i], "--match-pkg") == 0 && i + 1 < argc) {
            match_pkg = argv[++i];
        } else if (strcmp(argv[i], "--rssi") == 0 && i + 1 < argc) {
            if (!parse_cli_rssi(argv[++i], &rssi_val)) {
                fprintf(stderr, "ERR invalid --rssi (expected integer in [-127, 20])\n");
                return 2;
            }
        } else {
            fprintf(stderr, "Usage: %s [--config P] [--check-config] [--match-uuid U] [--match-pkg P] [--enable-lease-file] [--daemon]\n", argv[0]);
            return 2;
        }
    }

    ble_wake_ctx_t ctx;
    if (ble_wake_init(&ctx, &cfg) != BLE_WAKE_OK) {
        fprintf(stderr, "ERR init failed\n");
        return 1;
    }

    char err[128];
    err[0] = '\0';
    int rc = ble_wake_load_config_file(&ctx, cfg_path, err, sizeof(err));
    if (rc != BLE_WAKE_OK) {
        fprintf(stderr, "ERR load_config rc=%d msg=%s\n", rc, err);
        ble_wake_destroy(&ctx);
        return 1;
    }

    if (check_only) {
        ble_wake_stats_t st;
        ble_wake_get_stats(&ctx, &st);
        printf("CONFIG_OK rules=%u\n", st.rule_count);
        ble_wake_destroy(&ctx);
        return 0;
    }

    if (match_uuid || match_pkg) {
        ble_wake_adv_event_t ev;
        memset(&ev, 0, sizeof(ev));
        if (match_uuid) {
            if (ble_wake_parse_uuid(match_uuid, &ev.service_uuid) != BLE_WAKE_OK) {
                fprintf(stderr, "ERR invalid --match-uuid\n");
                ble_wake_destroy(&ctx);
                return 2;
            }
            ev.has_uuid = true;
        }
        if (match_pkg) {
            if (!ble_wake_validate_pkg_name(match_pkg)) {
                fprintf(stderr, "ERR invalid --match-pkg\n");
                ble_wake_destroy(&ctx);
                return 2;
            }
            snprintf(ev.pkg_name, sizeof(ev.pkg_name), "%s", match_pkg);
            ev.has_pkg = true;
        }
        ev.rssi_dbm = (int8_t)((rssi_val < -127) ? -127 : ((rssi_val > 20) ? 20 : rssi_val));
        ble_wake_action_t act;
        ble_wake_decision_t d = ble_wake_process_event(&ctx, &ev, &act);
        printf("DECISION=%s REASON=%s LEASE_MS=%u\n",
               ble_wake_decision_name(d),
               (d == BLE_WAKE_DECISION_WAKE) ? act.reason : "-",
               (d == BLE_WAKE_DECISION_WAKE) ? act.lease_ms : 0u);
        ble_wake_destroy(&ctx);
        return (d == BLE_WAKE_DECISION_WAKE) ? 0 : 1;
    }

    if (daemon_mode) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_IGN;
        (void)sigaction(SIGPIPE, &sa, NULL);
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_stop_sig;
        sa.sa_flags = 0; /* Intentionally NO SA_RESTART so poll/accept wake promptly */
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
        int drc = ble_wake_run_daemon(&ctx, event_sock, cfg_path, &g_stop_flag);
        ble_wake_destroy(&ctx);
        return (drc == BLE_WAKE_OK) ? 0 : 1;
    }

    ble_wake_stats_t st;
    ble_wake_get_stats(&ctx, &st);
    char json[512];
    if (ble_wake_format_status_json(&st, json, sizeof(json)) > 0) {
        fputs(json, stdout);
    }
    ble_wake_destroy(&ctx);
    return 0;
}
