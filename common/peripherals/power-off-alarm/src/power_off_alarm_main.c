/* SPDX-License-Identifier: Apache-2.0
 * power_off_alarm_main.c - One-shot (zero-daemon, zero-polling) OHOS musl CLI
 * for XRING O1 hardware RTC power-off alarm.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_power_off_alarm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void)
{
    fprintf(stderr,
            "Usage: dijun_power_off_alarm [options] <cmd> [arg]\n"
            "Options:\n"
            "  --sysroot <dir>     Root prefix (default /)\n"
            "  --rtc <path>        RTC device relpath (default /dev/rtc0)\n"
            "  --min-lead <sec>    Minimum lead seconds (default 60)\n"
            "  --boot-lead <sec>   Pre-boot wake lead seconds (0..600, default 0)\n"
            "  --json              JSON output for status/get\n"
            "Commands:\n"
            "  set <epoch_sec>     Arm hardware RTC power-off alarm\n"
            "  clear               Disarm hardware RTC power-off alarm\n"
            "  apply-param <val>   0 -> clear; >0 -> set <val>\n"
            "  sync-shutdown       Commit or expire pending alarm at shutdown\n"
            "  get | status        Show current RTC time, hw alarm, and persisted state\n"
            "  rtc-time            Print hardware RTC epoch seconds\n");
}

int main(int argc, char **argv)
{
    dijun_poa_config_t cfg;
    dijun_poa_config_init_default(&cfg);
    bool want_json = false;

    int i = 1;
    while (i < argc && strncmp(argv[i], "--", 2U) == 0) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--rtc") == 0 && i + 1 < argc) {
            snprintf(cfg.rtc_dev, sizeof(cfg.rtc_dev), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--min-lead") == 0 && i + 1 < argc) {
            int64_t v = 0;
            if (!dijun_poa_parse_epoch_strict(argv[++i], &v)) {
                fprintf(stderr, "ERROR: invalid --min-lead\n");
                return 2;
            }
            cfg.min_lead_sec = v;
        } else if (strcmp(argv[i], "--boot-lead") == 0 && i + 1 < argc) {
            int64_t v = 0;
            if (!dijun_poa_parse_epoch_strict(argv[++i], &v)) {
                fprintf(stderr, "ERROR: invalid --boot-lead\n");
                return 2;
            }
            cfg.boot_lead_sec = v;
        } else if (strcmp(argv[i], "--use-timerfd12") == 0) {
            fprintf(stderr,
                    "WARN: --use-timerfd12 is unsupported in one-shot CLI (closing timerfd cancels "
                    "CLOCK_POWEROFF_ALARM); using persistent hardware /dev/rtc0 RTC_WKALM_SET only\n");
            cfg.use_timerfd12 = false;
        } else if (strcmp(argv[i], "--json") == 0) {
            want_json = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage();
            return 0;
        } else {
            fprintf(stderr, "ERROR: unknown option: %s\n", argv[i]);
            print_usage();
            return 2;
        }
        ++i;
    }

    if (i >= argc) {
        print_usage();
        return 2;
    }
    const char *cmd = argv[i++];

    if (strcmp(cmd, "set") == 0) {
        if (i >= argc) {
            fprintf(stderr, "ERROR: set requires <epoch_sec>\n");
            return 2;
        }
        int64_t ep = 0;
        if (!dijun_poa_parse_epoch_strict(argv[i], &ep)) {
            fprintf(stderr, "ERROR: invalid epoch_sec: %s\n", argv[i]);
            return 2;
        }
        dijun_poa_state_t st;
        int rc = dijun_poa_set(&cfg, ep, &st);
        if (rc != DIJUN_POA_OK) {
            fprintf(stderr, "ERROR: set failed (%s rc=%d)\n", dijun_poa_strerror(rc), rc);
            return 1;
        }
        printf("OK armed=1 target=%lld wake=%lld rtc_now=%lld\n",
               (long long)st.target_epoch_sec,
               (long long)st.wake_epoch_sec,
               (long long)st.updated_rtc_sec);
        return 0;
    }

    if (strcmp(cmd, "clear") == 0) {
        int rc = dijun_poa_clear(&cfg);
        if (rc != DIJUN_POA_OK) {
            fprintf(stderr, "ERROR: clear failed (%s rc=%d)\n", dijun_poa_strerror(rc), rc);
            return 1;
        }
        printf("OK armed=0\n");
        return 0;
    }

    if (strcmp(cmd, "apply-param") == 0) {
        if (i >= argc) {
            fprintf(stderr, "ERROR: apply-param requires <val>\n");
            return 2;
        }
        dijun_poa_state_t st;
        int rc = dijun_poa_apply_param(&cfg, argv[i], &st);
        if (rc != DIJUN_POA_OK) {
            fprintf(stderr, "ERROR: apply-param failed (%s rc=%d)\n", dijun_poa_strerror(rc), rc);
            return 1;
        }
        printf("OK armed=%d target=%lld wake=%lld\n",
               st.armed ? 1 : 0, (long long)st.target_epoch_sec, (long long)st.wake_epoch_sec);
        return 0;
    }

    if (strcmp(cmd, "sync-shutdown") == 0) {
        bool armed = false;
        int64_t wake_sec = 0;
        int rc = dijun_poa_sync_shutdown(&cfg, &armed, &wake_sec);
        if (rc != DIJUN_POA_OK) {
            fprintf(stderr, "ERROR: sync-shutdown failed (%s rc=%d)\n", dijun_poa_strerror(rc), rc);
            return 1;
        }
        printf("OK shutdown_synced armed=%d wake=%lld\n", armed ? 1 : 0, (long long)wake_sec);
        return 0;
    }

    if (strcmp(cmd, "rtc-time") == 0) {
        int64_t rtc_now = 0;
        int rc = dijun_poa_read_rtc_time(&cfg, &rtc_now);
        if (rc != DIJUN_POA_OK) {
            fprintf(stderr, "ERROR: rtc-time failed (%s rc=%d)\n", dijun_poa_strerror(rc), rc);
            return 1;
        }
        printf("%lld\n", (long long)rtc_now);
        return 0;
    }

    if (strcmp(cmd, "get") == 0 || strcmp(cmd, "status") == 0) {
        dijun_poa_status_t st;
        int rc = dijun_poa_get_status(&cfg, &st);
        if (want_json) {
            printf("{\"hw_readable\":%s,\"rtc_now\":%lld,\"hw_enabled\":%s,\"hw_epoch\":%lld,"
                   "\"state_present\":%s,\"state_armed\":%s,\"state_target\":%lld,\"state_wake\":%lld}\n",
                   st.hw_readable ? "true" : "false",
                   (long long)st.rtc_now_sec,
                   st.hw_alarm.enabled ? "true" : "false",
                   (long long)st.hw_alarm.epoch_sec,
                   st.state_present ? "true" : "false",
                   st.state.armed ? "true" : "false",
                   (long long)st.state.target_epoch_sec,
                   (long long)st.state.wake_epoch_sec);
        } else {
            printf("rtc_now=%lld hw_enabled=%d hw_epoch=%lld state_armed=%d state_target=%lld state_wake=%lld\n",
                   (long long)st.rtc_now_sec,
                   st.hw_alarm.enabled ? 1 : 0,
                   (long long)st.hw_alarm.epoch_sec,
                   st.state.armed ? 1 : 0,
                   (long long)st.state.target_epoch_sec,
                   (long long)st.state.wake_epoch_sec);
        }
        return (rc == DIJUN_POA_OK) ? 0 : 1;
    }

    fprintf(stderr, "ERROR: unknown command: %s\n", cmd);
    print_usage();
    return 2;
}
