/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_tx_cli.c - OHOS musl CLI & zero-polling /dev/unix/socket/dijun/ir.v1
 * host responder for dual-channel ConsumerIR (/dev/ir_spi).
 *
 * Modes:
 *   --self-test                      Offline encoder + boundary sanity check (zero /dev touch)
 *   --freq <hz> --pattern <u1,u2..>  Direct serialized transmit via dijun_ir_core flock arbiter
 *   --serve-v1 [--sock <path>]       Zero-polling poll()/accept() ir.v1 responder for AnCo Mi Remote
 *   --client-freqs [--sock <path>]   Query supported carrier freq ranges over ir.v1
 *   --client-tx --freq <hz> --pattern <csv> [--sock <path>]
 *   --client-stats [--sock <path>]   Fetch arbitration & transmit counters over ir.v1
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_core.h"
#include "dijun_ir_v1_proto.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile int g_cli_stop = 0;

static void on_term_signal(int sig)
{
    (void)sig;
    __atomic_store_n(&g_cli_stop, 1, __ATOMIC_RELEASE);
}

static int parse_pattern_csv(const char *csv, int32_t *out, int max_cnt)
{
    if (csv == NULL || csv[0] == '\0') {
        return -EINVAL;
    }
    int cnt = 0;
    const char *p = csv;
    while (*p != '\0') {
        if (cnt >= max_cnt) {
            return -E2BIG;
        }
        char *endp = NULL;
        errno = 0;
        long v = strtol(p, &endp, 10);
        if (errno != 0 || endp == p || v < DIJUN_IR_MIN_PULSE_US || v > DIJUN_IR_MAX_PULSE_US) {
            return -EINVAL;
        }
        out[cnt++] = (int32_t)v;
        if (*endp == ',') {
            p = endp + 1;
            if (*p == '\0') {
                return -EINVAL;
            }
        } else if (*endp == '\0') {
            break;
        } else {
            return -EINVAL;
        }
    }
    return cnt;
}

static int run_self_test(void)
{
    static const int32_t kNecSample[] = {
        9000, 4500, 560, 560, 560, 1690, 560, 560, 560, 1690, 560
    };
    uint32_t *words = NULL;
    struct dijun_ir_encode_meta meta;
    memset(&meta, 0, sizeof(meta));
    int rc = dijun_ir_encode_spi_words(38000, kNecSample,
                                       (int)(sizeof(kNecSample) / sizeof(kNecSample[0])),
                                       &words, &meta);
    if (rc != 0 || words == NULL) {
        return 1;
    }
    int reject_lo = dijun_ir_validate_request(29999, kNecSample, 4);
    int reject_hi = dijun_ir_validate_request(60001, kNecSample, 4);
    int ok = (meta.period_bits == 51U && meta.high_bits == 20U &&
              meta.duty_pct_x10 >= 300U && meta.duty_pct_x10 <= 500U &&
              (meta.byte_len % 1024U) == 0U && meta.byte_len <= DIJUN_IR_MAX_BYTES &&
              reject_lo == -EINVAL && reject_hi == -EINVAL);
    printf("%s build=%s freq=38000 period=%u high=%u duty=%.1f%% bits=%llu bytes=%u\n",
           ok ? "IR_SELFTEST_PASS" : "IR_SELFTEST_FAIL",
           DIJUN_IR_BUILD_TAG, meta.period_bits, meta.high_bits,
           (double)meta.duty_pct_x10 / 10.0,
           (unsigned long long)meta.total_bits, meta.byte_len);
    free(words);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    int freq = 38000;
    const char *csv = NULL;
    const char *sock_path = NULL;
    int self_test = 0;
    int serve_v1 = 0;
    int client_freqs = 0;
    int client_caps = 0;
    int client_tx = 0;
    int client_stats = 0;
    int explicit_dev = 0;
    int use_ex = 0;
    struct dijun_ir_tx_params tx_params;
    memset(&tx_params, 0, sizeof(tx_params));

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--freq") == 0 && i + 1 < argc) {
            freq = (int)strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pattern") == 0 && i + 1 < argc) {
            csv = argv[++i];
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--emitter") == 0 && i + 1 < argc) {
            const char *em = argv[++i];
            if (strcmp(em, "auto") == 0) {
                tx_params.emitter = DIJUN_IR_EMITTER_AUTO;
            } else if (strcmp(em, "top") == 0) {
                tx_params.emitter = DIJUN_IR_EMITTER_TOP;
            } else if (strcmp(em, "rear") == 0) {
                tx_params.emitter = DIJUN_IR_EMITTER_REAR;
            } else {
                fprintf(stderr, "ERR invalid emitter: %s\n", em);
                return 2;
            }
            use_ex = 1;
        } else if (strcmp(argv[i], "--duty") == 0 && i + 1 < argc) {
            long dv = strtol(argv[++i], NULL, 10);
            if (dv < 0 || dv > 100) {
                fprintf(stderr, "ERR invalid duty: %ld\n", dv);
                return 2;
            }
            tx_params.duty_pct = (uint32_t)dv;
            use_ex = 1;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            long tv = strtol(argv[++i], NULL, 10);
            if (tv < 0 || tv > (long)DIJUN_IR_MAX_TIMEOUT_MS) {
                fprintf(stderr, "ERR invalid timeout-ms: %ld\n", tv);
                return 2;
            }
            tx_params.timeout_ms = (uint32_t)tv;
            use_ex = 1;
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            explicit_dev = 1;
            (void)setenv("DIJUN_IR_SPI_DEV", argv[++i], 1);
        } else if (strcmp(argv[i], "--lock") == 0 && i + 1 < argc) {
            (void)setenv("DIJUN_IR_LOCK_PATH", argv[++i], 1);
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--serve-v1") == 0) {
            serve_v1 = 1;
        } else if (strcmp(argv[i], "--client-freqs") == 0) {
            client_freqs = 1;
        } else if (strcmp(argv[i], "--client-caps") == 0) {
            client_caps = 1;
        } else if (strcmp(argv[i], "--client-tx") == 0) {
            client_tx = 1;
        } else if (strcmp(argv[i], "--client-stats") == 0) {
            client_stats = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            puts("Usage: dijun-ir-tx [--self-test | --serve-v1 [--sock <p>] | "
                 "--client-freqs | --client-caps | --client-stats | "
                 "[--client-tx] --freq <hz> --pattern <u1,u2,...> "
                 "[--emitter auto|top|rear] [--duty 30..50] [--timeout-ms N] "
                 "[--dev <p>] [--lock <p>]]");
            return 0;
        } else {
            fprintf(stderr, "ERR unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (self_test) {
        return run_self_test();
    }

    if (serve_v1) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_term_signal;
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)signal(SIGPIPE, SIG_IGN);

        int lfd = dijun_ir_v1_listen_open(sock_path);
        if (lfd < 0) {
            fprintf(stderr, "ERR ir.v1 listen failed rc=%d\n", lfd);
            return 1;
        }
        int rc = dijun_ir_v1_serve_loop(lfd, &g_cli_stop);
        close(lfd);
        return (rc == 0) ? 0 : 1;
    }

    if (client_freqs) {
        struct dijun_ir_freq_range r[DIJUN_IR_V1_MAX_FREQS];
        size_t n = 0U;
        int rc = dijun_ir_v1_client_get_freqs(sock_path, r, DIJUN_IR_V1_MAX_FREQS, &n);
        if (rc != 0) {
            fprintf(stderr, "ERR ir.v1 get_freqs rc=%d\n", rc);
            return 1;
        }
        printf("IR_V1_FREQS count=%zu", n);
        for (size_t i = 0U; i < n; ++i) {
            printf(" [%d..%d]", r[i].min_hz, r[i].max_hz);
        }
        putchar('\n');
        return 0;
    }

    if (client_caps) {
        struct dijun_ir_capabilities caps;
        memset(&caps, 0, sizeof(caps));
        int rc = dijun_ir_v1_client_get_capabilities(sock_path, &caps);
        if (rc != 0) {
            fprintf(stderr, "ERR ir.v1 get_caps rc=%d\n", rc);
            return 1;
        }
        printf("IR_V1_CAPS emitters=%u mask=0x%x default=%u freq=[%u..%u] duty=[%u..%u] burst_max_us=%u\n",
               caps.emitter_count, caps.emitter_mask, caps.default_emitter,
               caps.min_carrier_hz, caps.max_carrier_hz,
               caps.min_duty_pct, caps.max_duty_pct, caps.max_burst_us);
        return 0;
    }

    if (client_stats) {
        struct dijun_ir_stats st;
        memset(&st, 0, sizeof(st));
        int rc = dijun_ir_v1_client_get_stats(sock_path, &st);
        if (rc != 0) {
            fprintf(stderr, "ERR ir.v1 get_stats rc=%d\n", rc);
            return 1;
        }
        printf("IR_V1_STATS ok=%llu native=%llu cont=%llu err=%llu locks=%llu cont=%llu\n",
               (unsigned long long)st.tx_ok_total,
               (unsigned long long)st.tx_ok_native,
               (unsigned long long)st.tx_ok_container,
               (unsigned long long)st.tx_err_total,
               (unsigned long long)st.lock_acquires,
               (unsigned long long)st.lock_contentions);
        return 0;
    }

    if (csv == NULL) {
        fputs("ERR missing --pattern or mode\n", stderr);
        return 2;
    }

    int32_t *pat = (int32_t *)calloc(DIJUN_IR_MAX_PATTERN_LEN, sizeof(int32_t));
    if (pat == NULL) {
        return 1;
    }
    int plen = parse_pattern_csv(csv, pat, DIJUN_IR_MAX_PATTERN_LEN);
    if (plen <= 0) {
        fprintf(stderr, "ERR invalid pattern rc=%d\n", plen);
        free(pat);
        return 2;
    }

    if (client_tx || !explicit_dev) {
        uint32_t spi_bytes = 0U;
        int rc = use_ex
                     ? dijun_ir_v1_client_transmit_ex(sock_path, freq, pat, plen,
                                                      DIJUN_IR_CHAN_CLI, &tx_params, &spi_bytes)
                     : dijun_ir_v1_client_transmit_chan(sock_path, freq, pat, plen,
                                                        DIJUN_IR_CHAN_CLI, &spi_bytes);
        if (rc == 0) {
            free(pat);
            printf("IR_V1_TX_OK build=%s freq=%d segs=%d emitter=%d duty=%u bytes=%u\n",
                   DIJUN_IR_BUILD_TAG, freq, plen, (int)tx_params.emitter,
                   tx_params.duty_pct ? tx_params.duty_pct : DIJUN_IR_DEFAULT_DUTY_PCT,
                   spi_bytes);
            return 0;
        }
        if (client_tx || (rc != -ENOENT && rc != -ECONNREFUSED)) {
            free(pat);
            fprintf(stderr, "ERR ir.v1 transmit rc=%d\n", rc);
            return 1;
        }
    }

    struct dijun_ir_encode_meta meta;
    memset(&meta, 0, sizeof(meta));
    int rc = dijun_ir_transmit_ex(freq, pat, plen, DIJUN_IR_CHAN_CLI,
                                  use_ex ? &tx_params : NULL, &meta);
    free(pat);
    if (rc != 0) {
        fprintf(stderr, "ERR transmit rc=%d\n", rc);
        return 1;
    }
    printf("IR_TX_OK build=%s freq=%d segs=%d emitter=%d bits=%llu period=%u high=%u duty=%.1f%% bytes=%u\n",
           DIJUN_IR_BUILD_TAG, freq, plen, (int)tx_params.emitter,
           (unsigned long long)meta.total_bits,
           meta.period_bits, meta.high_bits,
           (double)meta.duty_pct_x10 / 10.0, meta.byte_len);
    return 0;
}
