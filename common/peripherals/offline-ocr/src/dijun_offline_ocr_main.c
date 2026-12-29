/* SPDX-License-Identifier: Apache-2.0
 * dijun_offline_ocr_main.c - On-demand zero-resident CLI for B-13 offline OCR.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_offline_ocr.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int g_ocr_stop = 0;

static void on_ocr_signal(int sig)
{
    (void)sig;
    __atomic_store_n(&g_ocr_stop, 1, __ATOMIC_RELEASE);
}

static int run_self_test(void)
{
    struct dijun_ocr_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.lib_path = "/vendor/lib64/dijun_ocr/nonexistent_self_test.so";
    cfg.require_model_dir = 0;
    cfg.timeout_ms = 500U;
    cfg.idle_unload_ms = 1000U;

    struct dijun_ocr_engine *eng = dijun_ocr_engine_create(&cfg);
    if (eng == NULL) {
        puts("{\"ok\":false,\"stage\":\"create\"}");
        return 1;
    }
    uint8_t px[12] = { 0 };
    struct dijun_ocr_image_view view = {
        .width = 2U, .height = 2U, .stride_bytes = 6U,
        .format = DIJUN_OCR_FMT_RGB888, .data = px, .data_len = sizeof(px),
    };
    struct dijun_ocr_result res;
    int rc = dijun_ocr_recognize_buffer(eng, &view, &res);
    int ok = (rc == DIJUN_OCR_ERR_MISSING_LIB);
    printf("{\"ok\":%s,\"abi_version\":%u,\"fail_closed_rc\":%d,\"error_name\":\"%s\",\"zero_cloud\":true,\"seeded_only\":true}\n",
           ok ? "true" : "false", dijun_ocr_abi_version(), rc, dijun_ocr_err_name(rc));
    dijun_ocr_result_free(&res);
    dijun_ocr_engine_destroy(eng);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *input_p = NULL;
    const char *fmt_s = "auto";
    const char *lib_p = DIJUN_OCR_DEFAULT_LIB_PATH;
    const char *model_dir = DIJUN_OCR_DEFAULT_MODEL_DIR;
    const char *cache_dir = DIJUN_OCR_DEFAULT_CACHE_DIR;
    const char *sha_s = NULL;
    const char *sock_p = NULL;
    uint32_t raw_w = 0U, raw_h = 0U;
    uint32_t timeout_ms = DIJUN_OCR_DEFAULT_TIMEOUT_MS;
    uint32_t idle_ms = DIJUN_OCR_DEFAULT_IDLE_MS;
    int require_model = 1;
    int isolate_fork = 0;
    int probe_only = 0;
    int serve_mode = 0;
    int self_test = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
            input_p = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            fmt_s = argv[++i];
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            raw_w = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            raw_h = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_p = argv[++i];
        } else if (strcmp(argv[i], "--model-dir") == 0 && i + 1 < argc) {
            model_dir = argv[++i];
        } else if (strcmp(argv[i], "--no-require-model") == 0) {
            require_model = 0;
        } else if (strcmp(argv[i], "--cache-dir") == 0 && i + 1 < argc) {
            cache_dir = argv[++i];
        } else if (strcmp(argv[i], "--sha256") == 0 && i + 1 < argc) {
            sha_s = argv[++i];
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--idle-ms") == 0 && i + 1 < argc) {
            idle_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--isolate") == 0) {
            isolate_fork = 1;
        } else if (strcmp(argv[i], "--probe-only") == 0) {
            probe_only = 1;
        } else if (strcmp(argv[i], "--serve-ondemand") == 0) {
            serve_mode = 1;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_p = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            puts("Usage: dijun_offline_ocr [--self-test | --probe-only --lib <p> | "
                 "--input <file> [--format auto|ppm|pgm|rgb|rgba|gray|nv21] "
                 "[--width W --height H] [--lib <p>] [--model-dir <d>] [--no-require-model] "
                 "[--sha256 hex] [--timeout-ms ms] [--isolate] | "
                 "--serve-ondemand --socket <p> --idle-ms <ms>]");
            return 0;
        } else {
            fprintf(stderr, "ERR unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (self_test) {
        return run_self_test();
    }

    if (probe_only) {
        struct dijun_ocr_elf_probe pr;
        int rc = dijun_ocr_probe_elf(lib_p, &pr);
        printf("{\"ok\":%s,\"rc\":%d,\"error_name\":\"%s\",\"exists\":%s,"
               "\"elf64\":%s,\"aarch64\":%s,\"shared_obj\":%s,"
               "\"android_bionic\":%s,\"needs_libxnn\":%s,\"needs_liblog\":%s,"
               "\"needs_libcpp_shared\":%s,\"has_docdet_jni\":%s,"
               "\"needed_count\":%u,\"sha256\":\"%s\"}\n",
               (rc == DIJUN_OCR_OK) ? "true" : "false",
               rc, dijun_ocr_err_name(rc),
               pr.exists ? "true" : "false",
               pr.is_elf64 ? "true" : "false",
               pr.is_aarch64 ? "true" : "false",
               pr.is_shared_obj ? "true" : "false",
               pr.is_android_bionic ? "true" : "false",
               pr.needs_libxnn ? "true" : "false",
               pr.needs_liblog ? "true" : "false",
               pr.needs_libcpp_shared ? "true" : "false",
               pr.has_docdet_jni ? "true" : "false",
               pr.needed_count, pr.sha256_hex);
        return (rc == DIJUN_OCR_OK) ? 0 : 1;
    }

    struct dijun_ocr_config cfg = {
        .lib_path = lib_p,
        .expected_sha256_hex = sha_s,
        .model_dir = model_dir,
        .cache_dir = cache_dir,
        .timeout_ms = timeout_ms,
        .idle_unload_ms = idle_ms,
        .require_model_dir = require_model,
        .isolate_fork = isolate_fork,
    };
    struct dijun_ocr_engine *eng = dijun_ocr_engine_create(&cfg);
    if (eng == NULL) {
        puts("{\"schema_version\":1,\"ok\":false,\"error_code\":-1011,\"error_name\":\"NOMEM\",\"zero_cloud\":true,\"seeded_only\":true,\"blocks\":[]}");
        return 1;
    }

    if (serve_mode) {
        if (sock_p == NULL) {
            dijun_ocr_engine_destroy(eng);
            fputs("ERR missing --socket\n", stderr);
            return 2;
        }
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_ocr_signal;
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)signal(SIGPIPE, SIG_IGN);
        int rc = dijun_ocr_serve_ondemand(eng, sock_p, &g_ocr_stop);
        dijun_ocr_engine_destroy(eng);
        return (rc == DIJUN_OCR_OK) ? 0 : 1;
    }

    if (input_p == NULL) {
        dijun_ocr_engine_destroy(eng);
        fputs("ERR missing --input (use --help)\n", stderr);
        return 2;
    }
    enum dijun_ocr_pixel_format fmt = DIJUN_OCR_FMT_AUTO;
    if (dijun_ocr_fmt_parse(fmt_s, &fmt) != DIJUN_OCR_OK) {
        dijun_ocr_engine_destroy(eng);
        puts("{\"schema_version\":1,\"ok\":false,\"error_code\":-1001,\"error_name\":\"BAD_INPUT\",\"error_detail\":\"invalid format\",\"zero_cloud\":true,\"seeded_only\":true,\"blocks\":[]}");
        return 2;
    }

    struct dijun_ocr_result res;
    int rc = dijun_ocr_recognize_file(eng, input_p, fmt, raw_w, raw_h, &res);
    char *json = dijun_ocr_result_to_json(&res);
    if (json != NULL) {
        puts(json);
        free(json);
    }
    dijun_ocr_result_free(&res);
    dijun_ocr_force_unload(eng);
    dijun_ocr_engine_destroy(eng);
    return (rc == DIJUN_OCR_OK) ? 0 : 1;
}
