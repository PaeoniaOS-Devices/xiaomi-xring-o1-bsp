/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_bridge_dual_main.c - Pure C11 OHOS musl PIE reversible dual-backend
 * NPU bridge daemon and self-test verifier (U-3b2).
 *
 * Default switch: fallback_stock=1, oss_backend=0 (STOCK_ONLY).
 * Switchable to oss-strict (Fail-Closed) or oss-fallback via --mode or
 * --switch-file (controlled read-only switch config).
 */
#define _GNU_SOURCE
#include "dijun_npu_dual_server.h"
#include "dijun_npu_oss_backend.h"
#include "dijun_npu_ocm.h"
#include "dijun_vdsp_pil.h"

#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char g_dual_build_tag[] __attribute__((used)) =
    "dijun-npu-bridge-dual-p2-2-v1.1.0";

/* Async-signal-safe termination primitives (zero pointer dereference in handler). */
static atomic_int g_sig_wake_fd = -1;
static volatile sig_atomic_t g_sig_received = 0;

static void on_term_signal(int sig)
{
    int saved_errno = errno;
    int wfd = atomic_load_explicit(&g_sig_wake_fd, memory_order_relaxed);
    uint8_t b = 0xffu; /* Stop-byte consumed by dijun_npu_dual_server_run() */
    (void)sig;
    g_sig_received = 1;
    if (wfd >= 0) {
        ssize_t wrc = write(wfd, &b, 1u);
        (void)wrc;
    }
    errno = saved_errno;
}

static void print_usage(FILE *fp)
{
    fprintf(fp,
            "Usage: dijun_npu_bridge_dual [options]\n"
            "  --version                   Print version and exit\n"
            "  --help | -h                 Print this usage\n"
            "  --mode stock|oss|oss-strict|oss-fallback\n"
            "                              Select initial mode (default: stock)\n"
            "  --switch-file PATH          Load controlled read-only switch config\n"
            "  --socket PATH               Unix SEQPACKET path (default: %s)\n"
            "  --stock-socket PATH         Upstream stock dijun_npu_bridge socket for stock/fallback\n"
            "  --model-root DIR            NBG model directory (default: /vendor/etc/npu)\n"
            "  --dev-root DIR              Device root for OSS engine (default: /dev)\n"
            "  --ocm-dev PATH              OCM device node (default: /dev/ocm-buf)\n"
            "  --vdsp-dev PATH             VDSP XRP device node (default: /dev/xvp_queue)\n"
            "  --vdsp-plugin-dir DIR       Allowlisted VDSP PIL plugin dir\n"
            "  --sysfs-devfreq DIR         NPU devfreq sysfs path\n"
            "  --mock                      Use built-in virtual /dev/hpc-* mock backend\n"
            "  --probe-once                Probe dual backend state and exit\n"
            "  --selftest                  Run built-in dual-backend self-test and exit\n"
            "  --json                      Emit JSON output for --probe-once/--selftest\n",
            DIJUN_NPU_DUAL_DEFAULT_SOCK);
}

static int parse_mode_arg(const char *s, enum dijun_npu_backend_mode *out_mode)
{
    return dijun_npu_switch_parse_mode_str(s, out_mode);
}

static int run_builtin_selftest(bool use_mock, bool json_out)
{
    struct dijun_npu_switch_cfg sw_def = dijun_npu_switch_default();
    struct dijun_npu_switch_cfg sw_parsed;
    bool fb = false;
    uint64_t t_glitch;
    uint64_t t_ok;
    bool ops_ok[4] = { false, false, false, false };
    const uint32_t op_ids[4] = { 0u, 202u, 211u, 212u };
    int checks = 0;
    int fails = 0;

    /* 1. Default switch MUST be stock (fallback_stock=1, oss_backend=0). */
    checks++;
    if (sw_def.oss_backend != 0u || sw_def.fallback_stock != 1u ||
        dijun_npu_switch_to_mode(sw_def) != DIJUN_NPU_MODE_STOCK_ONLY) {
        fails++;
    }

    /* 2. Switch parser strictness. */
    checks++;
    if (dijun_npu_switch_parse_buffer("oss_backend=1\nfallback_stock=0\n", 31u, &sw_parsed) != 0 ||
        dijun_npu_switch_to_mode(sw_parsed) != DIJUN_NPU_MODE_OSS_STRICT) {
        fails++;
    }
    checks++;
    if (dijun_npu_switch_parse_buffer("oss_backend=2\n", 14u, &sw_parsed) == 0) {
        fails++;
    }

    /* 3. Exact #255 ts_hw wall-clock glitch fallback. */
    checks++;
    t_glitch = dijun_npu_oss_sanitize_hw_time_us(
        ((uint64_t)775351u << 32) | 0u,
        ((uint64_t)765096u << 32) | 0u,
        ((uint64_t)534743396u << 32) | 133u,
        &fb);
    if (t_glitch != 765u || !fb) {
        fails++;
    }

    checks++;
    t_ok = dijun_npu_oss_sanitize_hw_time_us(
        ((uint64_t)791466u << 32) | 0u,
        ((uint64_t)780845u << 32) | 0u,
        ((uint64_t)9157u << 32) | 0u,
        &fb);
    if (t_ok != 9u || fb) {
        fails++;
    }

    /* 4. Overlap hazard guard. */
    checks++;
    if (!dijun_npu_oss_ranges_overlap(0u, 4096u, 2048u, 4096u) ||
        dijun_npu_oss_ranges_overlap(0u, 4096u, 4096u, 4096u)) {
        fails++;
    }

    /* 5. NNRT HDI v2.1 op support Fail-Closed boundary (203+9=212). */
    checks++;
    if (dijun_npu_dual_nnrt_get_supported_ops(op_ids, 4u, ops_ok) != 0 ||
        !ops_ok[0] || !ops_ok[1] || !ops_ok[2] || ops_ok[3]) {
        fails++;
    }

    /* 5b. P2-2: 3-state mode aliases, OCM type-aware UNMAP, and VDSP IOVA/guard invariants. */
    checks++;
    {
        enum dijun_npu_backend_mode pm = DIJUN_NPU_MODE_STOCK_ONLY;
        struct dijun_ocm_uapi_mem_info umi;
        uint32_t guarded = 0u;
        if (dijun_npu_switch_parse_mode_str("oss", &pm) != 0 ||
            pm != DIJUN_NPU_MODE_OSS_STRICT ||
            dijun_npu_hpc_fill_unmap_info(DIJUN_OCM_BUF_TYPE_OCM, 3, 4096u, 1, &umi) != 0 ||
            umi.type != DIJUN_OCM_BUF_TYPE_OCM ||
            dijun_npu_hpc_fill_unmap_info(DIJUN_OCM_BUF_TYPE_OCM, 3, 1000u, 1, &umi) == 0 ||
            dijun_vdsp_pil_iova_safe(0x10000000u, 4096u) ||
            dijun_vdsp_pil_iova_safe(0u, 0xFFFFFFFFu) ||
            !dijun_vdsp_pil_iova_safe(0x20000000u, 4096u) ||
            sizeof(struct dijun_npu_dual_stats) != 64u ||
            dijun_vdsp_pil_guarded_size(4096u, &guarded) != 0 ||
            guarded != 8192u) {
            fails++;
        }
    }

    /* 6. Optional mock OSS session bind & probe. */
    if (use_mock) {
        struct dijun_npu_dual_cfg dcfg;
        struct dijun_npu_xring_bind_cfg bcfg;
        struct dijun_npu_dual_ctx *ctx = NULL;
        struct dijun_npu_dual_probe_resp pr;
        int rc;

        memset(&dcfg, 0, sizeof(dcfg));
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.use_mock = true;
        bcfg.inject_ts_hw_glitch = true;
        rc = dijun_npu_oss_bind_xring_nnrt(&bcfg, &dcfg.oss_ops);
        checks++;
        if (rc == 0) {
            if (dijun_npu_dual_create(&dcfg, &ctx) == 0 && ctx) {
                if (dijun_npu_dual_probe(ctx, &pr) != 0 ||
                    pr.active_mode != DIJUN_NPU_MODE_STOCK_ONLY ||
                    pr.oss_engine_ready != 1u ||
                    dijun_npu_dual_set_mode(ctx, DIJUN_NPU_MODE_OSS_STRICT) != 0 ||
                    dijun_npu_dual_get_mode(ctx) != DIJUN_NPU_MODE_OSS_STRICT ||
                    dijun_npu_dual_set_mode(ctx, DIJUN_NPU_MODE_STOCK_ONLY) != 0) {
                    fails++;
                }
                dijun_npu_dual_destroy(ctx);
            } else {
                fails++;
            }
        } else if (rc != -ENOSYS) {
            fails++;
        }
    }

    if (json_out) {
        printf("{\"selftest\":\"%s\",\"version\":\"%s\",\"checks\":%d,\"fails\":%d,\"mock\":%s}\n",
               fails == 0 ? "PASS" : "FAIL",
               DIJUN_NPU_OSS_ADAPTER_VERSION,
               checks, fails,
               use_mock ? "true" : "false");
    } else {
        printf("SELFTEST=%s version=%s checks=%d fails=%d mock=%d\n",
               fails == 0 ? "PASS" : "FAIL",
               DIJUN_NPU_OSS_ADAPTER_VERSION,
               checks, fails,
               use_mock ? 1 : 0);
    }
    return (fails == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_NPU_DUAL_DEFAULT_SOCK;
    const char *stock_sock_path = NULL;
    const char *model_root = "/vendor/etc/npu";
    const char *dev_root = "/dev";
    const char *ocm_dev = DIJUN_OCM_DEV_PATH;
    const char *vdsp_dev = DIJUN_VDSP_DEV_PATH;
    const char *vdsp_plugin_dir = DIJUN_VDSP_DEFAULT_PLUGIN_DIR;
    const char *sysfs_devfreq = "/sys/class/devfreq/npu_freq";
    const char *switch_file = NULL;
    enum dijun_npu_backend_mode init_mode = DIJUN_NPU_MODE_STOCK_ONLY;
    bool has_explicit_mode = false;
    bool use_mock = false;
    bool probe_once = false;
    bool selftest = false;
    bool json_out = false;
    struct dijun_npu_dual_cfg dcfg;
    struct dijun_npu_xring_bind_cfg bcfg;
    struct dijun_npu_ocm_pool *ocm_pool = NULL;
    struct dijun_vdsp_pil_ctx *vdsp_pil = NULL;
    struct dijun_npu_dual_ctx *dual = NULL;
    struct dijun_npu_dual_server *srv = NULL;
    int rc;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_npu_bridge_dual %s (%s)\n",
                   DIJUN_NPU_OSS_ADAPTER_VERSION, g_dual_build_tag);
            return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            if (parse_mode_arg(argv[++i], &init_mode) != 0) {
                fprintf(stderr, "ERR: invalid --mode value\n");
                return 2;
            }
            has_explicit_mode = true;
        } else if (strcmp(argv[i], "--switch-file") == 0 && i + 1 < argc) {
            switch_file = argv[++i];
            if (switch_file[0] == '\0') {
                fprintf(stderr, "ERR: empty --switch-file\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
            if (sock_path[0] == '\0') {
                fprintf(stderr, "ERR: empty --socket\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--stock-socket") == 0 && i + 1 < argc) {
            stock_sock_path = argv[++i];
            if (stock_sock_path[0] == '\0') {
                fprintf(stderr, "ERR: empty --stock-socket\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--model-root") == 0 && i + 1 < argc) {
            model_root = argv[++i];
            if (model_root[0] == '\0') {
                fprintf(stderr, "ERR: empty --model-root\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--dev-root") == 0 && i + 1 < argc) {
            dev_root = argv[++i];
            if (dev_root[0] == '\0') {
                fprintf(stderr, "ERR: empty --dev-root\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--ocm-dev") == 0 && i + 1 < argc) {
            ocm_dev = argv[++i];
            if (ocm_dev[0] == '\0') {
                fprintf(stderr, "ERR: empty --ocm-dev\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--vdsp-dev") == 0 && i + 1 < argc) {
            vdsp_dev = argv[++i];
            if (vdsp_dev[0] == '\0') {
                fprintf(stderr, "ERR: empty --vdsp-dev\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--vdsp-plugin-dir") == 0 && i + 1 < argc) {
            vdsp_plugin_dir = argv[++i];
            if (vdsp_plugin_dir[0] == '\0') {
                fprintf(stderr, "ERR: empty --vdsp-plugin-dir\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--sysfs-devfreq") == 0 && i + 1 < argc) {
            sysfs_devfreq = argv[++i];
            if (sysfs_devfreq[0] == '\0') {
                fprintf(stderr, "ERR: empty --sysfs-devfreq\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--mock") == 0) {
            use_mock = true;
        } else if (strcmp(argv[i], "--probe-once") == 0) {
            probe_once = true;
        } else if (strcmp(argv[i], "--selftest") == 0) {
            selftest = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "ERR: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    umask(0022);
    signal(SIGPIPE, SIG_IGN);

    if (selftest) {
        return run_builtin_selftest(use_mock, json_out);
    }

    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.initial_switch = dijun_npu_switch_default();
    dcfg.has_explicit_switch = true;
    dcfg.idle_grace_ms = 1000u;

    if (switch_file) {
        struct dijun_npu_switch_cfg fsw;
        rc = dijun_npu_switch_load_file(switch_file, &fsw);
        if (rc != 0) {
            fprintf(stderr, "ERR: failed to load --switch-file (%d)\n", rc);
            return 2;
        }
        dcfg.initial_switch = fsw;
    }
    if (has_explicit_mode) {
        dcfg.initial_switch = dijun_npu_mode_to_switch(init_mode);
    }

    if (stock_sock_path) {
        rc = dijun_npu_stock_bind_unix_proxy(stock_sock_path, &dcfg.stock_ops);
        if (rc != 0) {
            fprintf(stderr, "ERR: invalid --stock-socket (%d)\n", rc);
            return 2;
        }
    } else if (!probe_once &&
               dijun_npu_switch_to_mode(dcfg.initial_switch) != DIJUN_NPU_MODE_OSS_STRICT) {
        /* Fail-Closed: refuse to bind production socket in stock/oss-fallback mode
         * without an explicit upstream --stock-socket backend. */
        fprintf(stderr,
                "ERR: --stock-socket PATH is required for daemon mode '%s' "
                "(or pass --mode oss-strict / --probe-once)\n",
                dijun_npu_mode_name(dijun_npu_switch_to_mode(dcfg.initial_switch)));
        return 2;
    }

    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.dev_root = dev_root;
    bcfg.sysfs_devfreq_dir = sysfs_devfreq;
    bcfg.idle_grace_ms = 1000u;
    bcfg.use_mock = use_mock;

    rc = dijun_npu_oss_bind_xring_nnrt(&bcfg, &dcfg.oss_ops);
    if (rc != 0 && rc != -ENOSYS) {
        fprintf(stderr, "ERR: failed to bind OSS engine (%d)\n", rc);
        return 1;
    }

    if (dijun_npu_ocm_pool_create(ocm_dev, NULL, &ocm_pool) == 0 && ocm_pool) {
        dcfg.ocm_pool = ocm_pool;
    }
    {
        struct dijun_vdsp_pil_cfg vcfg;
        memset(&vcfg, 0, sizeof(vcfg));
        vcfg.dev_path = vdsp_dev;
        vcfg.plugin_root_dir = vdsp_plugin_dir;
        vcfg.ocm_pool = ocm_pool;
        if (dijun_vdsp_pil_create(&vcfg, &vdsp_pil) == 0 && vdsp_pil) {
            dcfg.vdsp_pil = vdsp_pil;
        }
    }

    rc = dijun_npu_dual_create(&dcfg, &dual);
    if (rc != 0 || !dual) {
        fprintf(stderr, "ERR: dual adapter init failed (%d)\n", rc);
        dijun_vdsp_pil_destroy(vdsp_pil);
        dijun_npu_ocm_pool_destroy(ocm_pool);
        return 1;
    }

    if (probe_once) {
        struct dijun_npu_dual_probe_resp pr;
        struct dijun_npu_dual_nnrt_caps caps;
        struct dijun_npu_dual_stats st;
        bool vdsp_node_ok = (access(vdsp_dev, R_OK) == 0);
        memset(&pr, 0, sizeof(pr));
        memset(&caps, 0, sizeof(caps));
        memset(&st, 0, sizeof(st));
        rc = dijun_npu_dual_probe(dual, &pr);
        (void)dijun_npu_dual_nnrt_query_caps(dual, &caps);
        (void)dijun_npu_dual_get_stats(dual, &st);
        if (json_out) {
            printf("{\"rc\":%d,\"mode\":\"%s\",\"oss_backend\":%u,\"fallback_stock\":%u,"
                   "\"oss_ready\":%u,\"stock_ready\":%u,\"dev_mask\":\"0x%x\","
                   "\"boot\":%d,\"temp_mc\":%d,\"cores\":%u,\"max_freq_mhz\":%u,"
                   "\"nnrt_hdi\":\"%u.%u\",\"nnrt_ops\":%u,\"wakelock\":%s,"
                   "\"ocm_usable_bytes\":%u,\"vdsp_pil_node\":%s,\"idle_clean\":%s}\n",
                   rc, dijun_npu_mode_name(pr.active_mode),
                   pr.oss_backend_enabled, pr.fallback_stock_enabled,
                   pr.oss_engine_ready, pr.stock_engine_ready, pr.dev_open_mask,
                   pr.hpc_boot_status, pr.npu_temp_mc, pr.core_count, pr.max_freq_mhz,
                   caps.hdi_major, caps.hdi_minor, caps.total_op_count,
                   pr.wakelock_held ? "true" : "false",
                   DIJUN_OCM_USABLE_PAGE_BYTES,
                   vdsp_node_ok ? "true" : "false",
                   dijun_npu_dual_is_idle_clean(dual) ? "true" : "false");
        } else {
            printf("PROBE rc=%d mode=%s oss_backend=%u fallback_stock=%u oss_ready=%u "
                   "stock_ready=%u dev_mask=0x%x boot=%d temp_mc=%d cores=%u max_mhz=%u "
                   "ocm_usable=%u vdsp_node=%d idle_clean=%d\n",
                   rc, dijun_npu_mode_name(pr.active_mode),
                   pr.oss_backend_enabled, pr.fallback_stock_enabled,
                   pr.oss_engine_ready, pr.stock_engine_ready, pr.dev_open_mask,
                   pr.hpc_boot_status, pr.npu_temp_mc, pr.core_count, pr.max_freq_mhz,
                   DIJUN_OCM_USABLE_PAGE_BYTES,
                   vdsp_node_ok ? 1 : 0,
                   dijun_npu_dual_is_idle_clean(dual) ? 1 : 0);
        }
        dijun_npu_dual_destroy(dual);
        dijun_vdsp_pil_destroy(vdsp_pil);
        dijun_npu_ocm_pool_destroy(ocm_pool);
        return (rc == 0) ? 0 : 1;
    }

    rc = dijun_npu_dual_server_create(dual, sock_path, DIJUN_NPU_DUAL_ONDEMAND_ENV,
                                      model_root, &srv);
    if (rc != 0 || !srv) {
        fprintf(stderr, "ERR: server bind failed (%d)\n", rc);
        dijun_npu_dual_destroy(dual);
        dijun_vdsp_pil_destroy(vdsp_pil);
        dijun_npu_ocm_pool_destroy(ocm_pool);
        return 1;
    }

    atomic_store_explicit(&g_sig_wake_fd, dijun_npu_dual_server_wake_fd(srv), memory_order_release);
    g_sig_received = 0;
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_term_signal;
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
    }

    if (g_sig_received) {
        dijun_npu_dual_server_request_stop(srv);
    }
    rc = dijun_npu_dual_server_run(srv);

    /* Disarm signal handlers and wake fd BEFORE freeing srv. */
    atomic_store_explicit(&g_sig_wake_fd, -1, memory_order_release);
    {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        (void)sigaction(SIGTERM, &dfl, NULL);
        (void)sigaction(SIGINT, &dfl, NULL);
    }
    dijun_npu_dual_server_destroy(srv);
    dijun_npu_dual_destroy(dual);
    dijun_vdsp_pil_destroy(vdsp_pil);
    dijun_npu_ocm_pool_destroy(ocm_pool);
    return (rc == 0) ? 0 : 1;
}
