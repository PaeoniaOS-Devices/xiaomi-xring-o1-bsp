/* SPDX-License-Identifier: Apache-2.0
 * dijun_touch_enhancer_main.c - Lightweight CLI entry for dijun_touch_enhancer.
 *
 * Safe defaults:
 *   - Default config has disabled=1 (exits 0 cleanly without opening hardware nodes).
 *   - Returns explicit non-zero status on missing permissions or hardware rejection.
 */
#include "dijun_touch_enhancer.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_u32_arg(const char *s, uint32_t *out)
{
    char *endp = NULL;
    unsigned long v;
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+' || s[0] == ' ') {
        return DIJUN_TE_ERR_INVAL;
    }
    errno = 0;
    v = strtoul(s, &endp, 0);
    if (errno != 0 || endp == s || *endp != '\0' || v > 0xFFFFFFFFUL) {
        return DIJUN_TE_ERR_RANGE;
    }
    *out = (uint32_t)v;
    return DIJUN_TE_OK;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s --config <path> [--apply]\n"
            "  %s --status [--dev <path>]\n"
            "  %s --boost <irq_type 0|1> <spi_or_irq> <lim_ns> <cpumask> [--boost-sysfs <path>]\n"
            "  %s --disable-boost <irq_type 0|1> <spi_or_irq> [--boost-sysfs <path>]\n"
            "  %s --disabled\n",
            prog, prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
    dijun_te_config_t cfg;
    dijun_te_ops_t ops;
    dijun_te_result_t res;
    const char *config_path = NULL;
    const char *dev_override = NULL;
    const char *boost_override = NULL;
    int do_status = 0;
    int do_disabled = 0;
    int do_boost = 0;
    int do_disable_boost = 0;
    uint32_t b_type = 0U, b_irq = 0U, b_lim = 0U, b_mask = 0U;
    int i;
    int rc;

    dijun_te_config_init_default(&cfg);
    dijun_te_ops_init_posix(&ops);

    if (argc <= 1) {
        print_usage("dijun_touch_enhancer");
        return 2;
    }

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--disabled") == 0) {
            do_disabled = 1;
        } else if (strcmp(argv[i], "--status") == 0) {
            do_status = 1;
        } else if (strcmp(argv[i], "--apply") == 0) {
            continue;
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_path = argv[++i];
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev_override = argv[++i];
        } else if (strcmp(argv[i], "--boost-sysfs") == 0 && i + 1 < argc) {
            boost_override = argv[++i];
        } else if (strcmp(argv[i], "--boost") == 0 && i + 4 < argc) {
            if (parse_u32_arg(argv[i + 1], &b_type) != 0 ||
                parse_u32_arg(argv[i + 2], &b_irq) != 0 ||
                parse_u32_arg(argv[i + 3], &b_lim) != 0 ||
                parse_u32_arg(argv[i + 4], &b_mask) != 0 ||
                b_type > 1U) {
                fprintf(stderr, "TOUCH_ENHANCER_ERR invalid --boost arguments\n");
                return 2;
            }
            do_boost = 1;
            i += 4;
        } else if (strcmp(argv[i], "--disable-boost") == 0 && i + 2 < argc) {
            if (parse_u32_arg(argv[i + 1], &b_type) != 0 ||
                parse_u32_arg(argv[i + 2], &b_irq) != 0 ||
                b_type > 1U) {
                fprintf(stderr, "TOUCH_ENHANCER_ERR invalid --disable-boost arguments\n");
                return 2;
            }
            do_disable_boost = 1;
            b_lim = 0U;
            b_mask = 0U;
            i += 2;
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    if (do_disabled) {
        printf("TOUCH_ENHANCER_OK skipped=disabled caps=[]\n");
        return 0;
    }

    if (config_path != NULL) {
        rc = dijun_te_load_config_file(config_path, &cfg, &ops);
        if (rc != DIJUN_TE_OK) {
            fprintf(stderr, "TOUCH_ENHANCER_ERR config_rc=%d path=%s\n", rc, config_path);
            return (rc == DIJUN_TE_ERR_NOACCESS || rc == DIJUN_TE_ERR_NODEV) ? 3 : 1;
        }
    }
    if (dev_override != NULL) {
        size_t n = strlen(dev_override);
        if (n >= sizeof(cfg.touch_dev_path)) return 2;
        memcpy(cfg.touch_dev_path, dev_override, n + 1U);
    }
    if (boost_override != NULL) {
        size_t n = strlen(boost_override);
        if (n >= sizeof(cfg.boost_cfg_path)) return 2;
        memcpy(cfg.boost_cfg_path, boost_override, n + 1U);
    }

    if (do_status) {
        dijun_xm_touch_hw_param_t hp;
        rc = dijun_te_read_hw_param(&cfg, &ops, &hp);
        if (rc != DIJUN_TE_OK) {
            fprintf(stderr, "TOUCH_ENHANCER_STATUS rc=%d dev=%s\n", rc, cfg.touch_dev_path);
            return (rc == DIJUN_TE_ERR_NOACCESS || rc == DIJUN_TE_ERR_NODEV) ? 3 : 1;
        }
        hp.fw_version[sizeof(hp.fw_version) - 1U] = '\0';
        hp.driver_version[sizeof(hp.driver_version) - 1U] = '\0';
        printf("TOUCH_ENHANCER_STATUS x=%u y=%u rx=%u tx=%u drv=%s fw=%s\n",
               (unsigned)hp.x_resolution, (unsigned)hp.y_resolution,
               (unsigned)hp.rx_num, (unsigned)hp.tx_num,
               hp.driver_version, hp.fw_version);
        return 0;
    }

    if (do_boost || do_disable_boost) {
        char rb[256];
        memset(rb, 0, sizeof(rb));
        rc = dijun_te_set_touch_boost(&cfg, (uint8_t)b_type, b_irq, b_lim, b_mask, &ops, rb, sizeof(rb));
        if (rc != DIJUN_TE_OK) {
            fprintf(stderr, "TOUCH_ENHANCER_BOOST_ERR rc=%d\n", rc);
            return (rc == DIJUN_TE_ERR_NOACCESS || rc == DIJUN_TE_ERR_NODEV) ? 3 : 1;
        }
        printf("TOUCH_ENHANCER_BOOST_OK type=%u id=%u lim_ns=%u mask=0x%x\n",
               b_type, b_irq, b_lim, b_mask);
        return 0;
    }

    rc = dijun_te_apply(&cfg, &ops, &res);
    if (rc != DIJUN_TE_OK) {
        fprintf(stderr, "TOUCH_ENHANCER_APPLY_ERR rc=%d wet_rc=%d wet_backend=%s\n",
                rc, res.wet_status_rc, res.wet_backend);
        return (rc == DIJUN_TE_ERR_NOACCESS || rc == DIJUN_TE_ERR_NODEV) ? 3 : 1;
    }
    printf("TOUCH_ENHANCER_OK skipped=%u rate=%u dyn=%u glove=%u boost=%u cache_only=%s(g=%u,e=%u,o=%u,gr=%u,p=%u) wet=%s\n",
           (unsigned)res.skipped_disabled,
           (unsigned)res.report_rate_applied, (unsigned)res.dyn_rate_applied,
           (unsigned)res.glove_applied, (unsigned)res.boost_verified,
           res.cache_only_status,
           (unsigned)res.game_kernel_cache_only, (unsigned)res.edge_kernel_cache_only,
           (unsigned)res.orien_kernel_cache_only, (unsigned)res.grip_kernel_cache_only,
           (unsigned)res.palm_kernel_cache_only, res.wet_backend);
    return 0;
}
