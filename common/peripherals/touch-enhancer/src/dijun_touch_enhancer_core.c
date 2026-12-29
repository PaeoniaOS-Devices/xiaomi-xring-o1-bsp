/* SPDX-License-Identifier: Apache-2.0
 * dijun_touch_enhancer_core.c - Clean C11 touch enhancer controller core (R2 hardened).
 *
 * Guarantees:
 *   - Bounded NUL-checked path validation (zero unbounded strstr over fixed char arrays).
 *   - Embedded-NUL rejection and exact EOF probe against >4095 B silent config truncation.
 *   - Strict separation between direct synaptics_tcm2.ko IC commands (62/137/143/touch_boost)
 *     and kernel-cache-only modes (0/7/8/15/palm_sensor, NULL callbacks at syna:2102-2105).
 *   - Mutually exclusive report_rate (62) vs dyn_report_rate (137), and glove vs wet fallback.
 *   - Mandatory paired tb_irq_type + tb_spi_or_irq + tb_lim_ns in config parser.
 *   - Mandatory NUL termination on hardware_param_t 64B string fields.
 *   - Write-then-readback verification for /sys/devices/platform/touch_boost/config.
 *   - Zero dynamic allocation, zero TLS/TPREL/TLSDESC, zero leaked file descriptors.
 */
#include "dijun_touch_enhancer.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

static int posix_open_cb(const char *path, int flags, void *user)
{
    (void)user;
    return open(path, flags | O_NOFOLLOW | O_CLOEXEC);
}

static int posix_close_cb(int fd, void *user)
{
    (void)user;
    return close(fd);
}

static long posix_read_cb(int fd, void *buf, size_t len, void *user)
{
    (void)user;
    return (long)read(fd, buf, len);
}

static long posix_write_cb(int fd, const void *buf, size_t len, void *user)
{
    (void)user;
    return (long)write(fd, buf, len);
}

static int posix_ioctl_ulong_cb(int fd, unsigned long req, unsigned long arg, void *user)
{
    (void)user;
    return ioctl(fd, req, arg);
}

static int posix_ioctl_ptr_cb(int fd, unsigned long req, void *arg, void *user)
{
    (void)user;
    return ioctl(fd, req, arg);
}

void dijun_te_ops_init_posix(dijun_te_ops_t *ops)
{
    if (ops == NULL) {
        return;
    }
    ops->open_fn = posix_open_cb;
    ops->close_fn = posix_close_cb;
    ops->read_fn = posix_read_cb;
    ops->write_fn = posix_write_cb;
    ops->ioctl_ulong_fn = posix_ioctl_ulong_cb;
    ops->ioctl_ptr_fn = posix_ioctl_ptr_cb;
    ops->user = NULL;
}

static int map_open_errno(void)
{
    int e = errno;
    if (e == EACCES || e == EPERM) {
        return DIJUN_TE_ERR_NOACCESS;
    }
    if (e == ENOENT || e == ENXIO || e == ENODEV) {
        return DIJUN_TE_ERR_NODEV;
    }
    if (e == EINVAL || e == ELOOP) {
        return DIJUN_TE_ERR_INVAL;
    }
    return DIJUN_TE_ERR_IO;
}

static void copy_str_bounded(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (dst == NULL || cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= cap) {
        n = cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Safe bounded path validator: MUST prove NUL termination within cap before any inspection. */
static int path_is_safe_bounded(const char *p, size_t cap)
{
    const char *nul;
    size_t len;
    size_t i;

    if (p == NULL || cap == 0U) {
        return 0;
    }
    nul = (const char *)memchr(p, '\0', cap);
    if (nul == NULL) {
        return 0;
    }
    len = (size_t)(nul - p);
    if (len == 0U || p[0] != '/') {
        return 0;
    }
    for (i = 0U; i + 1U < len; ++i) {
        if (p[i] == '.' && p[i + 1U] == '.') {
            return 0;
        }
    }
    return 1;
}

void dijun_te_config_init_default(dijun_te_config_t *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->disabled = 1U; /* Shipped fail-safe default; avoids fighting dijun_touch_gesture_guard */
    cfg->touch_id = 0;
    cfg->edge_filter_level = 2U; /* Matches o2s DTS default (entry05:18749) */
    cfg->report_rate_hz = 240U;
    copy_str_bounded(cfg->touch_dev_path, sizeof(cfg->touch_dev_path), DIJUN_TE_DEV_XIAOMI_TOUCH);
    copy_str_bounded(cfg->boost_cfg_path, sizeof(cfg->boost_cfg_path), DIJUN_TE_SYSFS_TOUCH_BOOST_CFG);
    copy_str_bounded(cfg->palm_sysfs_path, sizeof(cfg->palm_sysfs_path), DIJUN_TE_SYSFS_PALM_SENSOR);
}

int dijun_te_is_valid_report_rate(uint16_t hz)
{
    /* Exact switch cases from o2/syna_xiaomi_driver.c:1175-1194 */
    return (hz == 60U || hz == 68U || hz == 120U || hz == 135U || hz == 240U || hz == 300U);
}

int dijun_te_validate_config(const dijun_te_config_t *cfg)
{
    size_t i;
    if (cfg == NULL) {
        return DIJUN_TE_ERR_INVAL;
    }
    if (cfg->disabled > 1U) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->touch_id < 0 || cfg->touch_id > 1) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_game_mode > 1U || cfg->game_mode > 1U ||
        cfg->has_edge_filter > 1U || cfg->edge_filter_level > 3U ||
        cfg->has_panel_orientation > 1U || cfg->panel_orientation > 3U) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_report_rate > 1U || (cfg->has_report_rate && !dijun_te_is_valid_report_rate(cfg->report_rate_hz))) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_dyn_report_rate > 1U || (cfg->has_dyn_report_rate && cfg->dyn_report_low > 1U)) {
        return DIJUN_TE_ERR_RANGE;
    }
    /* P0-2: DATA_MODE_62 (e.g. 300Hz) and DATA_MODE_137 (0->120Hz, 1->60Hz) write the same IC register */
    if (cfg->has_report_rate && cfg->has_dyn_report_rate) {
        return DIJUN_TE_ERR_INVAL;
    }
    if (cfg->has_glove_mode > 1U) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_glove_mode) {
        for (i = 0U; i < 3U; ++i) {
            if (cfg->glove_params[i] < 0 || cfg->glove_params[i] > 65535) {
                return DIJUN_TE_ERR_RANGE;
            }
        }
    }
    if (cfg->has_wet_touch > 1U || cfg->wet_touch_enable > 1U || cfg->wet_via_glove_fallback > 1U) {
        return DIJUN_TE_ERR_RANGE;
    }
    /* P1-1: Refuse contradictory explicit glove_mode + wet_via_glove_fallback (both write DATA_MODE_143) */
    if (cfg->has_glove_mode && cfg->has_wet_touch && cfg->wet_via_glove_fallback) {
        return DIJUN_TE_ERR_INVAL;
    }
    if (cfg->has_palm_sensor > 1U || cfg->palm_sensor_enable > 1U) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_grip_rects > 1U) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_grip_rects && cfg->has_game_mode && cfg->game_mode != 0U) {
        /* xiaomi_touch_mode.c:593-596 rejects custom DATA_MODE_15 in game mode */
        return DIJUN_TE_ERR_INVAL;
    }
    if (cfg->has_touch_boost > 1U ||
        cfg->has_tb_irq_type > 1U ||
        cfg->has_tb_spi_or_irq > 1U ||
        cfg->has_tb_lim_ns > 1U) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (cfg->has_touch_boost) {
        if (cfg->tb_irq_type == DIJUN_TB_IRQ_TYPE_SPI) {
            if (cfg->tb_spi_or_irq < DIJUN_TB_MIN_SPI || cfg->tb_spi_or_irq > DIJUN_TB_MAX_SPI) {
                return DIJUN_TE_ERR_RANGE;
            }
        } else if (cfg->tb_irq_type == DIJUN_TB_IRQ_TYPE_IRQ) {
            if (cfg->tb_spi_or_irq > DIJUN_TB_MAX_IRQ) {
                return DIJUN_TE_ERR_RANGE;
            }
        } else {
            return DIJUN_TE_ERR_RANGE;
        }
        if (cfg->tb_lim_ns > DIJUN_TB_MAX_LIM_NS) {
            return DIJUN_TE_ERR_RANGE;
        }
    }
    if (!path_is_safe_bounded(cfg->touch_dev_path, sizeof(cfg->touch_dev_path)) ||
        !path_is_safe_bounded(cfg->boost_cfg_path, sizeof(cfg->boost_cfg_path)) ||
        !path_is_safe_bounded(cfg->palm_sysfs_path, sizeof(cfg->palm_sysfs_path))) {
        return DIJUN_TE_ERR_INVAL;
    }
    return DIJUN_TE_OK;
}

static int parse_u32_strict(const char *s, uint32_t *out)
{
    char *endp = NULL;
    unsigned long val;
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+' || s[0] == ' ') {
        return DIJUN_TE_ERR_INVAL;
    }
    errno = 0;
    val = strtoul(s, &endp, 0);
    if (errno != 0 || endp == s || *endp != '\0' || val > 0xFFFFFFFFUL) {
        return DIJUN_TE_ERR_RANGE;
    }
    *out = (uint32_t)val;
    return DIJUN_TE_OK;
}

int dijun_te_parse_config_text(const char *text, size_t len, dijun_te_config_t *cfg)
{
    size_t pos = 0U;
    if (text == NULL || cfg == NULL || len > 8192U) {
        return DIJUN_TE_ERR_INVAL;
    }
    /* P0-3: Reject any embedded NUL byte before line parsing (Fail-Closed) */
    if (len > 0U && memchr(text, '\0', len) != NULL) {
        return DIJUN_TE_ERR_INVAL;
    }
    dijun_te_config_init_default(cfg);

    while (pos < len) {
        char line[256];
        size_t llen = 0U;
        char *eq;
        char *key;
        char *val;
        uint32_t uval = 0U;

        while (pos < len && text[pos] != '\n' && text[pos] != '\r') {
            if (llen + 1U >= sizeof(line)) {
                return DIJUN_TE_ERR_INVAL;
            }
            line[llen++] = text[pos++];
        }
        line[llen] = '\0';
        while (pos < len && (text[pos] == '\n' || text[pos] == '\r')) {
            pos++;
        }

        key = line;
        while (*key == ' ' || *key == '\t') {
            key++;
        }
        if (*key == '\0' || *key == '#') {
            continue;
        }
        eq = strchr(key, '=');
        if (eq == NULL) {
            return DIJUN_TE_ERR_INVAL;
        }
        *eq = '\0';
        val = eq + 1;
        {
            size_t klen = strlen(key);
            while (klen > 0U && (key[klen - 1U] == ' ' || key[klen - 1U] == '\t')) {
                key[--klen] = '\0';
            }
        }
        while (*val == ' ' || *val == '\t') {
            val++;
        }
        {
            size_t vlen = strlen(val);
            while (vlen > 0U && (val[vlen - 1U] == ' ' || val[vlen - 1U] == '\t')) {
                val[--vlen] = '\0';
            }
        }

        if (strcmp(key, "disabled") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->disabled = (uint8_t)uval;
        } else if (strcmp(key, "touch_id") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->touch_id = (int8_t)uval;
        } else if (strcmp(key, "game_mode") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->has_game_mode = 1U;
            cfg->game_mode = (uint8_t)uval;
        } else if (strcmp(key, "edge_filter_level") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 3U) return DIJUN_TE_ERR_RANGE;
            cfg->has_edge_filter = 1U;
            cfg->edge_filter_level = (uint8_t)uval;
        } else if (strcmp(key, "panel_orientation") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 3U) return DIJUN_TE_ERR_RANGE;
            cfg->has_panel_orientation = 1U;
            cfg->panel_orientation = (uint8_t)uval;
        } else if (strcmp(key, "report_rate_hz") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 65535U ||
                !dijun_te_is_valid_report_rate((uint16_t)uval)) {
                return DIJUN_TE_ERR_RANGE;
            }
            cfg->has_report_rate = 1U;
            cfg->report_rate_hz = (uint16_t)uval;
        } else if (strcmp(key, "dyn_report_low") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->has_dyn_report_rate = 1U;
            cfg->dyn_report_low = (uint8_t)uval;
        } else if (strcmp(key, "glove_mode") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 65535U) return DIJUN_TE_ERR_RANGE;
            cfg->has_glove_mode = 1U;
            cfg->glove_params[0] = (int32_t)uval;
        } else if (strcmp(key, "glove_sensitivity") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 65535U) return DIJUN_TE_ERR_RANGE;
            cfg->has_glove_mode = 1U;
            cfg->glove_params[1] = (int32_t)uval;
        } else if (strcmp(key, "glove_param2") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 65535U) return DIJUN_TE_ERR_RANGE;
            cfg->has_glove_mode = 1U;
            cfg->glove_params[2] = (int32_t)uval;
        } else if (strcmp(key, "wet_touch_enable") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->has_wet_touch = 1U;
            cfg->wet_touch_enable = (uint8_t)uval;
        } else if (strcmp(key, "wet_via_glove_fallback") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->wet_via_glove_fallback = (uint8_t)uval;
        } else if (strcmp(key, "palm_sensor_enable") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->has_palm_sensor = 1U;
            cfg->palm_sensor_enable = (uint8_t)uval;
        } else if (strcmp(key, "tb_irq_type") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > 1U) return DIJUN_TE_ERR_RANGE;
            cfg->has_touch_boost = 1U;
            cfg->has_tb_irq_type = 1U;
            cfg->tb_irq_type = (uint8_t)uval;
        } else if (strcmp(key, "tb_spi_or_irq") == 0) {
            if (parse_u32_strict(val, &uval) != 0) return DIJUN_TE_ERR_RANGE;
            cfg->has_touch_boost = 1U;
            cfg->has_tb_spi_or_irq = 1U;
            cfg->tb_spi_or_irq = uval;
        } else if (strcmp(key, "tb_lim_ns") == 0) {
            if (parse_u32_strict(val, &uval) != 0 || uval > DIJUN_TB_MAX_LIM_NS) return DIJUN_TE_ERR_RANGE;
            cfg->has_touch_boost = 1U;
            cfg->has_tb_lim_ns = 1U;
            cfg->tb_lim_ns = uval;
        } else if (strcmp(key, "tb_cpumask") == 0) {
            if (parse_u32_strict(val, &uval) != 0) return DIJUN_TE_ERR_RANGE;
            cfg->has_touch_boost = 1U;
            cfg->tb_cpumask = uval;
        } else {
            return DIJUN_TE_ERR_INVAL; /* Fail-closed on unknown keys */
        }
    }

    /* P1-1: touch_boost config entries must explicitly pair irq_type, spi_or_irq, and lim_ns */
    if (cfg->has_touch_boost &&
        (!cfg->has_tb_irq_type || !cfg->has_tb_spi_or_irq || !cfg->has_tb_lim_ns)) {
        return DIJUN_TE_ERR_INVAL;
    }
    return dijun_te_validate_config(cfg);
}

int dijun_te_load_config_file(const char *path, dijun_te_config_t *cfg, const dijun_te_ops_t *ops)
{
    dijun_te_ops_t local_ops;
    char buf[4096];
    size_t got = 0U;
    int fd = -1;

    if (!path_is_safe_bounded(path, 4096U) || cfg == NULL) {
        return DIJUN_TE_ERR_INVAL;
    }
    if (ops == NULL) {
        dijun_te_ops_init_posix(&local_ops);
        ops = &local_ops;
    }
    fd = ops->open_fn(path, O_RDONLY, ops->user);
    if (fd < 0) {
        return map_open_errno();
    }
    while (got < sizeof(buf) - 1U) {
        long n = ops->read_fn(fd, buf + got, (sizeof(buf) - 1U) - got, ops->user);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            (void)ops->close_fn(fd, ops->user);
            return DIJUN_TE_ERR_IO;
        }
    }
    /* P0-3: When buffer hits 4095 B, probe 1 extra byte to ensure true EOF (never silently truncate) */
    if (got == sizeof(buf) - 1U) {
        char probe = 0;
        for (;;) {
            long pn = ops->read_fn(fd, &probe, 1U, ops->user);
            if (pn > 0) {
                (void)ops->close_fn(fd, ops->user);
                return DIJUN_TE_ERR_RANGE;
            }
            if (pn == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            (void)ops->close_fn(fd, ops->user);
            return DIJUN_TE_ERR_IO;
        }
    }
    (void)ops->close_fn(fd, ops->user);
    buf[got] = '\0';
    return dijun_te_parse_config_text(buf, got, cfg);
}

static int write_all_bounded(const dijun_te_ops_t *ops, int fd, const char *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        long n = ops->write_fn(fd, buf + off, len - off, ops->user);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return DIJUN_TE_ERR_IO;
        }
    }
    return DIJUN_TE_OK;
}

static int read_all_bounded(const dijun_te_ops_t *ops, int fd, char *buf, size_t cap, size_t *out_len)
{
    size_t got = 0U;
    if (cap == 0U) {
        return DIJUN_TE_ERR_INVAL;
    }
    while (got < cap - 1U) {
        long n = ops->read_fn(fd, buf + got, (cap - 1U) - got, ops->user);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            return DIJUN_TE_ERR_IO;
        }
    }
    buf[got] = '\0';
    if (out_len != NULL) {
        *out_len = got;
    }
    return DIJUN_TE_OK;
}

static int check_boost_slot_present(const char *readback,
                                    uint8_t irq_type,
                                    uint32_t spi_or_irq,
                                    uint32_t lim_ns,
                                    uint32_t cpumask)
{
    /* Matches touch_boost.c:270: "%s %d lim_ns %u freq_boost_cpumask 0x%x\n" */
    char needle[128];
    const char *kind = (irq_type == DIJUN_TB_IRQ_TYPE_SPI) ? "SPI" : "IRQ";
    char prefix[48];
    int pn = snprintf(prefix, sizeof(prefix), "%s %u lim_ns ", kind, (unsigned)spi_or_irq);
    if (pn <= 0 || (size_t)pn >= sizeof(prefix)) {
        return 0;
    }
    if (lim_ns == 0U) {
        const char *p = readback;
        while (*p != '\0') {
            if (strncmp(p, prefix, (size_t)pn) == 0) {
                return 0;
            }
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            if (*p == '\n') {
                p++;
            }
        }
        return 1;
    }
    {
        int nn = snprintf(needle, sizeof(needle), "%s %u lim_ns %u freq_boost_cpumask 0x%x",
                          kind, (unsigned)spi_or_irq, (unsigned)lim_ns, (unsigned)cpumask);
        if (nn <= 0 || (size_t)nn >= sizeof(needle)) {
            return 0;
        }
        const char *p = readback;
        while (*p != '\0') {
            if (strncmp(p, needle, (size_t)nn) == 0 &&
                (p[nn] == '\n' || p[nn] == '\0')) {
                return 1;
            }
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            if (*p == '\n') {
                p++;
            }
        }
    }
    return 0;
}

int dijun_te_set_touch_boost(const dijun_te_config_t *cfg,
                             uint8_t irq_type,
                             uint32_t spi_or_irq,
                             uint32_t lim_ns,
                             uint32_t cpumask,
                             const dijun_te_ops_t *ops,
                             char *readback_out,
                             size_t readback_cap)
{
    dijun_te_ops_t local_ops;
    char payload[96];
    char rbuf[512];
    int plen;
    int fd = -1;
    int rc = DIJUN_TE_OK;

    if (cfg == NULL || !path_is_safe_bounded(cfg->boost_cfg_path, sizeof(cfg->boost_cfg_path))) {
        return DIJUN_TE_ERR_INVAL;
    }
    if (irq_type == DIJUN_TB_IRQ_TYPE_SPI) {
        if (spi_or_irq < DIJUN_TB_MIN_SPI || spi_or_irq > DIJUN_TB_MAX_SPI) {
            return DIJUN_TE_ERR_RANGE;
        }
    } else if (irq_type == DIJUN_TB_IRQ_TYPE_IRQ) {
        if (spi_or_irq > DIJUN_TB_MAX_IRQ) {
            return DIJUN_TE_ERR_RANGE;
        }
    } else {
        return DIJUN_TE_ERR_RANGE;
    }
    if (lim_ns > DIJUN_TB_MAX_LIM_NS) {
        return DIJUN_TE_ERR_RANGE;
    }

    if (ops == NULL) {
        dijun_te_ops_init_posix(&local_ops);
        ops = &local_ops;
    }
    plen = snprintf(payload, sizeof(payload), "%u %u %u %u\n",
                    (unsigned)irq_type, (unsigned)spi_or_irq, (unsigned)lim_ns, (unsigned)cpumask);
    if (plen <= 0 || (size_t)plen >= sizeof(payload)) {
        return DIJUN_TE_ERR_INVAL;
    }

    fd = ops->open_fn(cfg->boost_cfg_path, O_WRONLY, ops->user);
    if (fd < 0) {
        return map_open_errno();
    }
    rc = write_all_bounded(ops, fd, payload, (size_t)plen);
    (void)ops->close_fn(fd, ops->user);
    fd = -1;
    if (rc != DIJUN_TE_OK) {
        return rc;
    }

    /* Mandatory readback verification: touch_boost.c:327 swallows errors and returns count */
    fd = ops->open_fn(cfg->boost_cfg_path, O_RDONLY, ops->user);
    if (fd < 0) {
        return map_open_errno();
    }
    memset(rbuf, 0, sizeof(rbuf));
    rc = read_all_bounded(ops, fd, rbuf, sizeof(rbuf), NULL);
    (void)ops->close_fn(fd, ops->user);
    fd = -1;
    if (rc != DIJUN_TE_OK) {
        return rc;
    }
    if (readback_out != NULL && readback_cap > 0U) {
        copy_str_bounded(readback_out, readback_cap, rbuf);
    }
    if (!check_boost_slot_present(rbuf, irq_type, spi_or_irq, lim_ns, cpumask)) {
        return DIJUN_TE_ERR_VERIFY;
    }
    return DIJUN_TE_OK;
}

static int send_common_cmd(const dijun_te_ops_t *ops,
                           int fd,
                           int8_t touch_id,
                           uint8_t cmd,
                           uint16_t mode,
                           const int32_t *vals,
                           uint16_t count)
{
    dijun_xm_touch_common_data_t pkt;
    if (count > DIJUN_XM_DATA_BUF_COUNT || (count > 0U && vals == NULL)) {
        return DIJUN_TE_ERR_RANGE;
    }
    memset(&pkt, 0, sizeof(pkt));
    pkt.touch_id = touch_id;
    pkt.cmd = cmd;
    pkt.mode = mode;
    pkt.data_len = count;
    if (count > 0U) {
        memcpy(pkt.data_buf, vals, (size_t)count * sizeof(int32_t));
    }
    if (ops->ioctl_ptr_fn(fd, DIJUN_XM_IOC_COMMON_DATA, &pkt, ops->user) != 0) {
        return map_open_errno();
    }
    return DIJUN_TE_OK;
}

int dijun_te_read_hw_param(const dijun_te_config_t *cfg,
                           const dijun_te_ops_t *ops,
                           dijun_xm_touch_hw_param_t *out)
{
    dijun_te_ops_t local_ops;
    int fd = -1;
    int rc = DIJUN_TE_OK;

    if (cfg == NULL || out == NULL || !path_is_safe_bounded(cfg->touch_dev_path, sizeof(cfg->touch_dev_path))) {
        return DIJUN_TE_ERR_INVAL;
    }
    if (cfg->touch_id < 0 || cfg->touch_id > 1) {
        return DIJUN_TE_ERR_RANGE;
    }
    if (ops == NULL) {
        dijun_te_ops_init_posix(&local_ops);
        ops = &local_ops;
    }
    memset(out, 0, sizeof(*out));
    fd = ops->open_fn(cfg->touch_dev_path, O_RDWR, ops->user);
    if (fd < 0) {
        return map_open_errno();
    }
    if (ops->ioctl_ulong_fn(fd, DIJUN_XM_IOC_SELECT_ID, (unsigned long)(uint8_t)cfg->touch_id, ops->user) != 0) {
        rc = map_open_errno();
        goto out_close;
    }
    if (ops->ioctl_ptr_fn(fd, DIJUN_XM_IOC_HARDWARE_PARAM, out, ops->user) != 0) {
        rc = map_open_errno();
        goto out_close;
    }
    /* P1-1: Force NUL termination on all fixed 64B strings returned from kernel */
    out->config_file_name[sizeof(out->config_file_name) - 1U] = '\0';
    out->driver_version[sizeof(out->driver_version) - 1U] = '\0';
    out->fw_version[sizeof(out->fw_version) - 1U] = '\0';
out_close:
    (void)ops->close_fn(fd, ops->user);
    return rc;
}

static int write_palm_sysfs(const dijun_te_config_t *cfg, const dijun_te_ops_t *ops, uint8_t en)
{
    char buf[4];
    int fd = ops->open_fn(cfg->palm_sysfs_path, O_WRONLY, ops->user);
    int rc;
    if (fd < 0) {
        return map_open_errno();
    }
    buf[0] = en ? '1' : '0';
    buf[1] = '\n';
    rc = write_all_bounded(ops, fd, buf, 2U);
    (void)ops->close_fn(fd, ops->user);
    return rc;
}

int dijun_te_apply(const dijun_te_config_t *cfg,
                   const dijun_te_ops_t *ops,
                   dijun_te_result_t *res)
{
    dijun_te_ops_t local_ops;
    dijun_te_result_t local_res;
    int fd = -1;
    int rc;
    int need_touch_dev;
    int used_cache_only = 0;
    int32_t v;

    if (res == NULL) {
        res = &local_res;
    }
    memset(res, 0, sizeof(*res));
    copy_str_bounded(res->wet_backend, sizeof(res->wet_backend), "none");
    copy_str_bounded(res->cache_only_status, sizeof(res->cache_only_status), "none");

    rc = dijun_te_validate_config(cfg);
    if (rc != DIJUN_TE_OK) {
        res->overall_rc = rc;
        return rc;
    }
    if (cfg->disabled) {
        res->skipped_disabled = 1U;
        res->overall_rc = DIJUN_TE_OK;
        return DIJUN_TE_OK;
    }
    if (ops == NULL) {
        dijun_te_ops_init_posix(&local_ops);
        ops = &local_ops;
    }

    need_touch_dev = cfg->has_game_mode || cfg->has_edge_filter || cfg->has_panel_orientation ||
                     cfg->has_grip_rects || cfg->has_report_rate || cfg->has_dyn_report_rate ||
                     cfg->has_glove_mode || (cfg->has_wet_touch && cfg->wet_via_glove_fallback);

    if (need_touch_dev) {
        fd = ops->open_fn(cfg->touch_dev_path, O_RDWR, ops->user);
        if (fd < 0) {
            rc = map_open_errno();
            res->overall_rc = rc;
            return rc;
        }
        if (ops->ioctl_ulong_fn(fd, DIJUN_XM_IOC_SELECT_ID, (unsigned long)(uint8_t)cfg->touch_id, ops->user) != 0) {
            rc = map_open_errno();
            goto cleanup;
        }

        /* P0-2: On-demand kernel-cache-only modes (o2/syna_xiaomi_driver.c:2102-2105 NULL callbacks) */
        if (cfg->has_game_mode) {
            v = (int32_t)cfg->game_mode;
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE, DIJUN_XM_MODE_GAME, &v, 1U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->game_kernel_cache_only = 1U;
            used_cache_only = 1;
        }
        if (cfg->has_edge_filter) {
            v = (int32_t)cfg->edge_filter_level;
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE, DIJUN_XM_MODE_EDGE_FILTER, &v, 1U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->edge_kernel_cache_only = 1U;
            used_cache_only = 1;
        }
        if (cfg->has_panel_orientation) {
            v = (int32_t)cfg->panel_orientation;
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE, DIJUN_XM_MODE_PANEL_ORIEN, &v, 1U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->orien_kernel_cache_only = 1U;
            used_cache_only = 1;
        }
        if (cfg->has_grip_rects) {
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_LONG_VALUE,
                                 DIJUN_XM_MODE_GRIP_LONG, cfg->grip_rects, DIJUN_XM_GRIP_LONG_LEN);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->grip_kernel_cache_only = 1U;
            used_cache_only = 1;
        }

        /* Direct IC command: High report rate via DATA_MODE_62 (1011), NEVER deprecated mode 9 */
        if (cfg->has_report_rate) {
            v = (int32_t)cfg->report_rate_hz;
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE,
                                 DIJUN_XM_MODE_REPORT_RATE_62, &v, 1U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->report_rate_applied = 1U;
        }

        /* Direct IC command: Dynamic report rate via DATA_MODE_137 (1086), mutually exclusive with 62 */
        if (cfg->has_dyn_report_rate) {
            v = (int32_t)cfg->dyn_report_low;
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE,
                                 DIJUN_XM_MODE_DYN_REPORT_137, &v, 1U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->dyn_rate_applied = 1U;
        }

        /* Direct IC command: Glove mode via DATA_MODE_143 (1092, SET_THP_GLOVE_STATUS) */
        if (cfg->has_glove_mode) {
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE,
                                 DIJUN_XM_MODE_THP_GLOVE_143, cfg->glove_params, 3U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->glove_applied = 1U;
        }

        /* Wet touch fallback (explicit opt-in only, conflicts with has_glove_mode rejected above) */
        if (cfg->has_wet_touch && cfg->wet_via_glove_fallback) {
            int32_t fb[3] = { cfg->wet_touch_enable ? 1 : 0, 0, 0 };
            rc = send_common_cmd(ops, fd, cfg->touch_id, DIJUN_XM_CMD_SET_CUR_VALUE,
                                 DIJUN_XM_MODE_THP_GLOVE_143, fb, 3U);
            if (rc != DIJUN_TE_OK) goto cleanup;
            res->wet_status_rc = DIJUN_TE_OK;
            copy_str_bounded(res->wet_backend, sizeof(res->wet_backend), "glove_fallback_143");
        }

        (void)ops->close_fn(fd, ops->user);
        fd = -1;
    }

    /* Honest wet touch reporting when no fallback opt-in */
    if (cfg->has_wet_touch && !cfg->wet_via_glove_fallback) {
        res->wet_status_rc = DIJUN_TE_ERR_UNSUP;
        copy_str_bounded(res->wet_backend, sizeof(res->wet_backend), "unsupported_no_oss_mode");
    }

    /* Palm sensor sysfs: no IC callback on o2/syna_xiaomi_driver.c:2105 (palm_sensor_write == NULL) */
    if (cfg->has_palm_sensor) {
        rc = write_palm_sysfs(cfg, ops, cfg->palm_sensor_enable);
        if (rc != DIJUN_TE_OK) goto cleanup;
        res->palm_kernel_cache_only = 1U;
        used_cache_only = 1;
    }

    /* Direct kernel scheduler path: touch_boost sysfs write + mandatory readback verification */
    if (cfg->has_touch_boost) {
        rc = dijun_te_set_touch_boost(cfg, cfg->tb_irq_type, cfg->tb_spi_or_irq,
                                      cfg->tb_lim_ns, cfg->tb_cpumask, ops,
                                      res->boost_readback, sizeof(res->boost_readback));
        if (rc != DIJUN_TE_OK) goto cleanup;
        res->boost_applied = 1U;
        res->boost_verified = 1U;
    }

    if (used_cache_only) {
        copy_str_bounded(res->cache_only_status, sizeof(res->cache_only_status), "kernel_cache_only");
    }

    if (res->wet_status_rc == DIJUN_TE_ERR_UNSUP && cfg->wet_touch_enable) {
        rc = DIJUN_TE_ERR_UNSUP;
    } else {
        rc = DIJUN_TE_OK;
    }

cleanup:
    if (fd >= 0) {
        (void)ops->close_fn(fd, ops->user);
    }
    res->overall_rc = rc;
    return rc;
}
