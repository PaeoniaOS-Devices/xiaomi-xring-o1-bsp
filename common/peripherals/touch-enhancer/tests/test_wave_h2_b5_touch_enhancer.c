/* SPDX-License-Identifier: Apache-2.0
 * test_wave_h2_b5_touch_enhancer.c - R2 hardened 3-mode host sanitizer test suite for
 * dijun_touch_enhancer (Normal / ASan+UBSan+LSan / TSan).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_touch_enhancer.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { atomic_fetch_add(&g_fail, 1); \
           fprintf(stderr, "[TE_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int n = 0;
    struct dirent *de;
    if (!d) return -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            n++;
        }
    }
    closedir(d);
    return n;
}

typedef struct {
    int open_fds;
    int touch_dev_opens;
    int force_open_err;
    int selected_id;
    int saw_deprecated_mode9;
    int saw_mode0;
    int saw_mode7;
    int saw_mode8;
    int saw_mode15;
    int saw_mode62;
    int saw_mode137;
    int saw_mode143;
    int last_rate;
    int last_edge;
    int last_game;
    int last_glove[3];
    int last_grip_len;
    int palm_written;
    char palm_buf[32];
    int boost_swallow_error;
    int boost_read_off;
    char boost_store[256];
    char boost_last_write[128];
    int partial_write_once;
    int fill_hwparam_non_nul;
    int fd_kind[64];
    int fd_used[64];
    const char *cfg_file_text;
    size_t cfg_file_len;
    size_t cfg_file_off;
} mock_state_t;

static int mock_open(const char *path, int flags, void *user)
{
    mock_state_t *m = (mock_state_t *)user;
    int slot;
    (void)flags;
    if (m->force_open_err != 0) {
        errno = m->force_open_err;
        return -1;
    }
    for (slot = 10; slot < 60; ++slot) {
        if (!m->fd_used[slot]) break;
    }
    if (slot >= 60) {
        errno = EMFILE;
        return -1;
    }
    if (strcmp(path, DIJUN_TE_DEV_XIAOMI_TOUCH) == 0) {
        m->fd_kind[slot] = 1;
        m->touch_dev_opens++;
    } else if (strcmp(path, DIJUN_TE_SYSFS_TOUCH_BOOST_CFG) == 0) {
        m->fd_kind[slot] = 2;
        m->boost_read_off = 0;
    } else if (strcmp(path, DIJUN_TE_SYSFS_PALM_SENSOR) == 0) {
        m->fd_kind[slot] = 3;
    } else if (m->cfg_file_text != NULL) {
        m->fd_kind[slot] = 4;
        m->cfg_file_off = 0;
    } else {
        errno = ENOENT;
        return -1;
    }
    m->fd_used[slot] = 1;
    m->open_fds++;
    return slot;
}

static int mock_close(int fd, void *user)
{
    mock_state_t *m = (mock_state_t *)user;
    if (fd >= 10 && fd < 60 && m->fd_used[fd]) {
        m->fd_used[fd] = 0;
        m->fd_kind[fd] = 0;
        m->open_fds--;
        return 0;
    }
    errno = EBADF;
    return -1;
}

static long mock_read(int fd, void *buf, size_t len, void *user)
{
    mock_state_t *m = (mock_state_t *)user;
    if (fd < 10 || fd >= 60 || !m->fd_used[fd]) {
        errno = EBADF;
        return -1;
    }
    if (m->fd_kind[fd] == 2) {
        size_t total = strlen(m->boost_store);
        size_t rem = (m->boost_read_off < (int)total) ? (total - (size_t)m->boost_read_off) : 0U;
        size_t take = (rem < len) ? rem : len;
        if (take > 0U) {
            memcpy(buf, m->boost_store + m->boost_read_off, take);
            m->boost_read_off += (int)take;
        }
        return (long)take;
    }
    if (m->fd_kind[fd] == 4 && m->cfg_file_text != NULL) {
        size_t total = m->cfg_file_len ? m->cfg_file_len : strlen(m->cfg_file_text);
        size_t rem = (m->cfg_file_off < total) ? (total - m->cfg_file_off) : 0U;
        size_t take = (rem < len) ? rem : len;
        if (take > 0U) {
            memcpy(buf, m->cfg_file_text + m->cfg_file_off, take);
            m->cfg_file_off += take;
        }
        return (long)take;
    }
    errno = EIO;
    return -1;
}

static long mock_write(int fd, const void *buf, size_t len, void *user)
{
    mock_state_t *m = (mock_state_t *)user;
    if (fd < 10 || fd >= 60 || !m->fd_used[fd]) {
        errno = EBADF;
        return -1;
    }
    if (m->partial_write_once && len > 2U) {
        m->partial_write_once = 0;
        len = 2U;
    }
    if (m->fd_kind[fd] == 3) {
        size_t n = (len < sizeof(m->palm_buf) - 1U) ? len : (sizeof(m->palm_buf) - 1U);
        memcpy(m->palm_buf, buf, n);
        m->palm_buf[n] = '\0';
        m->palm_written++;
        return (long)len;
    }
    if (m->fd_kind[fd] == 2) {
        unsigned int t = 0, irq = 0, lim = 0, mask = 0;
        char tmp[128];
        size_t n = (len < sizeof(tmp) - 1U) ? len : (sizeof(tmp) - 1U);
        memcpy(tmp, buf, n);
        tmp[n] = '\0';
        if (strlen(m->boost_last_write) + n < sizeof(m->boost_last_write)) {
            strcat(m->boost_last_write, tmp);
        }
        if (m->boost_swallow_error) {
            return (long)len;
        }
        if (sscanf(m->boost_last_write, "%u %u %u %u", &t, &irq, &lim, &mask) == 4) {
            if (lim == 0U) {
                m->boost_store[0] = '\0';
            } else {
                snprintf(m->boost_store, sizeof(m->boost_store),
                         "%s %u lim_ns %u freq_boost_cpumask 0x%x\n",
                         t == 0U ? "SPI" : "IRQ", irq, lim, mask);
            }
            m->boost_last_write[0] = '\0';
        }
        return (long)len;
    }
    errno = EIO;
    return -1;
}

static int mock_ioctl_ulong(int fd, unsigned long req, unsigned long arg, void *user)
{
    mock_state_t *m = (mock_state_t *)user;
    if (fd < 10 || fd >= 60 || m->fd_kind[fd] != 1) {
        errno = EBADF;
        return -1;
    }
    if (req == DIJUN_XM_IOC_SELECT_ID) {
        if (arg > 1UL) {
            errno = EINVAL;
            return -1;
        }
        m->selected_id = (int)arg;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static int mock_ioctl_ptr(int fd, unsigned long req, void *arg, void *user)
{
    mock_state_t *m = (mock_state_t *)user;
    if (fd < 10 || fd >= 60 || m->fd_kind[fd] != 1 || m->selected_id < 0) {
        errno = EINVAL;
        return -1;
    }
    if (req == DIJUN_XM_IOC_HARDWARE_PARAM) {
        dijun_xm_touch_hw_param_t *hp = (dijun_xm_touch_hw_param_t *)arg;
        hp->x_resolution = 1440U;
        hp->y_resolution = 3200U;
        hp->rx_num = 18U;
        hp->tx_num = 40U;
        if (m->fill_hwparam_non_nul) {
            memset(hp->config_file_name, 'C', sizeof(hp->config_file_name));
            memset(hp->driver_version, 'D', sizeof(hp->driver_version));
            memset(hp->fw_version, 'F', sizeof(hp->fw_version));
        } else {
            snprintf(hp->driver_version, sizeof(hp->driver_version), "synaptics:mock");
            snprintf(hp->fw_version, sizeof(hp->fw_version), "FW-TEST");
        }
        return 0;
    }
    if (req == DIJUN_XM_IOC_COMMON_DATA) {
        const dijun_xm_touch_common_data_t *pkt = (const dijun_xm_touch_common_data_t *)arg;
        if (pkt->touch_id != m->selected_id) {
            errno = EINVAL;
            return -1;
        }
        switch (pkt->mode) {
        case DIJUN_XM_MODE_GAME:
            m->saw_mode0 = 1;
            m->last_game = pkt->data_buf[0];
            return 0;
        case DIJUN_XM_MODE_EDGE_FILTER:
            m->saw_mode7 = 1;
            m->last_edge = pkt->data_buf[0];
            return 0;
        case DIJUN_XM_MODE_PANEL_ORIEN:
            m->saw_mode8 = 1;
            return 0;
        case DIJUN_XM_MODE_REPORT_RATE_DEP:
            m->saw_deprecated_mode9 = 1;
            errno = EINVAL;
            return -1;
        case DIJUN_XM_MODE_GRIP_LONG:
            m->saw_mode15 = 1;
            m->last_grip_len = pkt->data_len;
            return 0;
        case DIJUN_XM_MODE_REPORT_RATE_62:
            m->saw_mode62 = 1;
            m->last_rate = pkt->data_buf[0];
            return 0;
        case DIJUN_XM_MODE_DYN_REPORT_137:
            m->saw_mode137 = 1;
            return 0;
        case DIJUN_XM_MODE_THP_GLOVE_143:
            m->saw_mode143 = 1;
            m->last_glove[0] = pkt->data_buf[0];
            m->last_glove[1] = pkt->data_buf[1];
            m->last_glove[2] = pkt->data_buf[2];
            return 0;
        default:
            errno = EINVAL;
            return -1;
        }
    }
    errno = ENOTTY;
    return -1;
}

static void bind_mock(mock_state_t *m, dijun_te_ops_t *ops)
{
    memset(m, 0, sizeof(*m));
    m->selected_id = -1;
    ops->open_fn = mock_open;
    ops->close_fn = mock_close;
    ops->read_fn = mock_read;
    ops->write_fn = mock_write;
    ops->ioctl_ulong_fn = mock_ioctl_ulong;
    ops->ioctl_ptr_fn = mock_ioctl_ptr;
    ops->user = m;
}

static void *tsan_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 64; ++i) {
        mock_state_t m;
        dijun_te_ops_t ops;
        dijun_te_config_t cfg;
        dijun_te_result_t res;
        bind_mock(&m, &ops);
        dijun_te_config_init_default(&cfg);
        cfg.disabled = 0U;
        cfg.has_game_mode = 1U;
        cfg.game_mode = (uint8_t)(i & 1);
        cfg.has_edge_filter = 1U;
        cfg.edge_filter_level = (uint8_t)(i & 3);
        cfg.has_report_rate = 1U;
        cfg.report_rate_hz = (i & 1) ? 300U : 240U;
        cfg.has_touch_boost = 1U;
        cfg.tb_irq_type = DIJUN_TB_IRQ_TYPE_IRQ;
        cfg.tb_spi_or_irq = 12U;
        cfg.tb_lim_ns = 12000000U;
        cfg.tb_cpumask = 0U;
        if (dijun_te_apply(&cfg, &ops, &res) != DIJUN_TE_OK || m.open_fds != 0 ||
            res.game_hw_applied != 0U || res.game_kernel_cache_only != 1U) {
            atomic_fetch_add(&g_fail, 1);
        } else {
            atomic_fetch_add(&g_pass, 1);
        }
    }
    return NULL;
}

int main(void)
{
    int fd0 = count_fds();
    mock_state_t m;
    dijun_te_ops_t ops;
    dijun_te_config_t cfg;
    dijun_te_result_t res;
    dijun_xm_touch_hw_param_t hp;

    /* 1. Default disabled=1 safe no-op without opening any node */
    bind_mock(&m, &ops);
    dijun_te_config_init_default(&cfg);
    TCHECK(cfg.disabled == 1U, "default config disabled=1");
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_OK, "disabled apply returns OK");
    TCHECK(res.skipped_disabled == 1U && m.open_fds == 0 && m.touch_dev_opens == 0,
           "disabled skips all device opens");

    /* 2. P0-2: Direct IC 300Hz (DATA_MODE_62) + glove + touch_boost + explicit cache-only modes */
    bind_mock(&m, &ops);
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_game_mode = 1U;
    cfg.game_mode = 1U;
    cfg.has_edge_filter = 1U;
    cfg.edge_filter_level = 3U;
    cfg.has_panel_orientation = 1U;
    cfg.panel_orientation = 1U;
    cfg.has_report_rate = 1U;
    cfg.report_rate_hz = 300U;
    cfg.has_glove_mode = 1U;
    cfg.glove_params[0] = 1;
    cfg.glove_params[1] = 2;
    cfg.glove_params[2] = 3;
    cfg.has_palm_sensor = 1U;
    cfg.palm_sensor_enable = 1U;
    cfg.has_touch_boost = 1U;
    cfg.tb_irq_type = DIJUN_TB_IRQ_TYPE_IRQ;
    cfg.tb_spi_or_irq = 12U;
    cfg.tb_lim_ns = DIJUN_TB_GAME_LIM_NS;
    cfg.tb_cpumask = 0xC0U;
    m.partial_write_once = 1;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_OK, "full gaming apply OK");
    TCHECK(m.saw_mode0 && m.saw_mode7 && m.saw_mode8 && m.saw_mode62 && !m.saw_mode137 && m.saw_mode143,
           "DATA_MODE_62(300) NOT clobbered by DATA_MODE_137");
    TCHECK(!m.saw_deprecated_mode9, "deprecated DATA_MODE_9 never issued");
    TCHECK(res.report_rate_applied == 1U && res.glove_applied == 1U && res.boost_verified == 1U,
           "direct IC flags reported accurately");
    TCHECK(res.game_kernel_cache_only == 1U && res.edge_kernel_cache_only == 1U &&
           res.orien_kernel_cache_only == 1U && res.palm_kernel_cache_only == 1U,
           "NULL-callback modes honestly flagged kernel_cache_only");
    TCHECK(res.game_hw_applied == 0U && res.edge_hw_applied == 0U &&
           res.orien_hw_applied == 0U && res.palm_hw_applied == 0U &&
           strcmp(res.cache_only_status, "kernel_cache_only") == 0,
           "NULL-callback modes never falsely report hw_applied");
    TCHECK(m.last_rate == 300 && m.last_edge == 3 && m.last_game == 1, "exact mode values delivered");
    TCHECK(m.last_glove[0] == 1 && m.last_glove[1] == 2 && m.last_glove[2] == 3, "glove 3xu16 params delivered");
    TCHECK(m.palm_written == 1 && strcmp(m.palm_buf, "1\n") == 0, "palm_sensor sysfs written");
    TCHECK(strstr(res.boost_readback, "IRQ 12 lim_ns 40000000 freq_boost_cpumask 0xc0") != NULL,
           "touch_boost readback matches touch_boost.c:270 format");
    TCHECK(m.open_fds == 0, "zero leaked mock fds after full apply");

    /* 2b. P0-2: Mutual exclusion DATA_MODE_62 vs DATA_MODE_137 + standalone touch_boost skips touch_dev */
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_report_rate = 1U;
    cfg.report_rate_hz = 300U;
    cfg.has_dyn_report_rate = 1U;
    cfg.dyn_report_low = 0U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_INVAL,
           "P0-2: DATA_MODE_62 + DATA_MODE_137 rejected as mutually exclusive");

    bind_mock(&m, &ops);
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_dyn_report_rate = 1U;
    cfg.dyn_report_low = 1U;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_OK && m.saw_mode137 &&
           !m.saw_mode0 && !m.saw_mode7 && !m.saw_mode8 && !m.saw_mode62,
           "P0-2: dyn_report_rate alone does NOT clobber mode 0/7/8");

    bind_mock(&m, &ops);
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_touch_boost = 1U;
    cfg.tb_irq_type = DIJUN_TB_IRQ_TYPE_IRQ;
    cfg.tb_spi_or_irq = 12U;
    cfg.tb_lim_ns = 12000000U;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_OK && m.touch_dev_opens == 0 && res.boost_verified,
           "P0-2: boost-only config never opens /dev/xiaomi-touch or resets orientation");

    /* 3. touch_boost clear (lim_ns=0) + swallow-error detection */
    TCHECK(dijun_te_set_touch_boost(&cfg, DIJUN_TB_IRQ_TYPE_IRQ, 12U, 0U, 0U, &ops, NULL, 0U) == DIJUN_TE_OK,
           "touch_boost clear (lim_ns=0) verified absent on readback");
    m.boost_swallow_error = 1;
    TCHECK(dijun_te_set_touch_boost(&cfg, DIJUN_TB_IRQ_TYPE_SPI, 64U, 12000000U, 0U, &ops, NULL, 0U) == DIJUN_TE_ERR_VERIFY,
           "swallowed kernel error caught via readback verification");
    TCHECK(m.open_fds == 0, "zero leaked mock fds after boost verify failure");

    /* 4. Custom 96-int grip rects (DATA_MODE_15): cache-only in non-game mode, rejected in game mode */
    bind_mock(&m, &ops);
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_grip_rects = 1U;
    cfg.grip_rects[0] = 2;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_OK && m.saw_mode15 && m.last_grip_len == 96 &&
           res.grip_kernel_cache_only == 1U && res.grip_hw_applied == 0U,
           "DATA_MODE_15 flagged kernel_cache_only in non-game mode");
    cfg.has_game_mode = 1U;
    cfg.game_mode = 1U;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_ERR_INVAL,
           "DATA_MODE_15 rejected when game_mode=1");

    /* 5. Honest wet touch capability gating + P1-1 glove/wet fallback conflict rejection */
    bind_mock(&m, &ops);
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_wet_touch = 1U;
    cfg.wet_touch_enable = 1U;
    cfg.wet_via_glove_fallback = 0U;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_ERR_UNSUP,
           "wet touch returns honest -ENOTSUP when fallback disabled");
    TCHECK(strcmp(res.wet_backend, "unsupported_no_oss_mode") == 0 && !m.saw_mode143 && m.touch_dev_opens == 0,
           "wet touch does not open touch_dev or fake success without opt-in");
    cfg.wet_via_glove_fallback = 1U;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_OK,
           "wet touch explicit glove fallback succeeds");
    TCHECK(strcmp(res.wet_backend, "glove_fallback_143") == 0 && m.saw_mode143 && m.last_glove[0] == 1,
           "wet touch fallback explicitly labeled glove_fallback_143");
    cfg.has_glove_mode = 1U;
    cfg.glove_params[0] = 2;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_INVAL,
           "P1-1: glove_mode + wet_via_glove_fallback conflict rejected");

    /* 6. Unprivileged EACCES / missing node ENOENT safe handling */
    bind_mock(&m, &ops);
    m.force_open_err = EACCES;
    dijun_te_config_init_default(&cfg);
    cfg.disabled = 0U;
    cfg.has_report_rate = 1U;
    cfg.report_rate_hz = 240U;
    TCHECK(dijun_te_apply(&cfg, &ops, &res) == DIJUN_TE_ERR_NOACCESS && m.open_fds == 0,
           "EACCES maps cleanly to DIJUN_TE_ERR_NOACCESS with 0 leaked fds");
    m.force_open_err = ENOENT;
    TCHECK(dijun_te_read_hw_param(&cfg, &ops, &hp) == DIJUN_TE_ERR_NODEV && m.open_fds == 0,
           "ENOENT maps cleanly to DIJUN_TE_ERR_NODEV with 0 leaked fds");

    /* 7. HARDWARE_PARAM_CMD read + P1-1 forced NUL termination on 64B strings */
    bind_mock(&m, &ops);
    m.fill_hwparam_non_nul = 1;
    TCHECK(dijun_te_read_hw_param(&cfg, &ops, &hp) == DIJUN_TE_OK &&
           hp.x_resolution == 1440U && hp.y_resolution == 3200U &&
           hp.config_file_name[63] == '\0' && hp.driver_version[63] == '\0' &&
           hp.fw_version[63] == '\0' && m.open_fds == 0,
           "P1-1: HARDWARE_PARAM_CMD forces NUL termination on all 64B strings");

    /* 8. P0-1: Non-NUL-terminated path buffers MUST fail cleanly without ASan heap-buffer-overflow */
    {
        dijun_te_config_t *heap_cfg = (dijun_te_config_t *)malloc(sizeof(*heap_cfg));
        TCHECK(heap_cfg != NULL, "malloc heap_cfg");
        if (heap_cfg != NULL) {
            dijun_te_config_init_default(heap_cfg);
            memset(heap_cfg->palm_sysfs_path, '/', sizeof(heap_cfg->palm_sysfs_path));
            TCHECK(dijun_te_validate_config(heap_cfg) == DIJUN_TE_ERR_INVAL,
                   "P0-1: non-NUL palm_sysfs_path rejected without OOB read");

            dijun_te_config_init_default(heap_cfg);
            memset(heap_cfg->boost_cfg_path, '/', sizeof(heap_cfg->boost_cfg_path));
            TCHECK(dijun_te_validate_config(heap_cfg) == DIJUN_TE_ERR_INVAL,
                   "P0-1: non-NUL boost_cfg_path rejected without OOB read");
            TCHECK(dijun_te_set_touch_boost(heap_cfg, DIJUN_TB_IRQ_TYPE_IRQ, 12U, 12000000U, 0U, &ops, NULL, 0U) == DIJUN_TE_ERR_INVAL,
                   "P0-1: set_touch_boost rejects non-NUL boost_cfg_path");

            dijun_te_config_init_default(heap_cfg);
            memset(heap_cfg->touch_dev_path, '/', sizeof(heap_cfg->touch_dev_path));
            TCHECK(dijun_te_validate_config(heap_cfg) == DIJUN_TE_ERR_INVAL,
                   "P0-1: non-NUL touch_dev_path rejected without OOB read");
            TCHECK(dijun_te_read_hw_param(heap_cfg, &ops, &hp) == DIJUN_TE_ERR_INVAL,
                   "P0-1: read_hw_param rejects non-NUL touch_dev_path");
            free(heap_cfg);
        }
    }

    /* 9. Parameter boundary rejections & P0-3 / P1-1 config parser hardening */
    dijun_te_config_init_default(&cfg);
    cfg.has_report_rate = 1U;
    cfg.report_rate_hz = 144U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_RANGE, "invalid report rate 144Hz rejected");
    dijun_te_config_init_default(&cfg);
    cfg.has_touch_boost = 1U;
    cfg.tb_irq_type = DIJUN_TB_IRQ_TYPE_SPI;
    cfg.tb_spi_or_irq = 31U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_RANGE, "SPI < 32 rejected");
    cfg.tb_spi_or_irq = 2048U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_RANGE, "SPI > 2047 rejected");
    cfg.tb_irq_type = DIJUN_TB_IRQ_TYPE_IRQ;
    cfg.tb_spi_or_irq = 1024U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_RANGE, "IRQ > 1023 rejected");
    cfg.tb_spi_or_irq = 12U;
    cfg.tb_lim_ns = DIJUN_TB_MAX_LIM_NS + 1U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_RANGE, "lim_ns > 100ms rejected");
    strcpy(cfg.touch_dev_path, "/dev/../etc/passwd");
    cfg.tb_lim_ns = 12000000U;
    TCHECK(dijun_te_validate_config(&cfg) == DIJUN_TE_ERR_INVAL, "path traversal rejected");

    /* P0-3: embedded NUL rejection */
    {
        static const char kEmbNul1[] = "disabled=0\0unknown_evil_key=999\n";
        static const char kEmbNul2[] = "\0total_garbage_without_equals\n";
        TCHECK(dijun_te_parse_config_text(kEmbNul1, sizeof(kEmbNul1) - 1U, &cfg) == DIJUN_TE_ERR_INVAL,
               "P0-3: embedded NUL mid-line rejected");
        TCHECK(dijun_te_parse_config_text(kEmbNul2, sizeof(kEmbNul2) - 1U, &cfg) == DIJUN_TE_ERR_INVAL,
               "P0-3: leading embedded NUL rejected");
    }

    /* P0-3: >4095B oversize config file rejected instead of silently truncated */
    {
        char big[4200];
        size_t pos = 0U;
        pos += (size_t)snprintf(big + pos, sizeof(big) - pos, "disabled=0\n");
        while (pos < 4110U) {
            pos += (size_t)snprintf(big + pos, sizeof(big) - pos, "# pad comment line 0123456789abcdef\n");
        }
        pos += (size_t)snprintf(big + pos, sizeof(big) - pos, "disabled=1\nunknown_evil_key=999\n");
        bind_mock(&m, &ops);
        m.cfg_file_text = big;
        m.cfg_file_len = pos;
        TCHECK(dijun_te_load_config_file("/vendor/etc/dijun/big.conf", &cfg, &ops) == DIJUN_TE_ERR_RANGE &&
               m.open_fds == 0,
               "P0-3: >4095B config file rejected with DIJUN_TE_ERR_RANGE");
    }

    /* P1-1: partial touch_boost config (missing tb_spi_or_irq or tb_lim_ns) rejected */
    {
        const char *p1 = "disabled=0\ntb_irq_type=1\ntb_lim_ns=12000000\n";
        const char *p2 = "disabled=0\ntb_irq_type=1\ntb_spi_or_irq=10\n";
        const char *p3 = "disabled=0\ntb_spi_or_irq=10\ntb_lim_ns=12000000\n";
        TCHECK(dijun_te_parse_config_text(p1, strlen(p1), &cfg) == DIJUN_TE_ERR_INVAL,
               "P1-1: touch_boost missing tb_spi_or_irq rejected");
        TCHECK(dijun_te_parse_config_text(p2, strlen(p2), &cfg) == DIJUN_TE_ERR_INVAL,
               "P1-1: touch_boost missing tb_lim_ns rejected");
        TCHECK(dijun_te_parse_config_text(p3, strlen(p3), &cfg) == DIJUN_TE_ERR_INVAL,
               "P1-1: touch_boost missing tb_irq_type rejected");
    }

    bind_mock(&m, &ops);
    m.cfg_file_text =
        "# sample config\n"
        "disabled=0\n"
        "game_mode=1\n"
        "edge_filter_level=1\n"
        "report_rate_hz=240\n"
        "glove_mode=1\n"
        "tb_irq_type=1\n"
        "tb_spi_or_irq=10\n"
        "tb_lim_ns=12000000\n"
        "tb_cpumask=0x0\n";
    TCHECK(dijun_te_load_config_file("/vendor/etc/dijun/test.conf", &cfg, &ops) == DIJUN_TE_OK &&
           cfg.disabled == 0U && cfg.report_rate_hz == 240U && cfg.tb_spi_or_irq == 10U && m.open_fds == 0,
           "config file parser accepts valid paired profile");
    TCHECK(dijun_te_parse_config_text("unknown_key=1\n", 14U, &cfg) == DIJUN_TE_ERR_INVAL,
           "unknown config key rejected fail-closed");

    /* 10. 8-thread TSan concurrency stress */
    {
        pthread_t th[8];
        for (int t = 0; t < 8; ++t) {
            pthread_create(&th[t], NULL, tsan_worker, NULL);
        }
        for (int t = 0; t < 8; ++t) {
            pthread_join(th[t], NULL);
        }
    }

    int fd1 = count_fds();
    TCHECK(fd1 == fd0, "process fd_delta == 0");
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("WAVE_H2_B5_TOUCH_ENHANCER_SUMMARY pass=%d fail=%d fd=%d->%d fd_delta=%d\n",
           p, f, fd0, fd1, fd1 - fd0);
    return f == 0 ? 0 : 1;
}
