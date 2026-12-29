/* SPDX-License-Identifier: Apache-2.0
 * dijun_touch_enhancer.h - Clean userspace touch enhancement controller for Xiaomi 15S Pro (dijun).
 *
 * Strictly verified byte-for-byte against:
 *   - xiaomi-modules/touch_driver/xiaomi/xiaomi_touch_type_common.h
 *   - xiaomi-modules/touch_driver/xiaomi/xiaomi_touch_operations.c
 *   - xiaomi-modules/touch_driver/xiaomi/xiaomi_touch_mode.c
 *   - xiaomi-modules/touch_driver/xiaomi/xiaomi_touch_sys.c
 *   - xiaomi-modules/touch_driver/o2/syna_xiaomi_driver.c
 *   - xring-modules/drivers/cpu_sched/touch_boost/touch_boost.c
 *   - dts-reconstructed/6.18.21-os4.0.5.0/{base.dts,dtbo/entry05_id090f0000_rev0.dts}
 *
 * Honest hardware reachability on dijun OSS synaptics_tcm2.ko (o2/syna_xiaomi_driver.c:2102-2105):
 *   - Direct IC write: DATA_MODE_62 (1011), DATA_MODE_137 (1086), DATA_MODE_143 (1092), touch_boost.
 *   - Kernel cache only (cmd_update_func/set_mode_long_value/palm_sensor_write == NULL):
 *     DATA_MODE_0, DATA_MODE_7, DATA_MODE_8, DATA_MODE_15, palm_sensor sysfs.
 *   - Wet touch: no independent OSS DATA_MODE (defaults to -ENOTSUP unless explicit glove fallback).
 */
#ifndef DIJUN_TOUCH_ENHANCER_H
#define DIJUN_TOUCH_ENHANCER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verified device & sysfs paths */
#define DIJUN_TE_DEV_XIAOMI_TOUCH      "/dev/xiaomi-touch"
#define DIJUN_TE_SYSFS_TOUCH_BOOST_CFG "/sys/devices/platform/touch_boost/config"
#define DIJUN_TE_SYSFS_PALM_SENSOR     "/sys/class/touch/touch_dev/palm_sensor"
#define DIJUN_TE_DEFAULT_CONFIG_PATH   "/vendor/etc/dijun/dijun_touch_enhancer.conf"

/* xiaomi_touch_operations.c:14 */
#define DIJUN_XM_TOUCH_IOCTL_MAGIC     'T'

/* xiaomi_touch_type_common.h:89-97 */
#define DIJUN_XM_IOCTL_COMMON_DATA     0U
#define DIJUN_XM_IOCTL_HARDWARE_PARAM  1U
#define DIJUN_XM_IOCTL_SELECT_MMAP     2U
#define DIJUN_XM_IOCTL_SELECT_TOUCH_ID 3U

/* xiaomi_touch_type_common.h:99-112 */
#define DIJUN_XM_CMD_SET_CUR_VALUE     0U
#define DIJUN_XM_CMD_GET_CUR_VALUE     1U
#define DIJUN_XM_CMD_GET_DEF_VALUE     2U
#define DIJUN_XM_CMD_GET_MIN_VALUE     3U
#define DIJUN_XM_CMD_GET_MAX_VALUE     4U
#define DIJUN_XM_CMD_GET_MODE_VALUE    5U
#define DIJUN_XM_CMD_RESET_MODE        6U
#define DIJUN_XM_CMD_SET_LONG_VALUE    7U
#define DIJUN_XM_CMD_SET_FOR_DRIVER    11U

/* xiaomi_touch_type_common.h:114-287 + o2/syna_xiaomi_driver.c:1582-1607, 2102-2105 */
#define DIJUN_XM_MODE_GAME             0U     /* kernel cache only on o2/syna (cmd_update_func==NULL) */
#define DIJUN_XM_MODE_ACTIVE           1U     /* [0..1] (entry05:18744) */
#define DIJUN_XM_MODE_UP_THRESHOLD     2U     /* [0..4] (entry05:18746) */
#define DIJUN_XM_MODE_TOLERANCE        3U     /* [0..4] (entry05:18745) */
#define DIJUN_XM_MODE_AIM_SENS         4U     /* [0..4] (entry05:18747) */
#define DIJUN_XM_MODE_TAP_STABILITY    5U     /* [0..4] (entry05:18748) */
#define DIJUN_XM_MODE_EDGE_FILTER      7U     /* kernel cache only on o2/syna (set_mode_long_value==NULL) */
#define DIJUN_XM_MODE_PANEL_ORIEN      8U     /* kernel cache only on o2/syna (set_mode_long_value==NULL) */
#define DIJUN_XM_MODE_REPORT_RATE_DEP  9U     /* DEPRECATED: unhandled in xiaomi_touch_mode.c:663-746 */
#define DIJUN_XM_MODE_GRIP_LONG        15U    /* kernel cache only on o2/syna (96 s32, game_mode==0) */
#define DIJUN_XM_MODE_PALM_DRIVER      26U    /* kernel cache only / THP cue (palm_sensor_write==NULL) */
#define DIJUN_XM_MODE_REPORT_RATE_62   1011U  /* DIRECT IC: {60,68,120,135,240,300}Hz (syna:1160) */
#define DIJUN_XM_MODE_DYN_REPORT_137   1086U  /* DIRECT IC: 0->120Hz, 1->60Hz (syna:1102) */
#define DIJUN_XM_MODE_THP_GLOVE_143    1092U  /* DIRECT IC: 0xC8 0x07 0x00 0x5c + 3*u16 (syna:1126) */

#define DIJUN_XM_DATA_BUF_COUNT        256U
#define DIJUN_XM_GRIP_RECT_COUNT       12U
#define DIJUN_XM_GRIP_PARAM_COUNT      8U
#define DIJUN_XM_GRIP_LONG_LEN         (DIJUN_XM_GRIP_RECT_COUNT * DIJUN_XM_GRIP_PARAM_COUNT) /* 96 */

/* touch_boost.c:61-67 + 6.18.21-os4.0.5.0/base.dts:1105-1110 */
#define DIJUN_TB_IRQ_TYPE_SPI          0U
#define DIJUN_TB_IRQ_TYPE_IRQ          1U
#define DIJUN_TB_MIN_SPI               32U
#define DIJUN_TB_MAX_SPI               2047U
#define DIJUN_TB_MIN_IRQ               0U
#define DIJUN_TB_MAX_IRQ               1023U
#define DIJUN_TB_MAX_LIM_NS            100000000U /* 100 ms (matches base.dts 0x5f5e100) */
#define DIJUN_TB_DEFAULT_LIM_NS        12000000U  /* 12 ms mild boost */
#define DIJUN_TB_GAME_LIM_NS           40000000U  /* 40 ms gaming boost */

/* Error codes (negative POSIX-aligned) */
#define DIJUN_TE_OK                    0
#define DIJUN_TE_ERR_INVAL            (-22)
#define DIJUN_TE_ERR_RANGE            (-34)
#define DIJUN_TE_ERR_NOACCESS         (-13)
#define DIJUN_TE_ERR_NODEV            (-19)
#define DIJUN_TE_ERR_IO               (-5)
#define DIJUN_TE_ERR_UNSUP            (-95)
#define DIJUN_TE_ERR_VERIFY           (-71)
#define DIJUN_TE_ERR_NOMEM            (-12)

/* Exact kernel ABI: xiaomi_touch_type_common.h:289-295 */
typedef struct {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[DIJUN_XM_DATA_BUF_COUNT];
} dijun_xm_touch_common_data_t;

/* Exact kernel ABI: xiaomi_touch_type_common.h:297-313 */
typedef struct {
    uint16_t x_resolution;
    uint16_t y_resolution;
    uint16_t rx_num;
    uint16_t tx_num;
    uint8_t  super_resolution_factor;
    uint8_t  frame_data_page_size;
    uint8_t  frame_data_buf_size;
    uint8_t  raw_data_page_size;
    uint8_t  raw_data_buf_size;
    uint8_t  lockdown_info[8];
    char     config_file_name[64];
    char     driver_version[64];
    char     fw_version[64];
    uint8_t  temp_change_value;
} dijun_xm_touch_hw_param_t;

_Static_assert(sizeof(dijun_xm_touch_common_data_t) == 1032U,
               "common_data_t ABI must match xiaomi_touch_type_common.h (1032 B)");
_Static_assert(offsetof(dijun_xm_touch_common_data_t, mode) == 2U, "mode offset");
_Static_assert(offsetof(dijun_xm_touch_common_data_t, data_len) == 4U, "data_len offset");
_Static_assert(offsetof(dijun_xm_touch_common_data_t, data_buf) == 8U, "data_buf offset");
_Static_assert(sizeof(dijun_xm_touch_hw_param_t) == 214U,
               "hardware_param_t ABI must match xiaomi_touch_type_common.h (214 B)");
_Static_assert(offsetof(dijun_xm_touch_hw_param_t, lockdown_info) == 13U, "lockdown offset");
_Static_assert(offsetof(dijun_xm_touch_hw_param_t, config_file_name) == 21U, "cfg name offset");
_Static_assert(offsetof(dijun_xm_touch_hw_param_t, temp_change_value) == 213U, "temp offset");

/* Standard Linux ioctl encoding matching xiaomi_touch_operations.c:231-235, 312-329 */
#define DIJUN_XM_IOC(dir, nr, sz) \
    (((unsigned long)(dir) << 30) | ((unsigned long)(sz) << 16) | \
     ((unsigned long)DIJUN_XM_TOUCH_IOCTL_MAGIC << 8) | ((unsigned long)(nr)))
#define DIJUN_XM_IOC_COMMON_DATA    DIJUN_XM_IOC(3U, DIJUN_XM_IOCTL_COMMON_DATA, sizeof(dijun_xm_touch_common_data_t))
#define DIJUN_XM_IOC_HARDWARE_PARAM DIJUN_XM_IOC(2U, DIJUN_XM_IOCTL_HARDWARE_PARAM, sizeof(dijun_xm_touch_hw_param_t))
#define DIJUN_XM_IOC_SELECT_ID      DIJUN_XM_IOC(0U, DIJUN_XM_IOCTL_SELECT_TOUCH_ID, 0U)

/* Dependency-injected I/O ops for zero-hardware host unit/sanitizer testing */
typedef struct {
    int (*open_fn)(const char *path, int flags, void *user);
    int (*close_fn)(int fd, void *user);
    long (*read_fn)(int fd, void *buf, size_t len, void *user);
    long (*write_fn)(int fd, const void *buf, size_t len, void *user);
    int (*ioctl_ulong_fn)(int fd, unsigned long req, unsigned long arg, void *user);
    int (*ioctl_ptr_fn)(int fd, unsigned long req, void *arg, void *user);
    void *user;
} dijun_te_ops_t;

typedef struct {
    uint8_t  disabled;                /* 1 = safe no-op (default in shipped config) */
    int8_t   touch_id;                /* 0 or 1 (MAX_TOUCH_PANEL_COUNT = 2) */
    uint8_t  has_game_mode;           /* 1 = send DATA_MODE_0 (kernel cache only on o2/syna) */
    uint8_t  game_mode;               /* DATA_MODE_0: 0..1 */
    uint8_t  has_edge_filter;         /* 1 = send DATA_MODE_7 (kernel cache only on o2/syna) */
    uint8_t  edge_filter_level;       /* DATA_MODE_7: 0..3 (default 2) */
    uint8_t  has_panel_orientation;   /* 1 = send DATA_MODE_8 (kernel cache only on o2/syna) */
    uint8_t  panel_orientation;       /* DATA_MODE_8: 0..3 (default 0) */
    uint8_t  has_report_rate;         /* 1 = DIRECT IC DATA_MODE_62 (mutually exclusive with 137) */
    uint16_t report_rate_hz;          /* {60, 68, 120, 135, 240, 300} */
    uint8_t  has_dyn_report_rate;     /* 1 = DIRECT IC DATA_MODE_137 (mutually exclusive with 62) */
    uint8_t  dyn_report_low;          /* 0 = 120Hz, 1 = 60Hz */
    uint8_t  has_glove_mode;          /* 1 = DIRECT IC DATA_MODE_143 (conflicts with wet fallback) */
    int32_t  glove_params[3];         /* 3 x u16le payload (0..65535) for SET_THP_GLOVE_STATUS */
    uint8_t  has_wet_touch;           /* 1 = user requested wet touch mode */
    uint8_t  wet_touch_enable;        /* 0 or 1 */
    uint8_t  wet_via_glove_fallback;  /* 0 = honest -ENOTSUP, 1 = explicit DATA_MODE_143 fallback */
    uint8_t  has_palm_sensor;         /* 1 = write palm_sensor sysfs (no IC write on o2/syna) */
    uint8_t  palm_sensor_enable;      /* 0 or 1 */
    uint8_t  has_grip_rects;          /* 1 = send DATA_MODE_15 (kernel cache only, game_mode==0) */
    int32_t  grip_rects[DIJUN_XM_GRIP_LONG_LEN];
    uint8_t  has_touch_boost;         /* 1 = write + readback-verify touch_boost/config */
    uint8_t  has_tb_irq_type;         /* Must be 1 when parsed from config with touch_boost */
    uint8_t  has_tb_spi_or_irq;       /* Must be 1 when parsed from config with touch_boost */
    uint8_t  has_tb_lim_ns;           /* Must be 1 when parsed from config with touch_boost */
    uint8_t  tb_irq_type;             /* 0 = SPI, 1 = IRQ */
    uint32_t tb_spi_or_irq;           /* SPI [32..2047], IRQ [0..1023] */
    uint32_t tb_lim_ns;               /* 0 = clear slot, else <= 100000000 ns */
    uint32_t tb_cpumask;              /* 0 = current cluster, else bitmask */
    char     touch_dev_path[128];
    char     boost_cfg_path[160];
    char     palm_sysfs_path[160];
} dijun_te_config_t;

typedef struct {
    int32_t  overall_rc;
    uint8_t  skipped_disabled;
    /* Direct IC hardware writes (synaptics_tcm2.ko active callbacks + touch_boost.ko) */
    uint8_t  report_rate_applied;
    uint8_t  dyn_rate_applied;
    uint8_t  glove_applied;
    uint8_t  boost_applied;
    uint8_t  boost_verified;
    /* Kernel-cache-only writes (o2/syna_xiaomi_driver.c:2102-2105 registers NULL callbacks) */
    uint8_t  game_kernel_cache_only;
    uint8_t  edge_kernel_cache_only;
    uint8_t  orien_kernel_cache_only;
    uint8_t  grip_kernel_cache_only;
    uint8_t  palm_kernel_cache_only;
    uint8_t  game_hw_applied;         /* Strictly 0 on dijun OSS synaptics_tcm2.ko */
    uint8_t  edge_hw_applied;         /* Strictly 0 on dijun OSS synaptics_tcm2.ko */
    uint8_t  orien_hw_applied;        /* Strictly 0 on dijun OSS synaptics_tcm2.ko */
    uint8_t  grip_hw_applied;         /* Strictly 0 on dijun OSS synaptics_tcm2.ko */
    uint8_t  palm_hw_applied;         /* Strictly 0 on dijun OSS synaptics_tcm2.ko */
    int32_t  wet_status_rc;           /* 0=not requested/fallback applied, -ENOTSUP=honest gap */
    char     wet_backend[32];
    char     cache_only_status[48];   /* "none" or "kernel_cache_only" */
    char     boost_readback[256];
} dijun_te_result_t;

void dijun_te_config_init_default(dijun_te_config_t *cfg);
void dijun_te_ops_init_posix(dijun_te_ops_t *ops);
int dijun_te_is_valid_report_rate(uint16_t hz);
int dijun_te_validate_config(const dijun_te_config_t *cfg);
int dijun_te_parse_config_text(const char *text, size_t len, dijun_te_config_t *cfg);
int dijun_te_load_config_file(const char *path, dijun_te_config_t *cfg, const dijun_te_ops_t *ops);
int dijun_te_set_touch_boost(const dijun_te_config_t *cfg,
                             uint8_t irq_type,
                             uint32_t spi_or_irq,
                             uint32_t lim_ns,
                             uint32_t cpumask,
                             const dijun_te_ops_t *ops,
                             char *readback_out,
                             size_t readback_cap);
int dijun_te_read_hw_param(const dijun_te_config_t *cfg,
                           const dijun_te_ops_t *ops,
                           dijun_xm_touch_hw_param_t *out);
int dijun_te_apply(const dijun_te_config_t *cfg,
                   const dijun_te_ops_t *ops,
                   dijun_te_result_t *res);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_TOUCH_ENHANCER_H */
