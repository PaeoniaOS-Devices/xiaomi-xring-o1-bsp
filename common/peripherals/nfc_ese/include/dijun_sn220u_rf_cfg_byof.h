/* SPDX-License-Identifier: Apache-2.0 */
/*
 * BYOF (Bring-Your-Own-Files) wrapper header for optional NXP SN220U RF config.
 *
 * No OEM RF tuning blobs are stored in this public repository. Generate
 * `dijun_sn220u_rf_cfg.h` locally from your own device's
 * `/odm/etc/libnfc-nxp.conf` and `/odm/etc/libnfc-nxp_RF.conf`:
 *
 *   python3 tools/byof/generate_byof_configs.py nfc \
 *       --nxp-conf /path/to/libnfc-nxp.conf \
 *       --rf-conf /path/to/libnfc-nxp_RF.conf \
 *       --out-header common/peripherals/nfc_ese/include/dijun_sn220u_rf_cfg.h
 *
 * Or place the generated header in an external directory and pass -I<dir>.
 */
#ifndef DIJUN_SN220U_RF_CFG_BYOF_H
#define DIJUN_SN220U_RF_CFG_BYOF_H

#include <stddef.h>
#include <stdint.h>

#if defined(__has_include) && __has_include("dijun_sn220u_rf_cfg.h")
#include "dijun_sn220u_rf_cfg.h"
#ifndef DIJUN_SN220U_RF_CFG_BYOF_PRESENT
#define DIJUN_SN220U_RF_CFG_BYOF_PRESENT 1
#endif
#else
#define DIJUN_SN220U_RF_CFG_BYOF_PRESENT 0

#ifndef DIJUN_SN220U_CLK_SRC_PLL
#define DIJUN_SN220U_CLK_SRC_PLL       0x02U
#endif
#ifndef DIJUN_SN220U_CLK_FREQ_38P4MHZ
#define DIJUN_SN220U_CLK_FREQ_38P4MHZ  0x05U
#endif

#ifndef DIJUN_SN220U_NCI_BLOB_DEFINED
#define DIJUN_SN220U_NCI_BLOB_DEFINED
struct dijun_sn220u_nci_blob {
    const char *name;
    const uint8_t *bytes;
    uint16_t len;
};
#endif

/* Empty placeholders keep public builds ISO C11 -Werror clean without OEM data. */
static const uint8_t kSn220u_NXP_SYS_CLK_PLL_38P4MHZ[1] = { 0x00U };
static const struct dijun_sn220u_nci_blob kDijunSn220uPostInitCmds[1] = {
    { NULL, NULL, 0U }
};

#define DIJUN_SN220U_POST_INIT_CMD_COUNT 0U
#endif /* __has_include("dijun_sn220u_rf_cfg.h") */

/* Standard NCI protocol safety filter blocking incompatible SN110 RF TLVs. */
#ifndef DIJUN_NCI_SN110_GUARD_DEFINED
#define DIJUN_NCI_SN110_GUARD_DEFINED
static inline int dijun_nci_is_kirin_sn110_rf_cfg(const uint8_t *buf, uint32_t len)
{
    if (!buf || len < 10U || buf[0] != 0x20U || buf[1] != 0x02U) {
        return 0;
    }
    for (uint32_t i = 4U; i + 5U < len; ++i) {
        if (buf[i] == 0xA0U && buf[i + 1U] == 0x0DU && buf[i + 2U] == 0x06U &&
            buf[i + 3U] == 0x8EU && buf[i + 4U] == 0x23U && buf[i + 5U] == 0x35U) {
            return 1;
        }
        if (buf[i] == 0xA2U &&
            ((buf[i + 1U] == 0x8DU && buf[i + 2U] == 0x04U) ||
             (buf[i + 1U] == 0x6AU && buf[i + 2U] == 0x5AU))) {
            return 1;
        }
    }
    return 0;
}
#endif

#endif /* DIJUN_SN220U_RF_CFG_BYOF_H */
