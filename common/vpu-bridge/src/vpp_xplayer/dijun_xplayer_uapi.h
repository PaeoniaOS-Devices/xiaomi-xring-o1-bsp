/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_xplayer_uapi.h - Userspace mirror of XRING O1 /dev/xplayer kernel UAPI.
 *
 * Byte-for-byte aligned with kernel truth header:
 *   xring-uapi/display/xring_xplayer_uapi.h
 * and DPU WFD cmdlist constants from:
 *   xring-modules/drivers/display/dpu/dpu_wfd.c
 *
 * Cross-checked directly against the kernel header by test_p2_3b_xplayer_uapi_crosscheck.c.
 */
#ifndef DIJUN_XPLAYER_UAPI_H
#define DIJUN_XPLAYER_UAPI_H

#include <linux/ioctl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_XPLAYER_DEV_PATH              "/dev/xplayer"
#define DIJUN_XPLAYER_MAGIC                 'X'

#define DIJUN_XPLAYER_FLAG_SINK             0x1u
#define DIJUN_XPLAYER_FLAG_SOURCE           0x2u
#define DIJUN_XPLAYER_FLAG_EVENT            0x4u
#define DIJUN_XPLAYER_VALID_FLAGS           (DIJUN_XPLAYER_FLAG_SINK | DIJUN_XPLAYER_FLAG_SOURCE | DIJUN_XPLAYER_FLAG_EVENT)

#define DIJUN_XPLAYER_WFD_SINK_INIT_FLAGS   (DIJUN_XPLAYER_FLAG_SINK | DIJUN_XPLAYER_FLAG_EVENT)   /* 0x5 */
#define DIJUN_XPLAYER_WFD_SOURCE_INIT_FLAGS (DIJUN_XPLAYER_FLAG_SOURCE | DIJUN_XPLAYER_FLAG_EVENT) /* 0x6 */

#define DIJUN_WFD_SINK_IOVA_RESERVED        0x8000000ULL
#define DIJUN_WFD_MAX_SLICE_NUM             4u
#define DIJUN_WFD_SLICE_HEIGHT_ALIGN        64u

/* DPU RDMA cmdlist register definitions verified in dpu_wfd.c */
#define DIJUN_XPLAYER_DPU_LAYER_ADDR_REG    0xC034u
#define DIJUN_XPLAYER_DPU_TLB_REG           0xC104u
#define DIJUN_XPLAYER_DPU_TLB_STROBE        0xFFFu
#define DIJUN_XPLAYER_DPU_TLB_CMD_HDR       ((DIJUN_XPLAYER_DPU_TLB_REG >> 2) | (DIJUN_XPLAYER_DPU_TLB_STROBE << 19))

struct dijun_xplayer_cmdlist_addr {
    uint64_t phy_addr[4];
};

struct dijun_xplayer_cmdlist_config {
    uint32_t write_value[4];
};

struct dijun_xplayer_encoded_slice_info {
    int32_t fd;
    int32_t offset;
    int32_t length;
    int32_t slice_index;
    int64_t pts;
};

enum dijun_xplayer_info_type {
    DIJUN_XPLAYER_INFO_INVALID            = -1,
    DIJUN_XPLAYER_INFO_ENC_SLICE          = 0,
    DIJUN_XPLAYER_INFO_VSYNC_NOTIFY       = 1,
    DIJUN_XPLAYER_INFO_FRAME_BEGIN_NOTIFY = 2,
    DIJUN_XPLAYER_INFO_FRAME_DONE_NOTIFY  = 3,
};

struct dijun_xplayer_info {
    enum dijun_xplayer_info_type type;
    int32_t rsv;
    union {
        struct dijun_xplayer_encoded_slice_info slice_info;
    };
};

enum dijun_xplayer_event {
    DIJUN_XPLAYER_EVENT_VSYNC       = DIJUN_XPLAYER_INFO_VSYNC_NOTIFY,
    DIJUN_XPLAYER_EVENT_FRAME_BEGIN = DIJUN_XPLAYER_INFO_FRAME_BEGIN_NOTIFY,
    DIJUN_XPLAYER_EVENT_FRAME_DONE  = DIJUN_XPLAYER_INFO_FRAME_DONE_NOTIFY,
};

struct dijun_xplayer_iommu_format_info {
    unsigned int offsets[3];
    bool is_afbc;
};

#define DIJUN_XPLAYER_GET_ENCODED_SLICE_INFO _IOR(DIJUN_XPLAYER_MAGIC, 0x1, struct dijun_xplayer_encoded_slice_info)
#define DIJUN_XPLAYER_SLICE_INIT             _IOW(DIJUN_XPLAYER_MAGIC, 0x2, uint32_t)
#define DIJUN_XPLAYER_SLICE_DEINIT           _IO(DIJUN_XPLAYER_MAGIC, 0x3)
#define DIJUN_XPLAYER_SLICE_PRESENT_INDEX    _IOW(DIJUN_XPLAYER_MAGIC, 0x6, uint8_t)
#define DIJUN_XPLAYER_TEST_BUF_FD            _IOW(DIJUN_XPLAYER_MAGIC, 0x7, uint64_t)

/* Compile-time ABI locks verified against OS4 xring_xplayer_uapi.h & xring_xplayer_drv.c */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_xplayer_cmdlist_addr) == 32u,
               "dijun_xplayer_cmdlist_addr size mismatch");
_Static_assert(sizeof(struct dijun_xplayer_cmdlist_config) == 16u,
               "dijun_xplayer_cmdlist_config size mismatch");
_Static_assert(sizeof(struct dijun_xplayer_encoded_slice_info) == 24u,
               "dijun_xplayer_encoded_slice_info size mismatch");
_Static_assert(offsetof(struct dijun_xplayer_encoded_slice_info, pts) == 16u,
               "dijun_xplayer_encoded_slice_info.pts offset mismatch");
_Static_assert(sizeof(struct dijun_xplayer_info) == 32u,
               "dijun_xplayer_info size mismatch");
_Static_assert(offsetof(struct dijun_xplayer_info, slice_info) == 8u,
               "dijun_xplayer_info.slice_info offset mismatch");
_Static_assert(sizeof(struct dijun_xplayer_iommu_format_info) == 16u,
               "dijun_xplayer_iommu_format_info size mismatch");
_Static_assert(offsetof(struct dijun_xplayer_iommu_format_info, is_afbc) == 12u,
               "dijun_xplayer_iommu_format_info.is_afbc offset mismatch");
_Static_assert(DIJUN_XPLAYER_SLICE_INIT == 0x40045802u,
               "XPLAYER_SLICE_INIT ioctl code mismatch");
_Static_assert(DIJUN_XPLAYER_SLICE_DEINIT == 0x00005803u,
               "XPLAYER_SLICE_DEINIT ioctl code mismatch");
_Static_assert(DIJUN_XPLAYER_SLICE_PRESENT_INDEX == 0x40015806u,
               "XPLAYER_SLICE_PRESENT_INDEX ioctl code mismatch");
_Static_assert(DIJUN_XPLAYER_TEST_BUF_FD == 0x40085807u,
               "XPLAYER_TEST_BUF_FD ioctl code mismatch");
_Static_assert(DIJUN_WFD_SINK_IOVA_RESERVED == 0x8000000ULL,
               "WFD_SINK_IOVA_RESERVED mismatch");
_Static_assert(DIJUN_XPLAYER_DPU_TLB_CMD_HDR == 0x7FF83041u,
               "DPU cmdlist 0xC104 header mismatch");
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_XPLAYER_UAPI_H */
