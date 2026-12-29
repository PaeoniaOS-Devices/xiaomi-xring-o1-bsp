/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p2_3b_xplayer_uapi_crosscheck.c - Directly includes both the kernel truth
 * header (xring_xplayer_uapi.h) and dijun_xplayer_uapi.h and asserts exact
 * binary layout, offset, enum, flag, and ioctl equivalence at compile & run time.
 */
#include <linux/ioctl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "xring_xplayer_uapi.h"
#include "dijun_xplayer_uapi.h"

_Static_assert(XPLAYER_MAGIC == DIJUN_XPLAYER_MAGIC, "magic mismatch");
_Static_assert(XPLAYER_FLAG_SINK == DIJUN_XPLAYER_FLAG_SINK, "flag sink mismatch");
_Static_assert(XPLAYER_FLAG_SOURCE == DIJUN_XPLAYER_FLAG_SOURCE, "flag source mismatch");
_Static_assert(XPLAYER_FLAG_EVENT == DIJUN_XPLAYER_FLAG_EVENT, "flag event mismatch");
_Static_assert(XPLAYER_GET_ENCODED_SLICE_INFO == DIJUN_XPLAYER_GET_ENCODED_SLICE_INFO,
               "GET_ENCODED_SLICE_INFO mismatch");
_Static_assert(XPLAYER_SLICE_INIT == DIJUN_XPLAYER_SLICE_INIT, "SLICE_INIT mismatch");
_Static_assert(XPLAYER_SLICE_DEINIT == DIJUN_XPLAYER_SLICE_DEINIT, "SLICE_DEINIT mismatch");
_Static_assert(XPLAYER_SLICE_PRESENT_INDEX == DIJUN_XPLAYER_SLICE_PRESENT_INDEX,
               "SLICE_PRESENT_INDEX mismatch");
_Static_assert(XPLAYER_TEST_BUF_FD == DIJUN_XPLAYER_TEST_BUF_FD, "TEST_BUF_FD mismatch");
_Static_assert(WFD_SINK_IOVA_RESERVED == DIJUN_WFD_SINK_IOVA_RESERVED,
               "WFD_SINK_IOVA_RESERVED mismatch");

_Static_assert(sizeof(struct xplayer_cmdlist_addr) == sizeof(struct dijun_xplayer_cmdlist_addr),
               "cmdlist_addr size mismatch");
_Static_assert(sizeof(struct xplayer_cmdlist_config) == sizeof(struct dijun_xplayer_cmdlist_config),
               "cmdlist_config size mismatch");
_Static_assert(sizeof(struct xplayer_encoded_slice_info) == sizeof(struct dijun_xplayer_encoded_slice_info),
               "encoded_slice_info size mismatch");
_Static_assert(offsetof(struct xplayer_encoded_slice_info, fd) == offsetof(struct dijun_xplayer_encoded_slice_info, fd),
               "slice fd offset mismatch");
_Static_assert(offsetof(struct xplayer_encoded_slice_info, offset) == offsetof(struct dijun_xplayer_encoded_slice_info, offset),
               "slice offset offset mismatch");
_Static_assert(offsetof(struct xplayer_encoded_slice_info, length) == offsetof(struct dijun_xplayer_encoded_slice_info, length),
               "slice length offset mismatch");
_Static_assert(offsetof(struct xplayer_encoded_slice_info, slice_index) == offsetof(struct dijun_xplayer_encoded_slice_info, slice_index),
               "slice_index offset mismatch");
_Static_assert(offsetof(struct xplayer_encoded_slice_info, pts) == offsetof(struct dijun_xplayer_encoded_slice_info, pts),
               "slice pts offset mismatch");

_Static_assert(sizeof(struct xplayer_info) == sizeof(struct dijun_xplayer_info),
               "xplayer_info size mismatch");
_Static_assert(offsetof(struct xplayer_info, type) == offsetof(struct dijun_xplayer_info, type),
               "xplayer_info.type offset mismatch");
_Static_assert(offsetof(struct xplayer_info, rsv) == offsetof(struct dijun_xplayer_info, rsv),
               "xplayer_info.rsv offset mismatch");
_Static_assert(offsetof(struct xplayer_info, slice_info) == offsetof(struct dijun_xplayer_info, slice_info),
               "xplayer_info.slice_info offset mismatch");

_Static_assert(sizeof(struct xplayer_iommu_format_info) == sizeof(struct dijun_xplayer_iommu_format_info),
               "iommu_format_info size mismatch");
_Static_assert(offsetof(struct xplayer_iommu_format_info, offsets) == offsetof(struct dijun_xplayer_iommu_format_info, offsets),
               "iommu offsets mismatch");
_Static_assert(offsetof(struct xplayer_iommu_format_info, is_afbc) == offsetof(struct dijun_xplayer_iommu_format_info, is_afbc),
               "iommu is_afbc mismatch");

_Static_assert((int)XPLAYER_INFO_INVAILD == (int)DIJUN_XPLAYER_INFO_INVALID, "enum INVALID");
_Static_assert((int)XPLAYER_INFO_ENC_SLICE == (int)DIJUN_XPLAYER_INFO_ENC_SLICE, "enum ENC_SLICE");
_Static_assert((int)XPLAYER_INFO_VSYNC_NOTIFY == (int)DIJUN_XPLAYER_INFO_VSYNC_NOTIFY, "enum VSYNC");
_Static_assert((int)XPLAYER_INFO_FRAME_BEGIN_NOTIFY == (int)DIJUN_XPLAYER_INFO_FRAME_BEGIN_NOTIFY, "enum BEGIN");
_Static_assert((int)XPLAYER_INFO_FRAME_DONE_NOTIFY == (int)DIJUN_XPLAYER_INFO_FRAME_DONE_NOTIFY, "enum DONE");
_Static_assert((int)XPLAYER_EVENT_VSYNC == (int)DIJUN_XPLAYER_EVENT_VSYNC, "ev VSYNC");
_Static_assert((int)XPLAYER_EVENT_FRAME_BEGIN == (int)DIJUN_XPLAYER_EVENT_FRAME_BEGIN, "ev BEGIN");
_Static_assert((int)XPLAYER_EVENT_FRAME_DONE == (int)DIJUN_XPLAYER_EVENT_FRAME_DONE, "ev DONE");

int main(void)
{
    printf("SUMMARY_P2_3B_XPLAYER_UAPI_CROSSCHECK pass=1 "
           "slice_info=%zu info=%zu init=0x%08lx deinit=0x%08lx present=0x%08lx test_fd=0x%08lx iova=0x%llx fail=0\n",
           sizeof(struct xplayer_encoded_slice_info),
           sizeof(struct xplayer_info),
           (unsigned long)XPLAYER_SLICE_INIT,
           (unsigned long)XPLAYER_SLICE_DEINIT,
           (unsigned long)XPLAYER_SLICE_PRESENT_INDEX,
           (unsigned long)XPLAYER_TEST_BUF_FD,
           (unsigned long long)WFD_SINK_IOVA_RESERVED);
    return 0;
}
