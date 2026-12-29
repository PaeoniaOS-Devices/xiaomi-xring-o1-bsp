/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_gcb_uapi.h - Userspace byte-verified UAPI contract for XRING O1 ADE/VEU
 * 2D hardware offload character devices:
 *   1. /dev/graphics/gcb_wb    ('W' magic, 48B wb_present_info, max 127 nodes)
 *   2. /dev/graphics/cmdlist   ('C' magic, info/node create/sync/destroy)
 *   3. /dev/graphics/dpu_iommu ('I' magic, 88B dksm_iommu_buf_info)
 *
 * Byte-aligned with xring-modules/include/display/xring_gcb_uapi.h (main@66d0252e),
 * veu_wb.c, and SPEC-02-DPU-GCB-HDR.md.
 */
#ifndef DIJUN_GCB_UAPI_H
#define DIJUN_GCB_UAPI_H

#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#define DIJUN_GCB_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define DIJUN_GCB_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

#define DIJUN_VEU_DEV_GCB_WB    "/dev/graphics/gcb_wb"
#define DIJUN_VEU_DEV_CMDLIST   "/dev/graphics/cmdlist"
#define DIJUN_VEU_DEV_DPU_IOMMU "/dev/graphics/dpu_iommu"

/* 1. /dev/graphics/dpu_iommu ('I' magic, 88B OS4.0.5.0 ABI) */
#define DIJUN_DKSM_IOMMU_PLANE_MAX 3u

struct dijun_dksm_iommu_format_info_uapi {
	uint32_t offsets[DIJUN_DKSM_IOMMU_PLANE_MAX]; /* +0x00..+0x0b */
	uint16_t is_afbc;                             /* +0x0c */
	uint16_t is_wfd_slice;                        /* +0x0e */
};

struct dijun_dksm_iommu_buf_info {
	int32_t  share_fd;                                 /* +0x00 (IN) */
	struct dijun_dksm_iommu_format_info_uapi format_info; /* +0x04..+0x13 (IN) */
	uint32_t plane_num;                                /* +0x14 (OUT) */
	uint32_t iova_offsets[DIJUN_DKSM_IOMMU_PLANE_MAX]; /* +0x18..+0x23 (OUT) */
	uint32_t tlb_offsets[DIJUN_DKSM_IOMMU_PLANE_MAX];  /* +0x24..+0x2f (OUT) */
	uint64_t tlb_pa;                                   /* +0x30 (OUT) */
	uint64_t iova;                                     /* +0x38 (OUT) */
	uint64_t phy_addr;                                 /* +0x40 (OUT) */
	uint64_t wfd_slice_pa;                             /* +0x48 (OUT) */
	uint64_t reserved;                                 /* +0x50 (pad to 0x58) */
};

#define DIJUN_DKSM_IOMMU_IOCTL_MAGIC          'I'
#define DIJUN_DKSM_IOMMU_IOCTL_MAP            _IOWR(DIJUN_DKSM_IOMMU_IOCTL_MAGIC, 0x01, struct dijun_dksm_iommu_buf_info)
#define DIJUN_DKSM_IOMMU_IOCTL_GET            _IOWR(DIJUN_DKSM_IOMMU_IOCTL_MAGIC, 0x02, struct dijun_dksm_iommu_buf_info)
#define DIJUN_DKSM_IOMMU_IOCTL_UNMAP          _IOWR(DIJUN_DKSM_IOMMU_IOCTL_MAGIC, 0x03, struct dijun_dksm_iommu_buf_info)
#define DIJUN_DKSM_IOMMU_IOCTL_CACHE_SYNC_CPU _IOWR(DIJUN_DKSM_IOMMU_IOCTL_MAGIC, 0x04, struct dijun_dksm_iommu_buf_info)

/* 2. /dev/graphics/cmdlist ('C' magic, OS4.0.5.0 ABI) */
enum dijun_xring_cmdlist_type {
	DIJUN_CMDLIST_TYPE_DPU = 0,
	DIJUN_CMDLIST_TYPE_VEU = 1,
	DIJUN_CMDLIST_TYPE_MAX = 2,
};

#define DIJUN_CMDLIST_MINI_NODE_SIZE      4096u
#define DIJUN_CMDLIST_MINI_NODE_MAX_ITEMS 254u
#define DIJUN_CMDLIST_DPU_USER_START_CH   10u
#define DIJUN_CMDLIST_VEU_USER_START_CH   0u

struct dijun_cmdlist_info_arg {
	union {
		struct {
			uint8_t type;       /* +0x00 (IN: 0=DPU, 1=VEU) */
			uint8_t pad[7];
		} in;
		struct {
			uint8_t  channel_count; /* +0x00 (OUT) */
			uint8_t  start_ch;      /* +0x01 (OUT: 10=DPU, 0=VEU) */
			uint8_t  pad[2];        /* +0x02..+0x03 */
			uint32_t pool_size;     /* +0x04 (OUT) */
		} out;
	};
};

struct dijun_cmdlist_frame_create_arg {
	union {
		struct {
			uint8_t type;
			uint8_t pad[7];
		} in;
		int64_t frame_id;
	};
};

struct dijun_cmdlist_node_create_arg {
	union {
		struct {
			uint8_t  ch_id;        /* +0x00 (IN) */
			uint8_t  node_type;    /* +0x01 (IN) */
			uint8_t  is_async;     /* +0x02 (IN) */
			uint8_t  cmdlist_type; /* +0x03 (IN: 0=DPU, 1=VEU) */
			uint32_t reserved;     /* +0x04 */
			uint64_t wait_event;   /* +0x08 (IN) */
		} in;
		struct {
			int64_t  node_id;         /* +0x00 (OUT) */
			uint32_t mem_pool_offset; /* +0x08 (OUT) */
			uint32_t max_items;       /* +0x0c (OUT: 254) */
		} out;
	};
};

struct dijun_cmdlist_node_id_arg {
	int64_t node_id; /* +0x00 (IN) */
};

struct dijun_cmdlist_node_sync_arg {
	union {
		struct {
			int64_t  node_id;       /* +0x00 (IN) */
			uint32_t current_index; /* +0x08 (IN: 0..254) */
			uint32_t last_cfg_info; /* +0x0c (IN) */
			uint8_t  is_last;       /* +0x10 (IN: 0=grow, 1=finish) */
			uint8_t  pad[7];        /* +0x11..+0x17 */
		} in;
		struct {
			uint32_t mem_pool_offset; /* +0x00 (OUT when is_last==0) */
			uint32_t max_items;       /* +0x04 (OUT: 254) */
			uint8_t  pad[16];         /* +0x08..+0x17 */
		} out;
	};
};

#define DIJUN_CMDLIST_IOCTL_MAGIC        'C'
#define DIJUN_CMDLIST_IOCTL_INFO_GET     _IOR(DIJUN_CMDLIST_IOCTL_MAGIC, 0x00, struct dijun_cmdlist_info_arg)
#define DIJUN_CMDLIST_IOCTL_FRAME_CREATE _IOR(DIJUN_CMDLIST_IOCTL_MAGIC, 0x01, struct dijun_cmdlist_frame_create_arg)
#define DIJUN_CMDLIST_IOCTL_NODE_CREATE  _IOR(DIJUN_CMDLIST_IOCTL_MAGIC, 0x10, struct dijun_cmdlist_node_create_arg)
#define DIJUN_CMDLIST_IOCTL_NODE_DESTROY _IOW(DIJUN_CMDLIST_IOCTL_MAGIC, 0x11, struct dijun_cmdlist_node_id_arg)
#define DIJUN_CMDLIST_IOCTL_NODE_DUMP    _IOW(DIJUN_CMDLIST_IOCTL_MAGIC, 0x12, struct dijun_cmdlist_node_id_arg)
#define DIJUN_CMDLIST_IOCTL_NODE_SYNC    _IOW(DIJUN_CMDLIST_IOCTL_MAGIC, 0x13, struct dijun_cmdlist_node_sync_arg)

/* 3. /dev/graphics/gcb_wb ('W' magic, 48B OS4.0.5.0 ABI)
 * HARD REDLINE: WB_PRESENT_MAX_NODES MUST STAY LOCKED AT 127U (matching veu_wb.c). */
#define DIJUN_WB_PRESENT_MAX_STRIPES 40u
#define DIJUN_WB_PRESENT_MAX_NODES   127u

#ifndef WB_PRESENT_MAX_STRIPES
#define WB_PRESENT_MAX_STRIPES DIJUN_WB_PRESENT_MAX_STRIPES
#endif
#ifndef WB_PRESENT_MAX_NODES
#define WB_PRESENT_MAX_NODES DIJUN_WB_PRESENT_MAX_NODES
#endif

struct dijun_wb_present_info {
	uint32_t stripe_count;  /* +0x00 (1..40) */
	uint32_t pad0;          /* +0x04 */
	uint32_t node_count;    /* +0x08 (1..127) */
	uint32_t pad1;          /* +0x0c */
	uint64_t nodes_ptr;     /* +0x10 (user int64_t[node_count]) */
	int32_t  perf_level;    /* +0x18 */
	uint32_t pad2;          /* +0x1c */
	uint64_t ddr_bandwidth; /* +0x20 */
	uint8_t  is_sec;        /* +0x28 */
	uint8_t  pad3[7];       /* +0x29..+0x2f */
};

#define DIJUN_WB_IOCTL_MAGIC          'W'
#define DIJUN_WB_IOCTL_PRESENT        _IOWR(DIJUN_WB_IOCTL_MAGIC, 0x01, struct dijun_wb_present_info)
#define DIJUN_WB_IOCTL_SET_PERF_LEVEL _IOWR(DIJUN_WB_IOCTL_MAGIC, 0x03, uint32_t)

/* VEU O1 hardware register block offsets (ade/veu/include/veu_base_addr.h & SPEC-02) */
#define DIJUN_VEU_REG_RDMA_PATH_BASE  0x0580u
#define DIJUN_VEU_REG_RDMA_TBU_BASE   0x0700u
#define DIJUN_VEU_REG_WDMA_TBU_BASE   0x0780u
#define DIJUN_VEU_REG_PIPE_TOP_BASE   0x0800u
#define DIJUN_VEU_REG_WB_CORE_BASE    0x0E00u
#define DIJUN_VEU_REG_2DSCL_BASE      0x0F00u

/* Hardware 128-bit cmdlist header (16B at mem_pool_offset + 0; items begin at +16B).
 * Aligned with dpu_cmdlist_node.h:78-138, veu_cmdlist_node.h:43-90, dpu_cmdlist_node.c:156. */
#define DIJUN_CMDLIST_HEADER_SIZE       16u
#define DIJUN_CMDLIST_CFG_ADDR_MASK     0x7FFFFu
#define DIJUN_CMDLIST_CFG_STROBE_SHIFT  19u
#define DIJUN_CMDLIST_CFG_STROBE_MASK   0xFFFu
#define DIJUN_CMDLIST_CFG_LAST_ROW_BIT  (1u << 31)

#define DIJUN_CMDLIST_PACK_CFG_INFO(reg_off, strobe, last_row) \
	(((((uint32_t)(reg_off)) >> 2u) & DIJUN_CMDLIST_CFG_ADDR_MASK) | \
	 ((((uint32_t)(strobe)) & DIJUN_CMDLIST_CFG_STROBE_MASK) << DIJUN_CMDLIST_CFG_STROBE_SHIFT) | \
	 ((last_row) ? DIJUN_CMDLIST_CFG_LAST_ROW_BIT : 0u))

struct dijun_cmdlist_header {
	uint64_t word0;
	uint64_t word1;
};

/* Hardware 128-bit cmdlist register write item (matches struct cmdlist_item):
 *   cfg_info[18:0]  = cfg_addr (reg_byte_offset >> 2)
 *   cfg_info[30:19] = cfg_strobe (3 x 4-bit lane byte-enables: 0x00F/0x0F0/0xF00)
 *   cfg_info[31]    = last_row (set to 1 by kernel cmdlist_node_commit)
 *   data0/data1/data2 = consecutive 32-bit register values at (cfg_addr + 0..2) << 2. */
struct dijun_cmdlist_item {
	uint32_t cfg_info;
	uint32_t data0;
	uint32_t data1;
	uint32_t data2;
};

/* Compile-time ABI layout & ioctl command locks */
DIJUN_GCB_STATIC_ASSERT(DIJUN_WB_PRESENT_MAX_STRIPES == 40u, "WB_PRESENT_MAX_STRIPES must be 40U");
DIJUN_GCB_STATIC_ASSERT(DIJUN_WB_PRESENT_MAX_NODES == 127u, "WB_PRESENT_MAX_NODES must be 127U");
DIJUN_GCB_STATIC_ASSERT(WB_PRESENT_MAX_NODES == 127u, "WB_PRESENT_MAX_NODES alias must be 127U");

DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_dksm_iommu_format_info_uapi) == 0x10u, "format_info 16B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_format_info_uapi, is_afbc) == 0x0cu, "is_afbc +0x0c");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_format_info_uapi, is_wfd_slice) == 0x0eu, "is_wfd_slice +0x0e");

DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_dksm_iommu_buf_info) == 0x58u, "dksm_iommu_buf_info 88B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, share_fd) == 0x00u, "share_fd +0x00");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, format_info) == 0x04u, "format_info +0x04");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, plane_num) == 0x14u, "plane_num +0x14");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, iova_offsets) == 0x18u, "iova_offsets +0x18");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, tlb_offsets) == 0x24u, "tlb_offsets +0x24");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, tlb_pa) == 0x30u, "tlb_pa +0x30");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, iova) == 0x38u, "iova +0x38");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, phy_addr) == 0x40u, "phy_addr +0x40");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, wfd_slice_pa) == 0x48u, "wfd_slice_pa +0x48");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_dksm_iommu_buf_info, reserved) == 0x50u, "reserved +0x50");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_DKSM_IOMMU_IOCTL_MAP == 0xc0584901u, "IOMMU MAP ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_DKSM_IOMMU_IOCTL_GET == 0xc0584902u, "IOMMU GET ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_DKSM_IOMMU_IOCTL_UNMAP == 0xc0584903u, "IOMMU UNMAP ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_DKSM_IOMMU_IOCTL_CACHE_SYNC_CPU == 0xc0584904u, "IOMMU SYNC ioctl");

DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_info_arg) == 0x08u, "cmdlist_info_arg 8B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_info_arg, out.pool_size) == 0x04u, "pool_size +0x04");
DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_frame_create_arg) == 0x08u, "frame_create 8B");
DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_node_create_arg) == 0x10u, "node_create 16B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_node_create_arg, in.wait_event) == 0x08u, "wait_event +0x08");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_node_create_arg, out.mem_pool_offset) == 0x08u, "pool_off +0x08");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_node_create_arg, out.max_items) == 0x0cu, "max_items +0x0c");
DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_node_id_arg) == 0x08u, "node_id_arg 8B");
DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_node_sync_arg) == 0x18u, "node_sync_arg 24B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_node_sync_arg, in.current_index) == 0x08u, "cur_idx +0x08");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_node_sync_arg, in.is_last) == 0x10u, "is_last +0x10");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_CMDLIST_IOCTL_INFO_GET == 0x80084300u, "CMDLIST INFO_GET ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_CMDLIST_IOCTL_FRAME_CREATE == 0x80084301u, "CMDLIST FRAME_CREATE ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_CMDLIST_IOCTL_NODE_CREATE == 0x80104310u, "CMDLIST NODE_CREATE ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_CMDLIST_IOCTL_NODE_DESTROY == 0x40084311u, "CMDLIST NODE_DESTROY ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_CMDLIST_IOCTL_NODE_DUMP == 0x40084312u, "CMDLIST NODE_DUMP ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_CMDLIST_IOCTL_NODE_SYNC == 0x40184313u, "CMDLIST NODE_SYNC ioctl");

DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_wb_present_info) == 0x30u, "wb_present_info 48B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_wb_present_info, stripe_count) == 0x00u, "stripe_count +0x00");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_wb_present_info, node_count) == 0x08u, "node_count +0x08");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_wb_present_info, nodes_ptr) == 0x10u, "nodes_ptr +0x10");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_wb_present_info, perf_level) == 0x18u, "perf_level +0x18");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_wb_present_info, ddr_bandwidth) == 0x20u, "ddr_bw +0x20");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_wb_present_info, is_sec) == 0x28u, "is_sec +0x28");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_WB_IOCTL_PRESENT == 0xc0305701u, "WB PRESENT ioctl");
DIJUN_GCB_STATIC_ASSERT((uint32_t)DIJUN_WB_IOCTL_SET_PERF_LEVEL == 0xc0045703u, "WB SET_PERF_LEVEL ioctl");
DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_header) == 16u, "cmdlist_header 16B");
DIJUN_GCB_STATIC_ASSERT(sizeof(struct dijun_cmdlist_item) == 16u, "cmdlist_item 16B");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_item, cfg_info) == 0u, "cfg_info +0");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_item, data0) == 4u, "data0 +4");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_item, data1) == 8u, "data1 +8");
DIJUN_GCB_STATIC_ASSERT(offsetof(struct dijun_cmdlist_item, data2) == 12u, "data2 +12");

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GCB_UAPI_H */
