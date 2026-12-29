/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mali_prfcnt_uapi.h -- Independent userspace UAPI mirror for ARM Mali
 * CSF/Valhall 5th-Gen (Immortalis-G925 v13, 0x0D080300) KINSTR_PRFCNT interface.
 *
 * Byte-exact contract verified against XRING O1 avalon_r49p1-04eac0 headers:
 *   - midgard/include/uapi/gpu/arm/midgard/mali_kbase_ioctl.h
 *   - midgard/include/uapi/gpu/arm/midgard/csf/mali_kbase_csf_ioctl.h
 *   - midgard/include/uapi/gpu/arm/midgard/mali_kbase_hwcnt_reader.h
 *   - midgard/include/uapi/gpu/arm/midgard/mali_base_common_kernel.h
 *   - mali_kbase_kinstr_prfcnt.c
 *
 * Note on VERSION_CHECK ioctl numbers (MALI_USE_CSF=1, UK 1.30):
 *   - 0xc0048034 (_IOWR(0x80, 52, ...)): KBASE_IOCTL_VERSION_CHECK (CSF handshake)
 *   - 0xc0048000 (_IOWR(0x80,  0, ...)): KBASE_IOCTL_VERSION_CHECK_RESERVED (JM legacy; -EPERM on CSF)
 *
 * Note on PRFCNT_ENUM_TYPE_BLOCK vs FLEX_LIST_TYPE_NONE:
 *   PRFCNT_LIST_TYPE_ENUM == 0, so PRFCNT_ENUM_TYPE_BLOCK == FLEX_LIST_TYPE(0, 0) == 0 ==
 *   FLEX_LIST_TYPE_NONE. Enumerated lists MUST use info_item_count and inspect the final
 *   sentinel element (item_type == 0, item_version == 0, zero payload), never stop early on
 *   item_type == 0!
 */
#ifndef DIJUN_MALI_PRFCNT_UAPI_H
#define DIJUN_MALI_PRFCNT_UAPI_H

#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_KBASE_IOCTL_TYPE                       0x80U
#define DIJUN_KBASE_KINSTR_PRFCNT_READER             0xBFU

#define DIJUN_BASE_UK_VERSION_MAJOR                  1U
#define DIJUN_BASE_UK_VERSION_MINOR                  30U
#define DIJUN_BASE_CONTEXT_SYSTEM_MONITOR_SUBMIT_DIS (1U << 1)

#define DIJUN_PRFCNT_READER_API_VERSION              0U
#define DIJUN_PRFCNT_MAX_REPORTED_DOMAINS            4U

/* List type discriminators (upper 4 bits of item_type) */
enum dijun_prfcnt_list_type {
    DIJUN_PRFCNT_LIST_TYPE_ENUM        = 0,
    DIJUN_PRFCNT_LIST_TYPE_REQUEST     = 1,
    DIJUN_PRFCNT_LIST_TYPE_SAMPLE_META = 2,
};

#define DIJUN_FLEX_LIST_TYPE(type, subtype) \
    ((uint16_t)((((uint32_t)(type) & 0xFU) << 12) | ((uint32_t)(subtype) & 0xFFFU)))

#define DIJUN_FLEX_LIST_TYPE_NONE          DIJUN_FLEX_LIST_TYPE(0, 0)

#define DIJUN_PRFCNT_ENUM_TYPE_BLOCK       DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_ENUM, 0)
#define DIJUN_PRFCNT_ENUM_TYPE_REQUEST     DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_ENUM, 1)
#define DIJUN_PRFCNT_ENUM_TYPE_SAMPLE_INFO DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_ENUM, 2)

#define DIJUN_PRFCNT_REQUEST_TYPE_MODE     DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_REQUEST, 0)
#define DIJUN_PRFCNT_REQUEST_TYPE_ENABLE   DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_REQUEST, 1)
#define DIJUN_PRFCNT_REQUEST_TYPE_SCOPE    DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_REQUEST, 2)

#define DIJUN_PRFCNT_SAMPLE_META_TYPE_SAMPLE DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_SAMPLE_META, 0)
#define DIJUN_PRFCNT_SAMPLE_META_TYPE_CLOCK  DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_SAMPLE_META, 1)
#define DIJUN_PRFCNT_SAMPLE_META_TYPE_BLOCK  DIJUN_FLEX_LIST_TYPE(DIJUN_PRFCNT_LIST_TYPE_SAMPLE_META, 2)

enum dijun_prfcnt_block_type {
    DIJUN_PRFCNT_BLOCK_TYPE_FE          = 0,
    DIJUN_PRFCNT_BLOCK_TYPE_TILER       = 1,
    DIJUN_PRFCNT_BLOCK_TYPE_MEMORY      = 2,
    DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE = 3,
    DIJUN_PRFCNT_BLOCK_TYPE_FW          = 4,
    DIJUN_PRFCNT_BLOCK_TYPE_CSG         = 5,
    DIJUN_PRFCNT_BLOCK_TYPE_RESERVED    = 255,
};

enum dijun_prfcnt_set {
    DIJUN_PRFCNT_SET_PRIMARY   = 0,
    DIJUN_PRFCNT_SET_SECONDARY = 1,
    DIJUN_PRFCNT_SET_TERTIARY  = 2,
    DIJUN_PRFCNT_SET_RESERVED  = 255,
};

enum dijun_prfcnt_mode {
    DIJUN_PRFCNT_MODE_MANUAL   = 0,
    DIJUN_PRFCNT_MODE_PERIODIC = 1,
    DIJUN_PRFCNT_MODE_RESERVED = 255,
};

enum dijun_prfcnt_scope {
    DIJUN_PRFCNT_SCOPE_GLOBAL   = 0,
    DIJUN_PRFCNT_SCOPE_RESERVED = 255,
};

enum dijun_prfcnt_request_type {
    DIJUN_PRFCNT_REQUEST_MODE   = 0,
    DIJUN_PRFCNT_REQUEST_ENABLE = 1,
    DIJUN_PRFCNT_REQUEST_SCOPE  = 2,
};

enum dijun_prfcnt_control_cmd_code {
    DIJUN_PRFCNT_CONTROL_CMD_START       = 1,
    DIJUN_PRFCNT_CONTROL_CMD_STOP        = 2,
    DIJUN_PRFCNT_CONTROL_CMD_SAMPLE_SYNC = 3,
    DIJUN_PRFCNT_CONTROL_CMD_RESERVED    = 4,
    DIJUN_PRFCNT_CONTROL_CMD_DISCARD     = 5,
};

#define DIJUN_PRFCNT_SAMPLE_FLAG_OVERFLOW  (1U << 0)
#define DIJUN_PRFCNT_SAMPLE_FLAG_ERROR     (1U << 30)

#define DIJUN_PRFCNT_BLOCK_STATE_UNKNOWN     0U
#define DIJUN_PRFCNT_BLOCK_STATE_ON          (1U << 0)
#define DIJUN_PRFCNT_BLOCK_STATE_OFF         (1U << 1)
#define DIJUN_PRFCNT_BLOCK_STATE_AVAILABLE   (1U << 2)
#define DIJUN_PRFCNT_BLOCK_STATE_UNAVAILABLE (1U << 3)
#define DIJUN_PRFCNT_BLOCK_STATE_NORMAL      (1U << 4)
#define DIJUN_PRFCNT_BLOCK_STATE_PROTECTED   (1U << 5)

struct dijun_kbase_ioctl_version_check {
    uint16_t major;
    uint16_t minor;
};

struct dijun_kbase_ioctl_set_flags {
    uint32_t create_flags;
};

struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info {
    uint32_t info_item_size;
    uint32_t info_item_count;
    uint64_t info_list_ptr;
};

union dijun_kbase_ioctl_kinstr_prfcnt_setup {
    struct {
        uint32_t request_item_count;
        uint32_t request_item_size;
        uint64_t requests_ptr;
    } in;
    struct {
        uint32_t prfcnt_metadata_item_size;
        uint32_t prfcnt_mmap_size_bytes;
    } out;
};

struct dijun_prfcnt_item_header {
    uint16_t item_type;
    uint16_t item_version;
};

struct dijun_prfcnt_enum_block_counter {
    uint8_t  block_type;
    uint8_t  set;
    uint8_t  pad[2];
    uint16_t num_instances;
    uint16_t num_values;
    uint64_t counter_mask[2];
};

struct dijun_prfcnt_enum_request {
    uint16_t request_item_type;
    uint16_t pad;
    uint32_t versions_mask;
};

struct dijun_prfcnt_enum_sample_info {
    uint32_t num_clock_domains;
    uint32_t pad;
};

struct dijun_prfcnt_enum_item {
    struct dijun_prfcnt_item_header hdr;
    uint8_t padding[4];
    union {
        struct dijun_prfcnt_enum_block_counter block_counter;
        struct dijun_prfcnt_enum_request request;
        struct dijun_prfcnt_enum_sample_info sample_info;
    } u;
};

struct dijun_prfcnt_request_mode {
    uint8_t mode;
    uint8_t pad[7];
    union {
        struct {
            uint64_t period_ns;
        } periodic;
    } mode_config;
};

struct dijun_prfcnt_request_enable {
    uint8_t  block_type;
    uint8_t  set;
    uint8_t  pad[6];
    uint64_t enable_mask[2];
};

struct dijun_prfcnt_request_scope {
    uint8_t scope;
    uint8_t pad[7];
};

struct dijun_prfcnt_request_item {
    struct dijun_prfcnt_item_header hdr;
    uint8_t padding[4];
    union {
        struct dijun_prfcnt_request_mode req_mode;
        struct dijun_prfcnt_request_enable req_enable;
        struct dijun_prfcnt_request_scope req_scope;
    } u;
};

struct dijun_prfcnt_sample_metadata {
    uint64_t timestamp_start;
    uint64_t timestamp_end;
    uint64_t seq;
    uint64_t user_data;
    uint32_t flags;
    uint32_t pad;
};

struct dijun_prfcnt_clock_metadata {
    uint32_t num_domains;
    uint32_t pad;
    uint64_t cycles[DIJUN_PRFCNT_MAX_REPORTED_DOMAINS];
};

struct dijun_prfcnt_block_metadata {
    uint8_t  block_type;
    uint8_t  block_idx;
    uint8_t  set;
    uint8_t  pad_u8;
    uint32_t block_state;
    uint32_t values_offset;
    uint32_t pad_u32;
};

struct dijun_prfcnt_metadata {
    struct dijun_prfcnt_item_header hdr;
    uint8_t padding[4];
    union {
        struct dijun_prfcnt_sample_metadata sample_md;
        struct dijun_prfcnt_clock_metadata clock_md;
        struct dijun_prfcnt_block_metadata block_md;
    } u;
};

struct dijun_prfcnt_control_cmd {
    uint16_t cmd;
    uint16_t pad[3];
    uint64_t user_data;
};

struct dijun_prfcnt_sample_access {
    uint64_t sequence;
    uint64_t sample_offset_bytes;
};

/* /dev/mali0 ioctls */
#define DIJUN_KBASE_IOCTL_VERSION_CHECK_RESERVED \
    _IOWR(DIJUN_KBASE_IOCTL_TYPE, 0, struct dijun_kbase_ioctl_version_check)
#define DIJUN_KBASE_IOCTL_SET_FLAGS \
    _IOW(DIJUN_KBASE_IOCTL_TYPE, 1, struct dijun_kbase_ioctl_set_flags)
#define DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF \
    _IOWR(DIJUN_KBASE_IOCTL_TYPE, 52, struct dijun_kbase_ioctl_version_check)
#define DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO \
    _IOWR(DIJUN_KBASE_IOCTL_TYPE, 56, struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info)
#define DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP \
    _IOWR(DIJUN_KBASE_IOCTL_TYPE, 57, union dijun_kbase_ioctl_kinstr_prfcnt_setup)

/* Reader anon_inode fd ioctls */
#define DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD \
    _IOW(DIJUN_KBASE_KINSTR_PRFCNT_READER, 0x00, struct dijun_prfcnt_control_cmd)
#define DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE \
    _IOR(DIJUN_KBASE_KINSTR_PRFCNT_READER, 0x01, struct dijun_prfcnt_sample_access)
#define DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE \
    _IOW(DIJUN_KBASE_KINSTR_PRFCNT_READER, 0x10, struct dijun_prfcnt_sample_access)

/* Compile-time ABI locks */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_kbase_ioctl_version_check) == 4U, "version_check size");
_Static_assert(sizeof(struct dijun_kbase_ioctl_set_flags) == 4U, "set_flags size");
_Static_assert(sizeof(struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info) == 16U, "enum_info size");
_Static_assert(sizeof(union dijun_kbase_ioctl_kinstr_prfcnt_setup) == 16U, "setup union size");
_Static_assert(sizeof(struct dijun_prfcnt_item_header) == 4U, "item_header size");
_Static_assert(sizeof(struct dijun_prfcnt_enum_block_counter) == 24U, "enum_block_counter size");
_Static_assert(sizeof(struct dijun_prfcnt_enum_request) == 8U, "enum_request size");
_Static_assert(sizeof(struct dijun_prfcnt_enum_sample_info) == 8U, "enum_sample_info size");
_Static_assert(sizeof(struct dijun_prfcnt_enum_item) == 32U, "enum_item size");
_Static_assert(offsetof(struct dijun_prfcnt_enum_item, u) == 8U, "enum_item u offset");
_Static_assert(sizeof(struct dijun_prfcnt_request_mode) == 16U, "request_mode size");
_Static_assert(sizeof(struct dijun_prfcnt_request_enable) == 24U, "request_enable size");
_Static_assert(sizeof(struct dijun_prfcnt_request_scope) == 8U, "request_scope size");
_Static_assert(sizeof(struct dijun_prfcnt_request_item) == 32U, "request_item size");
_Static_assert(offsetof(struct dijun_prfcnt_request_item, u) == 8U, "request_item u offset");
_Static_assert(sizeof(struct dijun_prfcnt_sample_metadata) == 40U, "sample_metadata size");
_Static_assert(sizeof(struct dijun_prfcnt_clock_metadata) == 40U, "clock_metadata size");
_Static_assert(sizeof(struct dijun_prfcnt_block_metadata) == 16U, "block_metadata size");
_Static_assert(sizeof(struct dijun_prfcnt_metadata) == 48U, "prfcnt_metadata size");
_Static_assert(offsetof(struct dijun_prfcnt_metadata, u) == 8U, "prfcnt_metadata u offset");
_Static_assert(sizeof(struct dijun_prfcnt_control_cmd) == 16U, "control_cmd size");
_Static_assert(sizeof(struct dijun_prfcnt_sample_access) == 16U, "sample_access size");

_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_VERSION_CHECK_RESERVED == 0xC0048000U, "VERSION_CHECK_RESERVED ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_SET_FLAGS == 0x40048001U, "SET_FLAGS ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF == 0xC0048034U, "VERSION_CHECK_CSF ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO == 0xC0108038U, "ENUM_INFO ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP == 0xC0108039U, "SETUP ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD == 0x4010BF00U, "PRFCNT_CMD ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE == 0x8010BF01U, "GET_SAMPLE ioctl");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE == 0x4010BF10U, "PUT_SAMPLE ioctl");
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MALI_PRFCNT_UAPI_H */
