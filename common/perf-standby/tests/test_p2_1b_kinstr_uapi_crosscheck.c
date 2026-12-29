/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p2_1b_kinstr_uapi_crosscheck.c -- Compile-time and runtime byte-exact ABI
 * cross-check between independent dijun_mali_prfcnt_uapi.h and real kernel UAPI
 * headers from avalon_r49p1-04eac0 (MALI_USE_CSF=1).
 *
 * Compiled with -DMALI_USE_CSF=1 -I <avalon_r49p1-04eac0>/midgard/include
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifndef MALI_USE_CSF
#define MALI_USE_CSF 1
#endif

#include <linux/types.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>

#include <uapi/gpu/arm/midgard/mali_base_common_kernel.h>
#include <uapi/gpu/arm/midgard/mali_kbase_hwcnt_reader.h>
#include <uapi/gpu/arm/midgard/mali_kbase_ioctl.h>

#include "../src/perf/dijun_mali_prfcnt.h"

/* ---- Compile-time _Static_assert checks against real kernel UAPI headers ---- */

/* 1. IOCTL command numbers */
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF == (uint32_t)KBASE_IOCTL_VERSION_CHECK,
               "VERSION_CHECK_CSF ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_VERSION_CHECK_RESERVED == (uint32_t)KBASE_IOCTL_VERSION_CHECK_RESERVED,
               "VERSION_CHECK_RESERVED ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_SET_FLAGS == (uint32_t)KBASE_IOCTL_SET_FLAGS,
               "SET_FLAGS ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO == (uint32_t)KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO,
               "KINSTR_PRFCNT_ENUM_INFO ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP == (uint32_t)KBASE_IOCTL_KINSTR_PRFCNT_SETUP,
               "KINSTR_PRFCNT_SETUP ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD == (uint32_t)KBASE_IOCTL_KINSTR_PRFCNT_CMD,
               "KINSTR_PRFCNT_CMD ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE == (uint32_t)KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE,
               "KINSTR_PRFCNT_GET_SAMPLE ioctl mismatch");
_Static_assert((uint32_t)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE == (uint32_t)KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE,
               "KINSTR_PRFCNT_PUT_SAMPLE ioctl mismatch");

/* 2. Context flag & version constants */
_Static_assert(DIJUN_BASE_UK_VERSION_MAJOR == BASE_UK_VERSION_MAJOR, "UK major mismatch");
_Static_assert(DIJUN_BASE_UK_VERSION_MINOR == BASE_UK_VERSION_MINOR, "UK minor mismatch");
_Static_assert(DIJUN_BASE_CONTEXT_SYSTEM_MONITOR_SUBMIT_DIS == BASE_CONTEXT_SYSTEM_MONITOR_SUBMIT_DISABLED,
               "SYSTEM_MONITOR_SUBMIT_DISABLED flag mismatch");
_Static_assert(DIJUN_PRFCNT_READER_API_VERSION == PRFCNT_READER_API_VERSION, "reader API version mismatch");
_Static_assert(DIJUN_PRFCNT_MAX_REPORTED_DOMAINS == MAX_REPORTED_DOMAINS, "MAX_REPORTED_DOMAINS mismatch");

/* 3. Struct sizes and alignments */
#define ASSERT_LAYOUT(ours, kern) \
    _Static_assert(sizeof(ours) == sizeof(kern), "sizeof mismatch: " #ours " vs " #kern); \
    _Static_assert(_Alignof(ours) == _Alignof(kern), "alignof mismatch: " #ours " vs " #kern)

#define ASSERT_FIELD(ours, kern, fld) \
    _Static_assert(offsetof(ours, fld) == offsetof(kern, fld), \
                   "offsetof mismatch: " #ours "." #fld); \
    _Static_assert(sizeof(((ours *)0)->fld) == sizeof(((kern *)0)->fld), \
                   "field sizeof mismatch: " #ours "." #fld)

ASSERT_LAYOUT(struct dijun_kbase_ioctl_version_check, struct kbase_ioctl_version_check);
ASSERT_FIELD(struct dijun_kbase_ioctl_version_check, struct kbase_ioctl_version_check, major);
ASSERT_FIELD(struct dijun_kbase_ioctl_version_check, struct kbase_ioctl_version_check, minor);

ASSERT_LAYOUT(struct dijun_kbase_ioctl_set_flags, struct kbase_ioctl_set_flags);
ASSERT_FIELD(struct dijun_kbase_ioctl_set_flags, struct kbase_ioctl_set_flags, create_flags);

ASSERT_LAYOUT(struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info, struct kbase_ioctl_kinstr_prfcnt_enum_info);
ASSERT_FIELD(struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info, struct kbase_ioctl_kinstr_prfcnt_enum_info, info_item_size);
ASSERT_FIELD(struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info, struct kbase_ioctl_kinstr_prfcnt_enum_info, info_item_count);
ASSERT_FIELD(struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info, struct kbase_ioctl_kinstr_prfcnt_enum_info, info_list_ptr);

ASSERT_LAYOUT(union dijun_kbase_ioctl_kinstr_prfcnt_setup, union kbase_ioctl_kinstr_prfcnt_setup);
ASSERT_FIELD(union dijun_kbase_ioctl_kinstr_prfcnt_setup, union kbase_ioctl_kinstr_prfcnt_setup, in.request_item_count);
ASSERT_FIELD(union dijun_kbase_ioctl_kinstr_prfcnt_setup, union kbase_ioctl_kinstr_prfcnt_setup, in.request_item_size);
ASSERT_FIELD(union dijun_kbase_ioctl_kinstr_prfcnt_setup, union kbase_ioctl_kinstr_prfcnt_setup, in.requests_ptr);
ASSERT_FIELD(union dijun_kbase_ioctl_kinstr_prfcnt_setup, union kbase_ioctl_kinstr_prfcnt_setup, out.prfcnt_metadata_item_size);
ASSERT_FIELD(union dijun_kbase_ioctl_kinstr_prfcnt_setup, union kbase_ioctl_kinstr_prfcnt_setup, out.prfcnt_mmap_size_bytes);

ASSERT_LAYOUT(struct dijun_prfcnt_item_header, struct prfcnt_item_header);
ASSERT_FIELD(struct dijun_prfcnt_item_header, struct prfcnt_item_header, item_type);
ASSERT_FIELD(struct dijun_prfcnt_item_header, struct prfcnt_item_header, item_version);

ASSERT_LAYOUT(struct dijun_prfcnt_enum_block_counter, struct prfcnt_enum_block_counter);
ASSERT_FIELD(struct dijun_prfcnt_enum_block_counter, struct prfcnt_enum_block_counter, block_type);
ASSERT_FIELD(struct dijun_prfcnt_enum_block_counter, struct prfcnt_enum_block_counter, set);
ASSERT_FIELD(struct dijun_prfcnt_enum_block_counter, struct prfcnt_enum_block_counter, num_instances);
ASSERT_FIELD(struct dijun_prfcnt_enum_block_counter, struct prfcnt_enum_block_counter, num_values);
ASSERT_FIELD(struct dijun_prfcnt_enum_block_counter, struct prfcnt_enum_block_counter, counter_mask);

ASSERT_LAYOUT(struct dijun_prfcnt_enum_request, struct prfcnt_enum_request);
ASSERT_FIELD(struct dijun_prfcnt_enum_request, struct prfcnt_enum_request, request_item_type);
ASSERT_FIELD(struct dijun_prfcnt_enum_request, struct prfcnt_enum_request, versions_mask);

ASSERT_LAYOUT(struct dijun_prfcnt_enum_sample_info, struct prfcnt_enum_sample_info);
ASSERT_FIELD(struct dijun_prfcnt_enum_sample_info, struct prfcnt_enum_sample_info, num_clock_domains);

ASSERT_LAYOUT(struct dijun_prfcnt_enum_item, struct prfcnt_enum_item);
ASSERT_FIELD(struct dijun_prfcnt_enum_item, struct prfcnt_enum_item, hdr);
ASSERT_FIELD(struct dijun_prfcnt_enum_item, struct prfcnt_enum_item, u.block_counter);
ASSERT_FIELD(struct dijun_prfcnt_enum_item, struct prfcnt_enum_item, u.request);
ASSERT_FIELD(struct dijun_prfcnt_enum_item, struct prfcnt_enum_item, u.sample_info);

ASSERT_LAYOUT(struct dijun_prfcnt_request_mode, struct prfcnt_request_mode);
ASSERT_FIELD(struct dijun_prfcnt_request_mode, struct prfcnt_request_mode, mode);
ASSERT_FIELD(struct dijun_prfcnt_request_mode, struct prfcnt_request_mode, mode_config.periodic.period_ns);

ASSERT_LAYOUT(struct dijun_prfcnt_request_enable, struct prfcnt_request_enable);
ASSERT_FIELD(struct dijun_prfcnt_request_enable, struct prfcnt_request_enable, block_type);
ASSERT_FIELD(struct dijun_prfcnt_request_enable, struct prfcnt_request_enable, set);
ASSERT_FIELD(struct dijun_prfcnt_request_enable, struct prfcnt_request_enable, enable_mask);

ASSERT_LAYOUT(struct dijun_prfcnt_request_scope, struct prfcnt_request_scope);
ASSERT_FIELD(struct dijun_prfcnt_request_scope, struct prfcnt_request_scope, scope);

ASSERT_LAYOUT(struct dijun_prfcnt_request_item, struct prfcnt_request_item);
ASSERT_FIELD(struct dijun_prfcnt_request_item, struct prfcnt_request_item, hdr);
ASSERT_FIELD(struct dijun_prfcnt_request_item, struct prfcnt_request_item, u.req_mode);
ASSERT_FIELD(struct dijun_prfcnt_request_item, struct prfcnt_request_item, u.req_enable);
ASSERT_FIELD(struct dijun_prfcnt_request_item, struct prfcnt_request_item, u.req_scope);

ASSERT_LAYOUT(struct dijun_prfcnt_sample_metadata, struct prfcnt_sample_metadata);
ASSERT_FIELD(struct dijun_prfcnt_sample_metadata, struct prfcnt_sample_metadata, timestamp_start);
ASSERT_FIELD(struct dijun_prfcnt_sample_metadata, struct prfcnt_sample_metadata, timestamp_end);
ASSERT_FIELD(struct dijun_prfcnt_sample_metadata, struct prfcnt_sample_metadata, seq);
ASSERT_FIELD(struct dijun_prfcnt_sample_metadata, struct prfcnt_sample_metadata, user_data);
ASSERT_FIELD(struct dijun_prfcnt_sample_metadata, struct prfcnt_sample_metadata, flags);

ASSERT_LAYOUT(struct dijun_prfcnt_clock_metadata, struct prfcnt_clock_metadata);
ASSERT_FIELD(struct dijun_prfcnt_clock_metadata, struct prfcnt_clock_metadata, num_domains);
ASSERT_FIELD(struct dijun_prfcnt_clock_metadata, struct prfcnt_clock_metadata, cycles);

ASSERT_LAYOUT(struct dijun_prfcnt_block_metadata, struct prfcnt_block_metadata);
ASSERT_FIELD(struct dijun_prfcnt_block_metadata, struct prfcnt_block_metadata, block_type);
ASSERT_FIELD(struct dijun_prfcnt_block_metadata, struct prfcnt_block_metadata, block_idx);
ASSERT_FIELD(struct dijun_prfcnt_block_metadata, struct prfcnt_block_metadata, set);
ASSERT_FIELD(struct dijun_prfcnt_block_metadata, struct prfcnt_block_metadata, block_state);
ASSERT_FIELD(struct dijun_prfcnt_block_metadata, struct prfcnt_block_metadata, values_offset);

ASSERT_LAYOUT(struct dijun_prfcnt_metadata, struct prfcnt_metadata);
ASSERT_FIELD(struct dijun_prfcnt_metadata, struct prfcnt_metadata, hdr);
ASSERT_FIELD(struct dijun_prfcnt_metadata, struct prfcnt_metadata, u.sample_md);
ASSERT_FIELD(struct dijun_prfcnt_metadata, struct prfcnt_metadata, u.clock_md);
ASSERT_FIELD(struct dijun_prfcnt_metadata, struct prfcnt_metadata, u.block_md);

ASSERT_LAYOUT(struct dijun_prfcnt_control_cmd, struct prfcnt_control_cmd);
ASSERT_FIELD(struct dijun_prfcnt_control_cmd, struct prfcnt_control_cmd, cmd);
ASSERT_FIELD(struct dijun_prfcnt_control_cmd, struct prfcnt_control_cmd, user_data);

ASSERT_LAYOUT(struct dijun_prfcnt_sample_access, struct prfcnt_sample_access);
ASSERT_FIELD(struct dijun_prfcnt_sample_access, struct prfcnt_sample_access, sequence);
ASSERT_FIELD(struct dijun_prfcnt_sample_access, struct prfcnt_sample_access, sample_offset_bytes);

/* 4. List discriminators, enums, and bitflags */
_Static_assert(DIJUN_FLEX_LIST_TYPE_NONE == FLEX_LIST_TYPE_NONE, "FLEX_LIST_TYPE_NONE");
_Static_assert(DIJUN_PRFCNT_ENUM_TYPE_BLOCK == PRFCNT_ENUM_TYPE_BLOCK, "ENUM_TYPE_BLOCK");
_Static_assert(DIJUN_PRFCNT_ENUM_TYPE_REQUEST == PRFCNT_ENUM_TYPE_REQUEST, "ENUM_TYPE_REQUEST");
_Static_assert(DIJUN_PRFCNT_ENUM_TYPE_SAMPLE_INFO == PRFCNT_ENUM_TYPE_SAMPLE_INFO, "ENUM_TYPE_SAMPLE_INFO");
_Static_assert(DIJUN_PRFCNT_REQUEST_TYPE_MODE == PRFCNT_REQUEST_TYPE_MODE, "REQUEST_TYPE_MODE");
_Static_assert(DIJUN_PRFCNT_REQUEST_TYPE_ENABLE == PRFCNT_REQUEST_TYPE_ENABLE, "REQUEST_TYPE_ENABLE");
_Static_assert(DIJUN_PRFCNT_REQUEST_TYPE_SCOPE == PRFCNT_REQUEST_TYPE_SCOPE, "REQUEST_TYPE_SCOPE");
_Static_assert(DIJUN_PRFCNT_SAMPLE_META_TYPE_SAMPLE == PRFCNT_SAMPLE_META_TYPE_SAMPLE, "META_TYPE_SAMPLE");
_Static_assert(DIJUN_PRFCNT_SAMPLE_META_TYPE_CLOCK == PRFCNT_SAMPLE_META_TYPE_CLOCK, "META_TYPE_CLOCK");
_Static_assert(DIJUN_PRFCNT_SAMPLE_META_TYPE_BLOCK == PRFCNT_SAMPLE_META_TYPE_BLOCK, "META_TYPE_BLOCK");

_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_FE == (int)PRFCNT_BLOCK_TYPE_FE, "BLOCK_TYPE_FE");
_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_TILER == (int)PRFCNT_BLOCK_TYPE_TILER, "BLOCK_TYPE_TILER");
_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_MEMORY == (int)PRFCNT_BLOCK_TYPE_MEMORY, "BLOCK_TYPE_MEMORY");
_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE == (int)PRFCNT_BLOCK_TYPE_SHADER_CORE, "BLOCK_TYPE_SC");
_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_FW == (int)PRFCNT_BLOCK_TYPE_FW, "BLOCK_TYPE_FW");
_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_CSG == (int)PRFCNT_BLOCK_TYPE_CSG, "BLOCK_TYPE_CSG");
_Static_assert((int)DIJUN_PRFCNT_BLOCK_TYPE_RESERVED == (int)PRFCNT_BLOCK_TYPE_RESERVED, "BLOCK_TYPE_RESERVED");

_Static_assert((int)DIJUN_PRFCNT_SET_PRIMARY == (int)PRFCNT_SET_PRIMARY, "SET_PRIMARY");
_Static_assert((int)DIJUN_PRFCNT_SET_SECONDARY == (int)PRFCNT_SET_SECONDARY, "SET_SECONDARY");
_Static_assert((int)DIJUN_PRFCNT_SET_TERTIARY == (int)PRFCNT_SET_TERTIARY, "SET_TERTIARY");
_Static_assert((int)DIJUN_PRFCNT_SET_RESERVED == (int)PRFCNT_SET_RESERVED, "SET_RESERVED");

_Static_assert((int)DIJUN_PRFCNT_MODE_MANUAL == (int)PRFCNT_MODE_MANUAL, "MODE_MANUAL");
_Static_assert((int)DIJUN_PRFCNT_MODE_PERIODIC == (int)PRFCNT_MODE_PERIODIC, "MODE_PERIODIC");
_Static_assert((int)DIJUN_PRFCNT_MODE_RESERVED == (int)PRFCNT_MODE_RESERVED, "MODE_RESERVED");

_Static_assert((int)DIJUN_PRFCNT_SCOPE_GLOBAL == (int)PRFCNT_SCOPE_GLOBAL, "SCOPE_GLOBAL");
_Static_assert((int)DIJUN_PRFCNT_SCOPE_RESERVED == (int)PRFCNT_SCOPE_RESERVED, "SCOPE_RESERVED");

_Static_assert((int)DIJUN_PRFCNT_CONTROL_CMD_START == (int)PRFCNT_CONTROL_CMD_START, "CMD_START");
_Static_assert((int)DIJUN_PRFCNT_CONTROL_CMD_STOP == (int)PRFCNT_CONTROL_CMD_STOP, "CMD_STOP");
_Static_assert((int)DIJUN_PRFCNT_CONTROL_CMD_SAMPLE_SYNC == (int)PRFCNT_CONTROL_CMD_SAMPLE_SYNC, "CMD_SAMPLE_SYNC");
_Static_assert((int)DIJUN_PRFCNT_CONTROL_CMD_DISCARD == (int)PRFCNT_CONTROL_CMD_DISCARD, "CMD_DISCARD");

_Static_assert(DIJUN_PRFCNT_SAMPLE_FLAG_OVERFLOW == SAMPLE_FLAG_OVERFLOW, "SAMPLE_FLAG_OVERFLOW");
_Static_assert(DIJUN_PRFCNT_SAMPLE_FLAG_ERROR == SAMPLE_FLAG_ERROR, "SAMPLE_FLAG_ERROR");
_Static_assert(DIJUN_PRFCNT_BLOCK_STATE_ON == BLOCK_STATE_ON, "BLOCK_STATE_ON");
_Static_assert(DIJUN_PRFCNT_BLOCK_STATE_OFF == BLOCK_STATE_OFF, "BLOCK_STATE_OFF");
_Static_assert(DIJUN_PRFCNT_BLOCK_STATE_AVAILABLE == BLOCK_STATE_AVAILABLE, "BLOCK_STATE_AVAILABLE");
_Static_assert(DIJUN_PRFCNT_BLOCK_STATE_UNAVAILABLE == BLOCK_STATE_UNAVAILABLE, "BLOCK_STATE_UNAVAILABLE");
_Static_assert(DIJUN_PRFCNT_BLOCK_STATE_NORMAL == BLOCK_STATE_NORMAL, "BLOCK_STATE_NORMAL");
_Static_assert(DIJUN_PRFCNT_BLOCK_STATE_PROTECTED == BLOCK_STATE_PROTECTED, "BLOCK_STATE_PROTECTED");

int main(void)
{
    printf("PASS: test_p2_1b_kinstr_uapi_crosscheck "
           "(csf_ver=0x%08x resv_ver=0x%08x set_flags=0x%08x enum=0x%08x setup=0x%08x "
           "cmd=0x%08x get=0x%08x put=0x%08x enum_sz=%zu req_sz=%zu meta_sz=%zu)\n",
           (unsigned)DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF,
           (unsigned)DIJUN_KBASE_IOCTL_VERSION_CHECK_RESERVED,
           (unsigned)DIJUN_KBASE_IOCTL_SET_FLAGS,
           (unsigned)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO,
           (unsigned)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP,
           (unsigned)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD,
           (unsigned)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE,
           (unsigned)DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE,
           sizeof(struct dijun_prfcnt_enum_item),
           sizeof(struct dijun_prfcnt_request_item),
           sizeof(struct dijun_prfcnt_metadata));
    return 0;
}
