/* SPDX-License-Identifier: Apache-2.0 */
/* 4096-byte aligned __cfi_check export required by OHOS musl dynamic loader. */
#include <stdint.h>

__attribute__((visibility("default"), aligned(4096), section(".text.cfi_check")))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
