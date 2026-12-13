/* SPDX-License-Identifier: Apache-2.0 */
#ifndef COMPAT_OHOS_MUSL_FDSAN_H
#define COMPAT_OHOS_MUSL_FDSAN_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void fdsan_exchange_owner_tag(int fd, uint64_t expected_tag, uint64_t new_tag);
int fdsan_close_with_tag(int fd, uint64_t tag);

#ifdef __cplusplus
}
#endif

#endif // COMPAT_OHOS_MUSL_FDSAN_H
