/* SPDX-License-Identifier: Apache-2.0
 * Platform OHOS libc++.so uses inline ABI namespace std::__h (vs SDK __n1 / NDK __1).
 * Pre-defining _LIBCPP___CONFIG_SITE aligns libc++ headers cleanly with platform libc++.so.
 */
#ifndef _LIBCPP___CONFIG_SITE
#define _LIBCPP___CONFIG_SITE
#define _LIBCPP_ABI_VERSION 1
#define _LIBCPP_ABI_NAMESPACE __h
#define _LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS
#define _LIBCPP_ENABLE_ASSERTIONS_DEFAULT 0
#endif
