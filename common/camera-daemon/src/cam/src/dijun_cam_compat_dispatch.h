// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dijun_cam_compat {

constexpr uint32_t kCameraHostV17CmdGetAccessoryInfo = 32u;
constexpr int32_t kHdfSuccess = 0;
constexpr int32_t kHdfFailure = -1;
constexpr int32_t kHdfErrInvalidParam = -3;

constexpr char16_t kCameraHostV17InterfaceToken[] = u"ohos.hdi.camera.v1_7.ICameraHost";
constexpr size_t kCameraHostV17TokenLen =
    (sizeof(kCameraHostV17InterfaceToken) / sizeof(kCameraHostV17InterfaceToken[0])) - 1u;

static_assert(kCameraHostV17TokenLen == 32u, "V1_7 ICameraHost interface token must be 32 UTF-16 units");

using OnRemoteRequestFn = int32_t (*)(void *self, uint32_t code, void *data, void *reply, void *option);
using LookupNextSymFn = uintptr_t (*)(void *ctx);

struct ParcelOps {
    bool (*read_token)(void *data, char16_t *buf, size_t cap, size_t *out_len);
    bool (*read_bool)(void *data, bool *out_val);
    bool (*write_u32)(void *reply, uint32_t val);
};

/* Lock-free monotonic rate limiter. Clamps now_ns==0 to 1 so *last_ns==0 strictly means
 * "never emitted". Concurrent out-of-order timestamps (ts < prev) are suppressed without
 * rolling *last_ns backwards. */
static inline bool RateLimitAllow(uint64_t *last_ns, uint64_t now_ns, uint64_t interval_ns)
{
    if (last_ns == nullptr) {
        return false;
    }
    const uint64_t ts = (now_ns == 0ULL) ? 1ULL : now_ns;
    uint64_t prev = __atomic_load_n(last_ns, __ATOMIC_RELAXED);
    for (;;) {
        if (prev != 0ULL) {
            if (ts < prev) {
                return false;
            }
            if (interval_ns != 0ULL && (ts - prev) < interval_ns) {
                return false;
            }
        }
        if (__atomic_compare_exchange_n(last_ns, &prev, ts, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            return true;
        }
    }
}

/* Lock-free one-shot resolver for RTLD_NEXT target.
 * Cache encoding: 0 = unresolved, 1 = unavailable sentinel (odd, never an AArch64 code addr),
 * otherwise resolved address. Blocks self-recursion (resolved == self_addr). */
static inline uintptr_t ResolveNextSymPtr(
    uintptr_t *cache, uintptr_t self_addr, LookupNextSymFn lookup_fn, void *lookup_ctx)
{
    if (cache == nullptr) {
        return 0u;
    }
    uintptr_t cur = __atomic_load_n(cache, __ATOMIC_ACQUIRE);
    if (cur == 0u) {
        uintptr_t resolved = (lookup_fn != nullptr) ? lookup_fn(lookup_ctx) : 0u;
        if (resolved == 0u || resolved == 1u || resolved == self_addr) {
            resolved = 1u;
        }
        __atomic_store_n(cache, resolved, __ATOMIC_RELEASE);
        cur = resolved;
    }
    return (cur == 1u) ? 0u : cur;
}

static inline bool TokenEqualsV17(const char16_t *buf, size_t len)
{
    if (buf == nullptr || len != kCameraHostV17TokenLen) {
        return false;
    }
    for (size_t i = 0u; i < kCameraHostV17TokenLen; ++i) {
        if (buf[i] != kCameraHostV17InterfaceToken[i]) {
            return false;
        }
    }
    return true;
}

/* Compatibility dispatcher for .130 V1_7::CameraHostProxy::GetAccessoryInfo_ (cmd 32)
 * against .115 libcamera_stub_1.7.z.so (which only handles cmd 0..31).
 * Verified wire format (libcamera_proxy_1.7.z.so @ 0x2c44c..0x2c844):
 *   req:   WriteInterfaceToken(u"ohos.hdi.camera.v1_7.ICameraHost"), WriteBool(flag)
 *   reply: WriteUint32(0) + return HDF_SUCCESS (0); error returns HDF_ERR_INVALID_PARAM (-3). */
static inline int32_t DispatchCameraHostV17OnRemoteRequest(
    void *self,
    uint32_t code,
    void *data,
    void *reply,
    void *option,
    const ParcelOps *ops,
    OnRemoteRequestFn self_fn,
    OnRemoteRequestFn next_fn,
    bool *out_missing_next)
{
    if (out_missing_next != nullptr) {
        *out_missing_next = false;
    }
    if (code != kCameraHostV17CmdGetAccessoryInfo) {
        if (next_fn == nullptr || next_fn == self_fn) {
            if (out_missing_next != nullptr) {
                *out_missing_next = true;
            }
            return kHdfFailure;
        }
        return next_fn(self, code, data, reply, option);
    }
    if (self == nullptr || data == nullptr || reply == nullptr || ops == nullptr ||
        ops->read_token == nullptr || ops->read_bool == nullptr || ops->write_u32 == nullptr) {
        return kHdfErrInvalidParam;
    }
    char16_t tok_buf[kCameraHostV17TokenLen + 1u]{};
    size_t tok_len = 0u;
    if (!ops->read_token(data, tok_buf, kCameraHostV17TokenLen, &tok_len) ||
        !TokenEqualsV17(tok_buf, tok_len)) {
        return kHdfErrInvalidParam;
    }
    bool unused_flag = false;
    if (!ops->read_bool(data, &unused_flag)) {
        return kHdfErrInvalidParam;
    }
    if (!ops->write_u32(reply, 0u)) {
        return kHdfErrInvalidParam;
    }
    return kHdfSuccess;
}

} // namespace dijun_cam_compat
