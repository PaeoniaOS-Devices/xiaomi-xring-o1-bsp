/* SPDX-License-Identifier: Apache-2.0 */
#include "os4_aidl_hal_backend.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__) || defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif

namespace {

/* ==================== Linux 6.18 64-bit Binder UAPI ==================== */

struct AidlBinderWriteRead {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};
static_assert(sizeof(AidlBinderWriteRead) == 48u, "binder_write_read size");

struct AidlBinderVersion {
    int32_t protocol_version;
};

struct AidlBinderTxnData {
    union {
        uint32_t handle;
        uint64_t ptr;
    } target;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t  sender_pid;
    uint32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    union {
        struct {
            uint64_t buffer;
            uint64_t offsets;
        } ptr;
        uint8_t buf[8];
    } data;
};
static_assert(sizeof(AidlBinderTxnData) == 64u, "binder_transaction_data size");

struct AidlBinderTxnDataSecctx {
    AidlBinderTxnData txn;
    uint64_t secctx;
};
static_assert(sizeof(AidlBinderTxnDataSecctx) == 72u, "binder_txn_secctx size");

struct AidlFlatBinderObject {
    uint32_t hdr_type;
    uint32_t flags;
    uint64_t binder_or_handle;
    uint64_t cookie;
};
static_assert(sizeof(AidlFlatBinderObject) == 24u, "flat_binder_object size");

struct AidlBinderPtrCookie {
    uint64_t ptr;
    uint64_t cookie;
};

struct AidlBinderHandleCookie {
    uint32_t handle;
    uint64_t cookie;
} __attribute__((packed));
static_assert(sizeof(AidlBinderHandleCookie) == 12u, "binder_handle_cookie size");

struct AidlBinderPriPtrCookie {
    int32_t  priority;
    uint32_t pad;
    uint64_t ptr;
    uint64_t cookie;
};

struct AidlBinderFrozenInfo {
    uint64_t cookie;
    uint32_t is_frozen;
    uint32_t reserved;
};

constexpr unsigned long kIoctlBinderWriteRead     = _IOWR('b', 1, AidlBinderWriteRead);
constexpr unsigned long kIoctlBinderSetMaxThreads = _IOW('b', 5, uint32_t);
constexpr unsigned long kIoctlBinderVersion       = _IOWR('b', 9, AidlBinderVersion);
constexpr int32_t       kBinderProtoV8            = 8;
constexpr size_t        kBinderMmapBytes          = (1024u * 1024u) - (2u * 4096u);

constexpr uint32_t kBcTransaction    = static_cast<uint32_t>(_IOW('c', 0, AidlBinderTxnData));
constexpr uint32_t kBcReply          = static_cast<uint32_t>(_IOW('c', 1, AidlBinderTxnData));
constexpr uint32_t kBcAcquireResult  = static_cast<uint32_t>(_IOW('c', 2, int32_t));
constexpr uint32_t kBcFreeBuffer     = static_cast<uint32_t>(_IOW('c', 3, uint64_t));
constexpr uint32_t kBcIncrefs        = static_cast<uint32_t>(_IOW('c', 4, uint32_t));
constexpr uint32_t kBcAcquire        = static_cast<uint32_t>(_IOW('c', 5, uint32_t));
constexpr uint32_t kBcRelease        = static_cast<uint32_t>(_IOW('c', 6, uint32_t));
constexpr uint32_t kBcDecrefs        = static_cast<uint32_t>(_IOW('c', 7, uint32_t));
constexpr uint32_t kBcIncrefsDone    = static_cast<uint32_t>(_IOW('c', 8, AidlBinderPtrCookie));
constexpr uint32_t kBcAcquireDone    = static_cast<uint32_t>(_IOW('c', 9, AidlBinderPtrCookie));
constexpr uint32_t kBcEnterLooper    = static_cast<uint32_t>(_IO('c', 12));
constexpr uint32_t kBcExitLooper     = static_cast<uint32_t>(_IO('c', 13));
static_assert(kBcExitLooper == DIJUN_AIDL_BC_EXIT_LOOPER && kBcExitLooper == 0x630du,
              "BC_EXIT_LOOPER must be _IO('c', 13) == 0x630d");
constexpr uint32_t kBcRequestDeathNotification = static_cast<uint32_t>(_IOW('c', 14, AidlBinderHandleCookie));
constexpr uint32_t kBcClearDeathNotification   = static_cast<uint32_t>(_IOW('c', 15, AidlBinderHandleCookie));
static_assert(kBcRequestDeathNotification == 0x400c630eu, "BC_REQUEST_DEATH_NOTIFICATION exact ABI");
static_assert(kBcClearDeathNotification == 0x400c630fu, "BC_CLEAR_DEATH_NOTIFICATION exact ABI");
constexpr uint32_t kBcDeadBinderDone = static_cast<uint32_t>(_IOW('c', 16, uint64_t));
constexpr uint64_t kDeathCookieProvider = 0x44494A554E505256ULL; /* "DIJUNPRV" */
constexpr uint64_t kDeathCookieSession  = 0x44494A554E534553ULL; /* "DIJUNSES" */

constexpr uint32_t kBrError         = static_cast<uint32_t>(_IOR('r', 0, int32_t));
constexpr uint32_t kBrOk            = static_cast<uint32_t>(_IO('r', 1));
constexpr uint32_t kBrTransactionSc = static_cast<uint32_t>(_IOR('r', 2, AidlBinderTxnDataSecctx));
constexpr uint32_t kBrTransaction   = static_cast<uint32_t>(_IOR('r', 2, AidlBinderTxnData));
constexpr uint32_t kBrReply         = static_cast<uint32_t>(_IOR('r', 3, AidlBinderTxnData));
constexpr uint32_t kBrAcquireResult = static_cast<uint32_t>(_IOR('r', 4, int32_t));
constexpr uint32_t kBrDeadReply     = static_cast<uint32_t>(_IO('r', 5));
constexpr uint32_t kBrTxnComplete   = static_cast<uint32_t>(_IO('r', 6));
constexpr uint32_t kBrIncrefs       = static_cast<uint32_t>(_IOR('r', 7, AidlBinderPtrCookie));
constexpr uint32_t kBrAcquire       = static_cast<uint32_t>(_IOR('r', 8, AidlBinderPtrCookie));
constexpr uint32_t kBrRelease       = static_cast<uint32_t>(_IOR('r', 9, AidlBinderPtrCookie));
constexpr uint32_t kBrDecrefs       = static_cast<uint32_t>(_IOR('r', 10, AidlBinderPtrCookie));
constexpr uint32_t kBrAttemptAcq    = static_cast<uint32_t>(_IOR('r', 11, AidlBinderPriPtrCookie));
constexpr uint32_t kBrNoop          = static_cast<uint32_t>(_IO('r', 12));
constexpr uint32_t kBrSpawnLooper   = static_cast<uint32_t>(_IO('r', 13));
constexpr uint32_t kBrFinished      = static_cast<uint32_t>(_IO('r', 14));
constexpr uint32_t kBrDeadBinder    = static_cast<uint32_t>(_IOR('r', 15, uint64_t));
constexpr uint32_t kBrClearDeathDn  = static_cast<uint32_t>(_IOR('r', 16, uint64_t));
constexpr uint32_t kBrFailedReply   = static_cast<uint32_t>(_IO('r', 17));
constexpr uint32_t kBrFrozenReply   = static_cast<uint32_t>(_IO('r', 18));
constexpr uint32_t kBrOnewaySpam    = static_cast<uint32_t>(_IO('r', 19));
constexpr uint32_t kBrTxnPendFrozen = static_cast<uint32_t>(_IO('r', 20));
constexpr uint32_t kBrFrozenBinder  = static_cast<uint32_t>(_IOR('r', 21, AidlBinderFrozenInfo));
constexpr uint32_t kBrClearFreezeDn = static_cast<uint32_t>(_IOR('r', 22, uint64_t));

constexpr uint32_t kBinderTypeBinder       = 0x73622a85u;
constexpr uint32_t kBinderTypeHandle       = 0x73682a85u;
constexpr uint32_t kBinderTypeFd           = 0x66642a85u;
constexpr uint32_t kParcelSysHeader        = 0x53595354u; /* "SYST" */
constexpr uint32_t kBinderFlagOneway       = 0x01u;       /* TF_ONE_WAY */
constexpr uint32_t kBinderFlagStatusCode   = 0x08u;       /* TF_STATUS_CODE */
constexpr uint32_t kBinderFlagAcceptFds    = 0x10u;       /* TF_ACCEPT_FDS (txn flags) */
constexpr uint32_t kFlatBinderFlagAcceptFds = 0x100u;     /* FLAT_BINDER_FLAG_ACCEPTS_FDS (fbo flags) */
constexpr int32_t  kVintfStability         = DIJUN_AIDL_STABILITY_VINTF; /* 0x3f, verified libbinder.so */

constexpr uint64_t kLocalProvCbPtr         = DIJUN_AIDL_LOCAL_PROV_CB_PTR;
constexpr uint64_t kLocalDevCbPtr          = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
constexpr uint64_t kLocalBgEventCbPtr      = DIJUN_AIDL_LOCAL_BG_CB_PTR;

/* RAII FD guard (zero FD leaks across error paths) */
class ScopedAidlFd {
public:
    explicit ScopedAidlFd(int fd = -1) noexcept : fd_(fd) {}
    ~ScopedAidlFd() noexcept { Reset(-1); }
    ScopedAidlFd(const ScopedAidlFd &) = delete;
    ScopedAidlFd &operator=(const ScopedAidlFd &) = delete;
    void Reset(int nfd = -1) noexcept
    {
        if (fd_ >= 0 && fd_ != nfd) {
            close(fd_);
        }
        fd_ = nfd;
    }
    int Get() const noexcept { return fd_; }
    bool Valid() const noexcept { return fd_ >= 0; }
private:
    int fd_;
};

/* Android camera_metadata_t binary header (48 bytes verified against OS4.0.5.0
 * libcamera_metadata.so validate_camera_metadata_structure @0xbac8: sizeof==0x30). */
struct AndroidMetaHeader {
    uint32_t size;
    uint32_t version;
    uint32_t flags;
    uint32_t entry_count;
    uint32_t entry_capacity;
    uint32_t entries_start;
    uint32_t data_count;
    uint32_t data_capacity;
    uint32_t data_start;
    uint32_t padding;
    uint64_t vendor_id;
};
static_assert(sizeof(AndroidMetaHeader) == 48u, "camera_metadata_t header size");
constexpr size_t kAndroidMetaMinHeaderBytes = 40u;

struct AndroidMetaEntry {
    uint32_t tag;
    uint32_t count;
    union {
        uint32_t offset;
        uint8_t  value[4];
    } data;
    uint8_t  type;
    uint8_t  reserved[3];
};
static_assert(sizeof(AndroidMetaEntry) == 16u, "camera_metadata_buffer_entry_t size");

void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

char *trim_inplace(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\t' || s[n - 1u] == '\r' || s[n - 1u] == '\n')) {
        s[--n] = '\0';
    }
    return s;
}

bool is_safe_abs_path(const char *p)
{
    if (!p || p[0] != '/') return false;
    size_t n = strlen(p);
    if (n == 0u || n >= 256u) return false;
    if (strstr(p, "..") != nullptr) return false;
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = static_cast<unsigned char>(p[i]);
        if (c < 0x20u || c == 0x7fu) return false;
    }
    return true;
}

bool is_transport_dead_err(int rc)
{
    return (rc == -EPIPE || rc == -ECONNRESET || rc == -ENOTCONN || rc == -EBADF);
}

size_t android_meta_type_size(uint8_t t)
{
    switch (t) {
        case 0u: return 1u; /* TYPE_BYTE */
        case 1u: return 4u; /* TYPE_INT32 */
        case 2u: return 4u; /* TYPE_FLOAT */
        case 3u: return 8u; /* TYPE_INT64 */
        case 4u: return 8u; /* TYPE_DOUBLE */
        case 5u: return 8u; /* TYPE_RATIONAL */
        default: return 0u;
    }
}

const uint8_t *android_meta_find_raw(
    const uint8_t *blob,
    size_t len,
    uint32_t tag,
    uint8_t expect_type,
    uint32_t *out_count)
{
    if (out_count) *out_count = 0u;
    if (!blob || len < kAndroidMetaMinHeaderBytes) return nullptr;
    AndroidMetaHeader hdr{};
    const size_t copy_len = (len < sizeof(hdr)) ? len : sizeof(hdr);
    memcpy(&hdr, blob, copy_len);
    if (hdr.version != 1u || hdr.size > len) return nullptr;
    if (hdr.entry_count > 16384u || hdr.entries_start < kAndroidMetaMinHeaderBytes) return nullptr;
    const size_t entries_bytes = static_cast<size_t>(hdr.entry_count) * sizeof(AndroidMetaEntry);
    if (static_cast<size_t>(hdr.entries_start) + entries_bytes > len) return nullptr;

    const size_t elem_sz = android_meta_type_size(expect_type);
    if (elem_sz == 0u) return nullptr;

    for (uint32_t i = 0u; i < hdr.entry_count; ++i) {
        AndroidMetaEntry e{};
        memcpy(&e, blob + hdr.entries_start + static_cast<size_t>(i) * sizeof(AndroidMetaEntry), sizeof(e));
        if (e.tag != tag || e.type != expect_type) continue;
        if (e.count == 0u || e.count > 262144u) return nullptr;
        const size_t total = static_cast<size_t>(e.count) * elem_sz;
        if (total <= 4u) {
            if (out_count) *out_count = e.count;
            return blob + hdr.entries_start + static_cast<size_t>(i) * sizeof(AndroidMetaEntry) + 8u;
        }
        const size_t data_off = static_cast<size_t>(hdr.data_start) + static_cast<size_t>(e.data.offset);
        if (data_off > len || total > len - data_off) return nullptr;
        if (out_count) *out_count = e.count;
        return blob + data_off;
    }
    return nullptr;
}

uint32_t parse_trailing_camera_num(const char *aidl_id)
{
    if (!aidl_id || !aidl_id[0]) return 0u;
    const char *slash = strrchr(aidl_id, '/');
    const char *num = slash ? (slash + 1) : aidl_id;
    if (!num[0]) return 0u;
    for (const char *p = num; *p; ++p) {
        if (*p < '0' || *p > '9') return 0u;
    }
    return static_cast<uint32_t>(strtoul(num, nullptr, 10));
}

bool write_stream_parcelable(struct dijun_aidl_parcel_buf *p, const struct dijun_aidl_stream_spec &s)
{
    size_t sp = 0u;
    if (!dijun_aidl_parcel_begin_parcelable(p, &sp)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.stream_id)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.stream_type)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.width)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.height)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.format)) return false;
    if (!dijun_aidl_parcel_write_i64(p, static_cast<int64_t>(s.usage))) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.dataspace)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.rotation)) return false;
    if (!dijun_aidl_parcel_write_string16(p, s.physical_camera_id)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.buffer_size)) return false;
    if (!dijun_aidl_parcel_write_i32(p, s.group_id)) return false;
    /* sensorPixelModesUsed: empty int32[] */
    if (!dijun_aidl_parcel_write_i32_array(p, nullptr, 0u)) return false;
    if (!dijun_aidl_parcel_write_i64(p, s.dynamic_range_profile)) return false;
    if (!dijun_aidl_parcel_write_i64(p, s.stream_use_case)) return false;
    /* colorSpace (AIDL V2): -1 = UNSPECIFIED */
    if (!dijun_aidl_parcel_write_i32(p, -1)) return false;
    return dijun_aidl_parcel_end_parcelable(p, sp);
}

bool write_camera_metadata_parcelable(struct dijun_aidl_parcel_buf *p, const uint8_t *bytes, size_t len)
{
    size_t sp = 0u;
    if (!dijun_aidl_parcel_begin_parcelable(p, &sp)) return false;
    if (!dijun_aidl_parcel_write_byte_array(p, bytes, len)) return false;
    return dijun_aidl_parcel_end_parcelable(p, sp);
}

bool read_camera_metadata_parcelable(struct dijun_aidl_parcel_buf *p, uint8_t *out, size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0u;
    int32_t non_null = 0;
    if (!dijun_aidl_parcel_read_i32(p, &non_null)) return false;
    if (non_null == 0) return true;
    size_t end_pos = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
    bool ok = dijun_aidl_parcel_read_byte_array(p, out, cap, out_len);
    if (!dijun_aidl_parcel_end_read_parcelable(p, end_pos)) return false;
    return ok;
}

bool write_empty_native_handle_parcelable(struct dijun_aidl_parcel_buf *p)
{
    size_t sp = 0u;
    if (!dijun_aidl_parcel_begin_parcelable(p, &sp)) return false;
    if (!dijun_aidl_parcel_write_i32(p, 0)) return false; /* fds_count = 0 */
    if (!dijun_aidl_parcel_write_i32_array(p, nullptr, 0u)) return false; /* ints_count = 0 */
    return dijun_aidl_parcel_end_parcelable(p, sp);
}

bool write_stream_buffer_parcelable_xring(
    struct dijun_aidl_parcel_buf *p,
    int32_t stream_id,
    int64_t buffer_id,
    const struct dijun_xring_private_handle *ph_or_null)
{
    size_t sp = 0u;
    if (!dijun_aidl_parcel_begin_parcelable(p, &sp)) return false;
    if (!dijun_aidl_parcel_write_i32(p, stream_id)) return false;
    if (!dijun_aidl_parcel_write_i64(p, buffer_id)) return false;
    /* buffer NativeHandle */
    if (!dijun_aidl_parcel_write_i32(p, 1)) return false;
    if (ph_or_null) {
        if (!dijun_aidl_parcel_write_xring_native_handle(p, ph_or_null)) return false;
    } else {
        if (!write_empty_native_handle_parcelable(p)) return false;
    }
    /* status: OK = 0 */
    if (!dijun_aidl_parcel_write_i32(p, 0)) return false;
    /* acquireFence: empty NativeHandle */
    if (!dijun_aidl_parcel_write_i32(p, 1)) return false;
    if (!write_empty_native_handle_parcelable(p)) return false;
    /* releaseFence: empty NativeHandle */
    if (!dijun_aidl_parcel_write_i32(p, 1)) return false;
    if (!write_empty_native_handle_parcelable(p)) return false;
    return dijun_aidl_parcel_end_parcelable(p, sp);
}

struct ParsedStreamBuffer {
    int32_t stream_id;
    int64_t buffer_id;
    int32_t status;
    int     release_fence_fd;
};

bool read_stream_buffer_parcelable(struct dijun_aidl_parcel_buf *p, ParsedStreamBuffer *out)
{
    memset(out, 0, sizeof(*out));
    out->stream_id = -1;
    out->release_fence_fd = -1;
    size_t end_pos = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
    bool ok = dijun_aidl_parcel_read_i32(p, &out->stream_id) &&
              dijun_aidl_parcel_read_i64(p, &out->buffer_id);
    int32_t present = 0;
    /* buffer NativeHandle (skip / inspect) */
    if (ok) ok = dijun_aidl_parcel_read_i32(p, &present);
    if (ok && present != 0) {
        ok = dijun_aidl_parcel_read_native_handle(p, nullptr, 0u, nullptr, nullptr, 0u, nullptr);
    }
    if (ok) ok = dijun_aidl_parcel_read_i32(p, &out->status);
    /* acquireFence */
    if (ok) ok = dijun_aidl_parcel_read_i32(p, &present);
    if (ok && present != 0) {
        ok = dijun_aidl_parcel_read_native_handle(p, nullptr, 0u, nullptr, nullptr, 0u, nullptr);
    }
    /* releaseFence */
    if (ok) ok = dijun_aidl_parcel_read_i32(p, &present);
    if (ok && present != 0) {
        int fds[2] = {-1, -1};
        size_t fcnt = 0u;
        ok = dijun_aidl_parcel_read_native_handle(p, fds, 2u, &fcnt, nullptr, 0u, nullptr);
        if (ok && fcnt > 0u) {
            out->release_fence_fd = fds[0];
        }
    }
    if (!dijun_aidl_parcel_end_read_parcelable(p, end_pos)) return false;
    return ok;
}

bool read_hal_stream_parcelable(struct dijun_aidl_parcel_buf *p, struct dijun_aidl_hal_stream_info *out)
{
    memset(out, 0, sizeof(*out));
    size_t end_pos = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
    int64_t pu = 0, cu = 0;
    bool ok = dijun_aidl_parcel_read_i32(p, &out->id) &&
              dijun_aidl_parcel_read_i32(p, &out->override_format) &&
              dijun_aidl_parcel_read_i64(p, &pu) &&
              dijun_aidl_parcel_read_i64(p, &cu) &&
              dijun_aidl_parcel_read_i32(p, &out->max_buffers) &&
              dijun_aidl_parcel_read_i32(p, &out->override_dataspace) &&
              dijun_aidl_parcel_read_string16(p, out->physical_camera_id, sizeof(out->physical_camera_id)) &&
              dijun_aidl_parcel_read_bool(p, &out->support_offline);
    out->producer_usage = static_cast<uint64_t>(pu);
    out->consumer_usage = static_cast<uint64_t>(cu);
    if (!dijun_aidl_parcel_end_read_parcelable(p, end_pos)) return false;
    return ok;
}

#if defined(DIJUN_HOST_UNITTEST)
pthread_mutex_t g_host_binder_ioctl_mu = PTHREAD_MUTEX_INITIALIZER;
Os4AidlHalBackend::HostBinderIoctlFn g_host_binder_ioctl_fn = nullptr;
void *g_host_binder_ioctl_ctx = nullptr;

pthread_mutex_t g_host_hfr_early_exit_mu = PTHREAD_MUTEX_INITIALIZER;
Os4AidlHalBackend::HostHfrEarlyExitHookFn g_host_hfr_early_exit_fn = nullptr;
void *g_host_hfr_early_exit_ctx = nullptr;

void invoke_host_hfr_early_exit_hook()
{
    pthread_mutex_lock(&g_host_hfr_early_exit_mu);
    Os4AidlHalBackend::HostHfrEarlyExitHookFn fn = g_host_hfr_early_exit_fn;
    void *ctx = g_host_hfr_early_exit_ctx;
    pthread_mutex_unlock(&g_host_hfr_early_exit_mu);
    if (fn) fn(ctx);
}

int binder_ioctl_call(int fd, unsigned long req, void *arg)
{
    pthread_mutex_lock(&g_host_binder_ioctl_mu);
    Os4AidlHalBackend::HostBinderIoctlFn fn = g_host_binder_ioctl_fn;
    void *ctx = g_host_binder_ioctl_ctx;
    pthread_mutex_unlock(&g_host_binder_ioctl_mu);
    if (fn) return fn(fd, req, arg, ctx);
    return ioctl(fd, req, arg);
}
#else
inline int binder_ioctl_call(int fd, unsigned long req, void *arg)
{
    return ioctl(fd, req, arg);
}
#endif

int binder_write_raw_cmd(int fd, const void *buf, size_t len)
{
    if (fd < 0 || !buf || len == 0u) return -EBADF;
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t rem = len;
    uint64_t eagain_deadline_us = 0ULL;
    while (rem > 0u) {
        AidlBinderWriteRead bwr{};
        bwr.write_size = static_cast<uint64_t>(rem);
        bwr.write_buffer = reinterpret_cast<uintptr_t>(p);
        if (binder_ioctl_call(fd, kIoctlBinderWriteRead, &bwr) != 0) {
            const int io_err = errno;
            if (io_err == EINTR || io_err == EAGAIN) {
                const size_t done = static_cast<size_t>(bwr.write_consumed);
                if (done > rem) {
                    return -EIO;
                }
                if (done > 0u) {
                    p += done;
                    rem -= done;
                    eagain_deadline_us = 0ULL;
                    continue;
                }
                if (io_err == EAGAIN) {
                    struct timespec ts{};
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    const uint64_t now_us = static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
                                            static_cast<uint64_t>(ts.tv_nsec / 1000L);
                    if (eagain_deadline_us == 0ULL) {
                        /* Bounded 20ms retry matches <=20ms binder_rwlock slice budget */
                        eagain_deadline_us = now_us + 20000ULL;
                    } else if (now_us >= eagain_deadline_us) {
                        return -EAGAIN;
                    }
                    struct pollfd dummy{};
                    (void)poll(&dummy, 0, 1);
                }
                continue;
            }
            return -io_err;
        }
        const size_t done = static_cast<size_t>(bwr.write_consumed);
        if (done == 0u || done > rem) {
            return -EIO;
        }
        p += done;
        rem -= done;
        eagain_deadline_us = 0ULL;
    }
    return 0;
}

int binder_write_single_u32_cmd(int fd, uint32_t cmd, uint32_t arg)
{
    uint8_t wbuf[8];
    memcpy(wbuf, &cmd, 4u);
    memcpy(wbuf + 4u, &arg, 4u);
    return binder_write_raw_cmd(fd, wbuf, sizeof(wbuf));
}

int binder_write_free_buffer(int fd, uint64_t ptr)
{
    uint8_t wbuf[12];
    const uint32_t cmd = kBcFreeBuffer;
    memcpy(wbuf, &cmd, 4u);
    memcpy(wbuf + 4u, &ptr, 8u);
    return binder_write_raw_cmd(fd, wbuf, sizeof(wbuf));
}

int binder_send_reply_parcel(int fd, const struct dijun_aidl_parcel_buf *reply)
{
    if (fd < 0) return -EBADF;
    struct {
        uint32_t cmd;
        AidlBinderTxnData txn;
    } __attribute__((packed)) rcmd{};
    rcmd.cmd = kBcReply;
    if (reply && reply->data && reply->size > 0u) {
        rcmd.txn.data_size = static_cast<uint64_t>(reply->size);
        rcmd.txn.offsets_size = static_cast<uint64_t>(reply->offset_count * sizeof(uint64_t));
        rcmd.txn.data.ptr.buffer = reinterpret_cast<uintptr_t>(reply->data);
        rcmd.txn.data.ptr.offsets = reinterpret_cast<uintptr_t>(reply->offsets);
    } else {
        /* True 0-byte reply (required by PING_TRANSACTION / SYSPROPS_TRANSACTION) */
        rcmd.txn.data_size = 0ULL;
        rcmd.txn.offsets_size = 0ULL;
        rcmd.txn.data.ptr.buffer = 0ULL;
        rcmd.txn.data.ptr.offsets = 0ULL;
    }
    return binder_write_raw_cmd(fd, &rcmd, sizeof(rcmd));
}

int binder_send_status_reply(int fd, int32_t status_code)
{
    if (fd < 0) return -EBADF;
    int32_t st = status_code;
    struct {
        uint32_t cmd;
        AidlBinderTxnData txn;
    } __attribute__((packed)) rcmd{};
    rcmd.cmd = kBcReply;
    rcmd.txn.flags = kBinderFlagStatusCode; /* TF_STATUS_CODE (0x08) */
    rcmd.txn.data_size = sizeof(st);
    rcmd.txn.offsets_size = 0ULL;
    rcmd.txn.data.ptr.buffer = reinterpret_cast<uintptr_t>(&st);
    rcmd.txn.data.ptr.offsets = 0ULL;
    return binder_write_raw_cmd(fd, &rcmd, sizeof(rcmd));
}

int32_t map_cb_err_to_binder_status(int rc) noexcept
{
    if (rc == 0) return DIJUN_AIDL_STATUS_OK;
    if (rc == -EBADMSG || rc == -ENOENT) return DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION;
    if (rc == -ENOMEM || rc == -ENOSPC) return DIJUN_AIDL_STATUS_NO_MEMORY;
    if (rc == -EPIPE) return DIJUN_AIDL_STATUS_DEAD_OBJECT;
    return DIJUN_AIDL_STATUS_BAD_VALUE;
}

inline bool binder_offset_in_bounds(uint64_t off, size_t dsz) noexcept
{
    return (dsz >= sizeof(AidlFlatBinderObject)) &&
           (off <= static_cast<uint64_t>(dsz - sizeof(AidlFlatBinderObject)));
}

void close_binder_buf_fds(const uint8_t *data, size_t dsz, const uint64_t *offs, size_t ocnt, size_t start_idx = 0u)
{
    if (!data || !offs || start_idx >= ocnt) return;
    for (size_t oi = start_idx; oi < ocnt; ++oi) {
        const uint64_t off = offs[oi];
        if (binder_offset_in_bounds(off, dsz)) {
            AidlFlatBinderObject fbo{};
            memcpy(&fbo, data + static_cast<size_t>(off), sizeof(fbo));
            if (fbo.hdr_type == kBinderTypeFd) {
                int rfd = static_cast<int>(static_cast<uint32_t>(fbo.binder_or_handle));
                if (rfd >= 0) close(rfd);
            }
        }
    }
}

struct ScopedRwRdLock {
    pthread_rwlock_t *rw;
    explicit ScopedRwRdLock(pthread_rwlock_t *l) : rw(l) { pthread_rwlock_rdlock(rw); }
    ~ScopedRwRdLock() { pthread_rwlock_unlock(rw); }
};

uint32_t remaining_deadline_ms(uint64_t now_us, uint64_t deadline_us) noexcept
{
    if (deadline_us == 0ULL || now_us >= deadline_us) return 0u;
    const uint64_t rem_us = deadline_us - now_us;
    const uint64_t rem_ms = (rem_us + 999ULL) / 1000ULL;
    if (rem_ms > 0xffffffffULL) return 0xffffffffu;
    return static_cast<uint32_t>(rem_ms);
}

class ScopedTransactTimeoutOverride {
public:
    ScopedTransactTimeoutOverride(pthread_mutex_t *mu, uint32_t *slot, uint32_t override_ms) noexcept
        : mu_(mu), slot_(slot), prev_(0u), active_(false)
    {
        if (mu_ && slot_ && override_ms > 0u) {
            pthread_mutex_lock(mu_);
            prev_ = *slot_;
            *slot_ = override_ms;
            active_ = true;
            pthread_mutex_unlock(mu_);
        }
    }
    ~ScopedTransactTimeoutOverride() noexcept
    {
        if (active_ && mu_ && slot_) {
            pthread_mutex_lock(mu_);
            *slot_ = prev_;
            pthread_mutex_unlock(mu_);
        }
    }
    ScopedTransactTimeoutOverride(const ScopedTransactTimeoutOverride &) = delete;
    ScopedTransactTimeoutOverride &operator=(const ScopedTransactTimeoutOverride &) = delete;
private:
    pthread_mutex_t *mu_;
    uint32_t *slot_;
    uint32_t prev_;
    bool active_;
};

struct ScopedPthreadMutex {
    pthread_mutex_t *m;
    bool locked;
    explicit ScopedPthreadMutex(pthread_mutex_t *mu) noexcept : m(mu), locked(false)
    {
        if (m) {
            pthread_mutex_lock(m);
            locked = true;
        }
    }
    void Unlock() noexcept
    {
        if (locked && m) {
            pthread_mutex_unlock(m);
            locked = false;
        }
    }
    ~ScopedPthreadMutex() noexcept { Unlock(); }
    ScopedPthreadMutex(const ScopedPthreadMutex &) = delete;
    ScopedPthreadMutex &operator=(const ScopedPthreadMutex &) = delete;
};

class ScopedTransactDeadline {
public:
    ScopedTransactDeadline(pthread_mutex_t *mu, uint64_t *slot, uint64_t deadline_us) noexcept
        : mu_(mu), slot_(slot), prev_(0ULL), active_(false)
    {
        if (mu_ && slot_ && deadline_us > 0ULL) {
            pthread_mutex_lock(mu_);
            prev_ = *slot_;
            if (prev_ == 0ULL || deadline_us < prev_) {
                *slot_ = deadline_us;
                active_ = true;
            }
            pthread_mutex_unlock(mu_);
        }
    }
    void Reset() noexcept
    {
        if (active_ && mu_ && slot_) {
            pthread_mutex_lock(mu_);
            *slot_ = prev_;
            pthread_mutex_unlock(mu_);
            active_ = false;
        }
    }
    ~ScopedTransactDeadline() noexcept { Reset(); }
    ScopedTransactDeadline(const ScopedTransactDeadline &) = delete;
    ScopedTransactDeadline &operator=(const ScopedTransactDeadline &) = delete;
private:
    pthread_mutex_t *mu_;
    uint64_t *slot_;
    uint64_t prev_;
    bool active_;
};

int seqpacket_exchange_on_fd(
    int fd,
    const char *req_cmd,
    char *resp_buf,
    size_t resp_cap,
    uint32_t timeout_ms,
    const int *cancel_flag = nullptr)
{
    if (fd < 0 || !req_cmd || !req_cmd[0] || !resp_buf || resp_cap < 16u) return -EINVAL;
    if (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE) != 0) {
        return -ECANCELED;
    }
    resp_buf[0] = '\0';
    const size_t qlen = strlen(req_cmd);
    ssize_t sn = send(fd, req_cmd, qlen, MSG_NOSIGNAL);
    if (sn < 0 || static_cast<size_t>(sn) != qlen) {
        return (sn < 0) ? -errno : -EPIPE;
    }
    const uint32_t eff_timeout_ms = timeout_ms ? timeout_ms : 5000u;
    struct timespec t0{};
    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    const uint64_t deadline_ms =
        static_cast<uint64_t>(t0.tv_sec) * 1000ULL +
        static_cast<uint64_t>(t0.tv_nsec / 1000000L) +
        static_cast<uint64_t>(eff_timeout_ms);
    for (;;) {
        if (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE) != 0) {
            return -ECANCELED;
        }
        struct timespec now_ts{};
        (void)clock_gettime(CLOCK_MONOTONIC, &now_ts);
        const uint64_t now_ms =
            static_cast<uint64_t>(now_ts.tv_sec) * 1000ULL +
            static_cast<uint64_t>(now_ts.tv_nsec / 1000000L);
        if (now_ms >= deadline_ms) {
            return -ETIMEDOUT;
        }
        uint64_t rem_ms = deadline_ms - now_ms;
        if (cancel_flag && rem_ms > 20ULL) {
            rem_ms = 20ULL;
        }
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, static_cast<int>(rem_ms));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) {
            continue;
        }
        break;
    }
    ssize_t rn = recv(fd, resp_buf, resp_cap - 1u, 0);
    if (rn <= 0) {
        return (rn < 0) ? -errno : -EPIPE;
    }
    resp_buf[static_cast<size_t>(rn)] = '\0';
    return 0;
}

} // namespace

/* ==================== Deferred Callback Batch (Zero-Lock Dispatch) ==================== */

struct Os4AidlHalBackend::DeferredCbEvent {
    uint32_t kind; /* 1=shutter, 2=error, 3=result, 4=bg_dps_event */
    uint32_t frame_number;
    int32_t  stream_id;
    int32_t  code_or_partial;
    int64_t  timestamp_ns;
    uint8_t *meta_copy;
    size_t   meta_len;
    struct dijun_dps_event bg_ev;
};

struct Os4AidlHalBackend::DeferredCbBatch {
    static constexpr size_t kMaxEvents = 32u;
    DeferredCbEvent events[kMaxEvents];
    size_t count;

    DeferredCbBatch() : count(0u) { memset(events, 0, sizeof(events)); }
    ~DeferredCbBatch() { Clear(); }
    void Clear()
    {
        for (size_t i = 0u; i < count; ++i) {
            free(events[i].meta_copy);
            events[i].meta_copy = nullptr;
        }
        count = 0u;
    }
    void Push(uint32_t kind, uint32_t fn, int32_t sid, int32_t cop, int64_t ts,
              const uint8_t *meta, size_t mlen)
    {
        if (count >= kMaxEvents) return;
        DeferredCbEvent &e = events[count++];
        memset(&e, 0, sizeof(e));
        e.kind = kind;
        e.frame_number = fn;
        e.stream_id = sid;
        e.code_or_partial = cop;
        e.timestamp_ns = ts;
        if (meta && mlen > 0u) {
            e.meta_copy = static_cast<uint8_t *>(malloc(mlen));
            if (e.meta_copy) {
                memcpy(e.meta_copy, meta, mlen);
                e.meta_len = mlen;
            }
        }
    }
    void PushBgEvent(const struct dijun_dps_event &ev)
    {
        if (count >= kMaxEvents) return;
        DeferredCbEvent &e = events[count++];
        memset(&e, 0, sizeof(e));
        e.kind = 4u;
        e.bg_ev = ev;
    }
    void MergeFrom(DeferredCbBatch *src)
    {
        if (!src || src == this) return;
        for (size_t i = 0u; i < src->count; ++i) {
            if (count < kMaxEvents) {
                events[count++] = src->events[i];
                memset(&src->events[i], 0, sizeof(src->events[i]));
            } else {
                free(src->events[i].meta_copy);
                src->events[i].meta_copy = nullptr;
            }
        }
        src->count = 0u;
    }
};

/* ==================== XRING private_handle (2fd + 45int, magic=0x03141592) ==================== */

int dijun_aidl_create_xring_attr_fd(const char *name, uint64_t combined_usage, uint64_t *out_attr_size)
{
    if (out_attr_size) *out_attr_size = 0ULL;
    /* Matches stock allocator-V2-xring.so:0x1186c..0x11f10 & mapper.xring.so:0x3bd3c */
    const uint64_t attr_size =
        0x4178ULL + ((combined_usage & 0x60000ULL) ? 0xcbacULL : 0ULL);
    const char *mem_name = (name && name[0]) ? name : "dijun_aidl_meta";
    int afd = static_cast<int>(syscall(SYS_memfd_create, mem_name, MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (afd < 0) {
        afd = static_cast<int>(syscall(SYS_memfd_create, mem_name, MFD_CLOEXEC));
    }
    if (afd < 0) return -errno;
    if (ftruncate(afd, static_cast<off_t>(attr_size)) != 0) {
        int e = -errno;
        close(afd);
        return e;
    }
    (void)fcntl(afd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW);

    void *mapped = mmap(nullptr, static_cast<size_t>(attr_size), PROT_READ | PROT_WRITE, MAP_SHARED, afd, 0);
    if (mapped == MAP_FAILED) {
        int e = -errno;
        close(afd);
        return e;
    }
    auto *base = static_cast<uint8_t *>(mapped);
    const size_t raw_len = strlen(mem_name);
    const uint32_t nlen = static_cast<uint32_t>((raw_len < 256u) ? raw_len : 256u);
    memcpy(base + 0x1848, &nlen, sizeof(nlen));
    if (nlen > 0u) {
        memcpy(base + 0x184c, mem_name, nlen);
    }
    const uint64_t ds_field = 1ULL; /* valid=1, Dataspace=UNKNOWN(0) */
    memcpy(base + 0x28, &ds_field, sizeof(ds_field));
    const uint32_t cs_valid = 1u;
    const uint64_t cs_val = 0ULL;
    memcpy(base + 0x30, &cs_valid, sizeof(cs_valid));
    memcpy(base + 0x38, &cs_val, sizeof(cs_val));
    munmap(mapped, static_cast<size_t>(attr_size));

    if (out_attr_size) *out_attr_size = attr_size;
    return afd;
}

void dijun_aidl_fill_xring_private_handle(
    struct dijun_xring_private_handle *out,
    int share_fd,
    int attr_fd,
    uint64_t attr_size,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t format,
    uint32_t byte_size)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->version = DIJUN_XRING_HANDLE_VERSION;
    out->numFds = DIJUN_XRING_HANDLE_NUM_FDS;
    out->numInts = DIJUN_XRING_HANDLE_NUM_INTS;
    out->share_fd = share_fd;
    out->attr_fd = attr_fd;
    out->magic = DIJUN_XRING_HANDLE_MAGIC;
    out->width = width;
    out->height = height;
    out->stride = stride;
    out->format = format;
    out->size = byte_size;
    /* Stock XRING private_handle carries plane layout at +0x50/+0x68/+0x6c,
     * shared metadata size at offset 0xb0, and zeroed reservation at 0xb8. */
    auto *raw_bytes = reinterpret_cast<uint8_t *>(out);
    const uint32_t p0_stride = stride ? stride : width;
    const bool single_plane = (format == DIJUN_HAL_PIXEL_FMT_RAW16 || format == DIJUN_HAL_PIXEL_FMT_BLOB);
    const uint32_t p1_off = single_plane ? 0u : (p0_stride * height);
    const uint32_t p1_stride = single_plane ? 0u : p0_stride;
    memcpy(raw_bytes + 0x50, &p0_stride, sizeof(p0_stride));
    memcpy(raw_bytes + 0x68, &p1_off, sizeof(p1_off));
    memcpy(raw_bytes + 0x6c, &p1_stride, sizeof(p1_stride));
    memcpy(raw_bytes + 0xb0, &attr_size, sizeof(attr_size));
    const uint64_t zero_res = 0ULL;
    memcpy(raw_bytes + 0xb8, &zero_res, sizeof(zero_res));
}

/* ==================== Public AParcel Binary Wire Codec ==================== */

bool dijun_aidl_parcel_init(struct dijun_aidl_parcel_buf *p, uint8_t *storage, size_t cap)
{
    if (!p || !storage || cap < 16u) return false;
    memset(p, 0, sizeof(*p));
    p->data = storage;
    p->cap = cap;
    return true;
}

bool dijun_aidl_parcel_write_i32(struct dijun_aidl_parcel_buf *p, int32_t v)
{
    if (!p || !p->data || p->size + 4u > p->cap) return false;
    memcpy(p->data + p->size, &v, 4u);
    p->size += 4u;
    return true;
}

bool dijun_aidl_parcel_write_u32(struct dijun_aidl_parcel_buf *p, uint32_t v)
{
    if (!p || !p->data || p->size + 4u > p->cap) return false;
    memcpy(p->data + p->size, &v, 4u);
    p->size += 4u;
    return true;
}

bool dijun_aidl_parcel_write_i64(struct dijun_aidl_parcel_buf *p, int64_t v)
{
    if (!p || !p->data || p->size + 8u > p->cap) return false;
    memcpy(p->data + p->size, &v, 8u);
    p->size += 8u;
    return true;
}

bool dijun_aidl_parcel_write_bool(struct dijun_aidl_parcel_buf *p, bool v)
{
    return dijun_aidl_parcel_write_i32(p, v ? 1 : 0);
}

bool dijun_aidl_parcel_write_string16(struct dijun_aidl_parcel_buf *p, const char *ascii)
{
    if (!p || !p->data) return false;
    if (!ascii) {
        return dijun_aidl_parcel_write_i32(p, -1);
    }
    const size_t len = strlen(ascii);
    const size_t raw_bytes = (len + 1u) * 2u;
    const size_t padded = (raw_bytes + 3u) & ~static_cast<size_t>(3u);
    if (p->size + 4u + padded > p->cap) return false;
    const int32_t slen = static_cast<int32_t>(len);
    memcpy(p->data + p->size, &slen, 4u);
    p->size += 4u;
    for (size_t i = 0u; i < len; ++i) {
        const uint16_t ch = static_cast<uint16_t>(static_cast<unsigned char>(ascii[i]));
        memcpy(p->data + p->size + i * 2u, &ch, 2u);
    }
    const uint16_t nul = 0u;
    memcpy(p->data + p->size + len * 2u, &nul, 2u);
    if (padded > raw_bytes) {
        memset(p->data + p->size + raw_bytes, 0, padded - raw_bytes);
    }
    p->size += padded;
    return true;
}

bool dijun_aidl_parcel_write_interface_token(struct dijun_aidl_parcel_buf *p, const char *descriptor)
{
    if (!p || !descriptor || !descriptor[0]) return false;
    /* Verified OS4.0.5.0 libbinder.so: strictMode=0, workSource=-1, header='SYST', UTF-16LE descriptor */
    return dijun_aidl_parcel_write_u32(p, 0u) &&
           dijun_aidl_parcel_write_i32(p, -1) &&
           dijun_aidl_parcel_write_u32(p, kParcelSysHeader) &&
           dijun_aidl_parcel_write_string16(p, descriptor);
}

bool dijun_aidl_parcel_write_byte_array(struct dijun_aidl_parcel_buf *p, const uint8_t *bytes, size_t len)
{
    if (!p || !p->data) return false;
    if (len == 0u) {
        return dijun_aidl_parcel_write_i32(p, 0);
    }
    if (!bytes) return false;
    const size_t padded = (len + 3u) & ~static_cast<size_t>(3u);
    if (p->size + 4u + padded > p->cap) return false;
    const int32_t blen = static_cast<int32_t>(len);
    memcpy(p->data + p->size, &blen, 4u);
    p->size += 4u;
    memcpy(p->data + p->size, bytes, len);
    if (padded > len) {
        memset(p->data + p->size + len, 0, padded - len);
    }
    p->size += padded;
    return true;
}

bool dijun_aidl_parcel_write_i32_array(struct dijun_aidl_parcel_buf *p, const int32_t *vals, size_t count)
{
    if (!p || !p->data) return false;
    if (count == 0u) return dijun_aidl_parcel_write_i32(p, 0);
    if (!vals || p->size + 4u + count * 4u > p->cap) return false;
    const int32_t cnt = static_cast<int32_t>(count);
    memcpy(p->data + p->size, &cnt, 4u);
    p->size += 4u;
    memcpy(p->data + p->size, vals, count * 4u);
    p->size += count * 4u;
    return true;
}

bool dijun_aidl_parcel_write_strong_binder_local(
    struct dijun_aidl_parcel_buf *p,
    uint64_t ptr,
    uint64_t cookie,
    int32_t stability)
{
    if (!p || !p->data || p->offset_count >= DIJUN_AIDL_MAX_PARCEL_OFFSETS) return false;
    if (p->size + sizeof(AidlFlatBinderObject) + 4u > p->cap) return false;
    p->offsets[p->offset_count++] = static_cast<uint64_t>(p->size);
    AidlFlatBinderObject fbo{};
    fbo.hdr_type = kBinderTypeBinder;
    /* FLAT_BINDER_FLAG_ACCEPTS_FDS (0x100) enables incoming releaseFence FDs on callback node */
    fbo.flags = 0x7fu | kFlatBinderFlagAcceptFds;
    fbo.binder_or_handle = ptr;
    fbo.cookie = cookie;
    memcpy(p->data + p->size, &fbo, sizeof(fbo));
    p->size += sizeof(fbo);
    return dijun_aidl_parcel_write_i32(p, stability);
}

bool dijun_aidl_parcel_write_strong_binder_handle(
    struct dijun_aidl_parcel_buf *p,
    uint32_t handle,
    int32_t stability)
{
    if (!p || !p->data || p->offset_count >= DIJUN_AIDL_MAX_PARCEL_OFFSETS) return false;
    if (p->size + sizeof(AidlFlatBinderObject) + 4u > p->cap) return false;
    p->offsets[p->offset_count++] = static_cast<uint64_t>(p->size);
    AidlFlatBinderObject fbo{};
    fbo.hdr_type = kBinderTypeHandle;
    fbo.flags = 0x7fu | kFlatBinderFlagAcceptFds;
    fbo.binder_or_handle = static_cast<uint64_t>(handle);
    fbo.cookie = 0ULL;
    memcpy(p->data + p->size, &fbo, sizeof(fbo));
    p->size += sizeof(fbo);
    return dijun_aidl_parcel_write_i32(p, stability);
}

bool dijun_aidl_parcel_write_null_strong_binder(struct dijun_aidl_parcel_buf *p)
{
    /* Binary-verified libbinder.so flattenBinder(nullptr) @ 0x50d68..0x50fd4:
     * writes BINDER_TYPE_BINDER with binder=0, cookie=0, NO offsets[] entry, + int32(0) stability */
    if (!p || !p->data) return false;
    if (p->size + sizeof(AidlFlatBinderObject) + 4u > p->cap) return false;
    AidlFlatBinderObject fbo{};
    fbo.hdr_type = kBinderTypeBinder;
    fbo.flags = 0u;
    fbo.binder_or_handle = 0ULL;
    fbo.cookie = 0ULL;
    memcpy(p->data + p->size, &fbo, sizeof(fbo));
    p->size += sizeof(fbo);
    return dijun_aidl_parcel_write_i32(p, 0);
}

bool dijun_aidl_parcel_write_fd_object(struct dijun_aidl_parcel_buf *p, int fd)
{
    if (!p || !p->data || fd < 0 || p->offset_count >= DIJUN_AIDL_MAX_PARCEL_OFFSETS) return false;
    if (p->size + sizeof(AidlFlatBinderObject) > p->cap) return false;
    p->offsets[p->offset_count++] = static_cast<uint64_t>(p->size);
    if (p->fd_count < DIJUN_AIDL_MAX_PARCEL_OFFSETS) {
        p->fds[p->fd_count++] = fd;
    }
    AidlFlatBinderObject fbo{};
    fbo.hdr_type = kBinderTypeFd;
    fbo.flags = 0x7fu;
    fbo.binder_or_handle = static_cast<uint64_t>(static_cast<uint32_t>(fd));
    fbo.cookie = 0ULL;
    memcpy(p->data + p->size, &fbo, sizeof(fbo));
    p->size += sizeof(fbo);
    return true;
}

bool dijun_aidl_parcel_write_pfd(struct dijun_aidl_parcel_buf *p, int fd)
{
    /* Binary-verified against OS4.0.5.0 libbinder_ndk.so (AParcel_writeParcelFileDescriptor @ 0x1e39c)
     * and libbinder.so (Parcel::writeDupParcelFileDescriptor @ 0x8ca18):
     *   non-null PFD: int32(1) -> int32(0, commChannel=0) -> flat_binder_object(BINDER_TYPE_FD) */
    if (!p || !p->data) return false;
    if (fd < 0) {
        return dijun_aidl_parcel_write_i32(p, 0);
    }
    return dijun_aidl_parcel_write_i32(p, 1) &&
           dijun_aidl_parcel_write_i32(p, 0) &&
           dijun_aidl_parcel_write_fd_object(p, fd);
}

bool dijun_aidl_parcel_write_xring_native_handle(
    struct dijun_aidl_parcel_buf *p,
    const struct dijun_xring_private_handle *ph)
{
    if (!p || !ph) return false;
    if (ph->version != DIJUN_XRING_HANDLE_VERSION ||
        ph->numFds != DIJUN_XRING_HANDLE_NUM_FDS ||
        ph->numInts != DIJUN_XRING_HANDLE_NUM_INTS ||
        ph->share_fd < 0 || ph->attr_fd < 0 ||
        ph->magic != DIJUN_XRING_HANDLE_MAGIC) {
        return false;
    }
    size_t sp = 0u;
    if (!dijun_aidl_parcel_begin_parcelable(p, &sp)) return false;
    /* fds[2]: share_fd, attr_fd */
    if (!dijun_aidl_parcel_write_i32(p, DIJUN_XRING_HANDLE_NUM_FDS)) return false;
    if (!dijun_aidl_parcel_write_pfd(p, ph->share_fd)) return false;
    if (!dijun_aidl_parcel_write_pfd(p, ph->attr_fd)) return false;
    /* ints[45]: magic (0x03141592), width, height, stride, format, size, reserved[39] */
    const auto *ints45 = reinterpret_cast<const int32_t *>(&ph->magic);
    if (!dijun_aidl_parcel_write_i32_array(p, ints45, DIJUN_XRING_HANDLE_NUM_INTS)) return false;
    return dijun_aidl_parcel_end_parcelable(p, sp);
}

bool dijun_aidl_parcel_begin_parcelable(struct dijun_aidl_parcel_buf *p, size_t *out_start_pos)
{
    if (!p || !out_start_pos) return false;
    *out_start_pos = p->size;
    return dijun_aidl_parcel_write_i32(p, 0);
}

bool dijun_aidl_parcel_end_parcelable(struct dijun_aidl_parcel_buf *p, size_t start_pos)
{
    if (!p || !p->data || start_pos + 4u > p->size) return false;
    const int32_t sz = static_cast<int32_t>(p->size - start_pos);
    memcpy(p->data + start_pos, &sz, 4u);
    return true;
}

bool dijun_aidl_parcel_read_i32(struct dijun_aidl_parcel_buf *p, int32_t *out)
{
    if (!p || !p->data || !out || p->pos + 4u > p->size) return false;
    memcpy(out, p->data + p->pos, 4u);
    p->pos += 4u;
    return true;
}

bool dijun_aidl_parcel_read_u32(struct dijun_aidl_parcel_buf *p, uint32_t *out)
{
    if (!p || !p->data || !out || p->pos + 4u > p->size) return false;
    memcpy(out, p->data + p->pos, 4u);
    p->pos += 4u;
    return true;
}

bool dijun_aidl_parcel_read_i64(struct dijun_aidl_parcel_buf *p, int64_t *out)
{
    if (!p || !p->data || !out || p->pos + 8u > p->size) return false;
    memcpy(out, p->data + p->pos, 8u);
    p->pos += 8u;
    return true;
}

bool dijun_aidl_parcel_read_bool(struct dijun_aidl_parcel_buf *p, bool *out)
{
    int32_t v = 0;
    if (!dijun_aidl_parcel_read_i32(p, &v)) return false;
    if (out) *out = (v != 0);
    return true;
}

bool dijun_aidl_parcel_read_string16(struct dijun_aidl_parcel_buf *p, char *out, size_t out_cap)
{
    if (out && out_cap > 0u) out[0] = '\0';
    int32_t slen = 0;
    if (!dijun_aidl_parcel_read_i32(p, &slen)) return false;
    if (slen == -1) return true;
    if (slen < 0) return false;
    const size_t ulen = static_cast<size_t>(slen);
    if (ulen > 65536u) return false;
    const size_t raw_bytes = (ulen + 1u) * 2u;
    const size_t padded = (raw_bytes + 3u) & ~static_cast<size_t>(3u);
    if (p->pos + padded > p->size) return false;
    if (out && out_cap > 0u) {
        size_t oi = 0u;
        for (size_t i = 0u; i < ulen && oi + 1u < out_cap; ++i) {
            uint16_t ch = 0u;
            memcpy(&ch, p->data + p->pos + i * 2u, 2u);
            out[oi++] = (ch < 0x80u) ? static_cast<char>(ch) : '?';
        }
        out[oi] = '\0';
    }
    p->pos += padded;
    return true;
}

bool dijun_aidl_parcel_read_status_header(struct dijun_aidl_parcel_buf *p, int32_t *out_exc, int32_t *out_service_err)
{
    if (out_exc) *out_exc = -1;
    if (out_service_err) *out_service_err = 0;
    int32_t exc = 0;
    if (!dijun_aidl_parcel_read_i32(p, &exc)) return false;
    if (out_exc) *out_exc = exc;
    if (exc == 0) return true;
    char msg[128];
    if (!dijun_aidl_parcel_read_string16(p, msg, sizeof(msg))) return false;
    int32_t hdr = 0;
    if (!dijun_aidl_parcel_read_i32(p, &hdr)) return false;
    if (exc == -8 /* EX_SERVICE_SPECIFIC */) {
        int32_t se = 0;
        if (dijun_aidl_parcel_read_i32(p, &se) && out_service_err) *out_service_err = se;
    }
    return true;
}

bool dijun_aidl_parcel_read_byte_array(struct dijun_aidl_parcel_buf *p, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (out_len) *out_len = 0u;
    int32_t blen = 0;
    if (!dijun_aidl_parcel_read_i32(p, &blen)) return false;
    if (blen == -1 || blen == 0) return true;
    if (blen < 0) return false;
    const size_t ulen = static_cast<size_t>(blen);
    const size_t padded = (ulen + 3u) & ~static_cast<size_t>(3u);
    if (p->pos + padded > p->size) return false;
    if (out && out_cap > 0u) {
        if (ulen > out_cap) return false;
        memcpy(out, p->data + p->pos, ulen);
    }
    if (out_len) *out_len = ulen;
    p->pos += padded;
    return true;
}

bool dijun_aidl_parcel_read_i32_array(struct dijun_aidl_parcel_buf *p, int32_t *out, size_t out_cap_elems, size_t *out_cnt)
{
    if (out_cnt) *out_cnt = 0u;
    int32_t cnt = 0;
    if (!dijun_aidl_parcel_read_i32(p, &cnt)) return false;
    if (cnt == -1 || cnt == 0) return true;
    if (cnt < 0) return false;
    const size_t ucnt = static_cast<size_t>(cnt);
    if (ucnt > 65536u || p->pos + ucnt * 4u > p->size) return false;
    if (out && out_cap_elems > 0u) {
        const size_t lim = (ucnt < out_cap_elems) ? ucnt : out_cap_elems;
        memcpy(out, p->data + p->pos, lim * 4u);
    }
    if (out_cnt) *out_cnt = ucnt;
    p->pos += ucnt * 4u;
    return true;
}

bool dijun_aidl_parcel_read_strong_binder_handle(struct dijun_aidl_parcel_buf *p, uint32_t *out_handle)
{
    if (out_handle) *out_handle = 0u;
    if (!p || !p->data || p->pos + sizeof(AidlFlatBinderObject) > p->size) return false;
    AidlFlatBinderObject fbo{};
    memcpy(&fbo, p->data + p->pos, sizeof(fbo));
    p->pos += sizeof(fbo);
    if (p->pos + 4u <= p->size) {
        int32_t stab = 0;
        (void)dijun_aidl_parcel_read_i32(p, &stab);
    }
    if (fbo.hdr_type == kBinderTypeHandle) {
        if (out_handle) *out_handle = static_cast<uint32_t>(fbo.binder_or_handle);
        return true;
    }
    /* libbinder.so flattenBinder(nullptr) encodes null binder as BINDER_TYPE_BINDER with binder=0, cookie=0 */
    if ((fbo.hdr_type == kBinderTypeBinder || fbo.hdr_type == 0u) &&
        fbo.binder_or_handle == 0ULL && fbo.cookie == 0ULL) {
        return true; /* null binder */
    }
    return false;
}

bool dijun_aidl_parcel_read_pfd(struct dijun_aidl_parcel_buf *p, int *out_fd)
{
    if (out_fd) *out_fd = -1;
    int32_t non_null = 0;
    if (!dijun_aidl_parcel_read_i32(p, &non_null)) return false;
    if (non_null == 0) return true;
    int32_t has_comm = 0;
    if (!dijun_aidl_parcel_read_i32(p, &has_comm)) return false;
    if (p->pos + sizeof(AidlFlatBinderObject) > p->size) return false;
    AidlFlatBinderObject fbo{};
    memcpy(&fbo, p->data + p->pos, sizeof(fbo));
    p->pos += sizeof(fbo);
    if (fbo.hdr_type != kBinderTypeFd) return false;
    if (out_fd) *out_fd = static_cast<int>(static_cast<uint32_t>(fbo.binder_or_handle));
    if (has_comm != 0) {
        /* Optional commChannel PFD if ever sent */
        if (p->pos + sizeof(AidlFlatBinderObject) > p->size) return false;
        p->pos += sizeof(AidlFlatBinderObject);
    }
    return true;
}

bool dijun_aidl_parcel_read_native_handle(
    struct dijun_aidl_parcel_buf *p,
    int *out_fds,
    size_t max_fds,
    size_t *out_fd_cnt,
    int32_t *out_ints,
    size_t max_ints,
    size_t *out_int_cnt)
{
    if (out_fd_cnt) *out_fd_cnt = 0u;
    if (out_int_cnt) *out_int_cnt = 0u;
    size_t end_pos = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
    int32_t fcnt = 0;
    if (!dijun_aidl_parcel_read_i32(p, &fcnt) || fcnt < 0 || fcnt > 32) return false;
    size_t got_fds = 0u;
    for (int32_t i = 0; i < fcnt; ++i) {
        int fd = -1;
        if (!dijun_aidl_parcel_read_pfd(p, &fd)) return false;
        if (out_fds && got_fds < max_fds) {
            out_fds[got_fds] = fd;
        }
        ++got_fds;
    }
    if (out_fd_cnt) *out_fd_cnt = got_fds;
    if (!dijun_aidl_parcel_read_i32_array(p, out_ints, max_ints, out_int_cnt)) return false;
    return dijun_aidl_parcel_end_read_parcelable(p, end_pos);
}

bool dijun_aidl_parcel_begin_read_parcelable(struct dijun_aidl_parcel_buf *p, size_t *out_end_pos)
{
    if (!p || !out_end_pos) return false;
    const size_t start = p->pos;
    int32_t sz = 0;
    if (!dijun_aidl_parcel_read_i32(p, &sz)) return false;
    if (sz < 4 || start + static_cast<size_t>(sz) > p->size) return false;
    *out_end_pos = start + static_cast<size_t>(sz);
    return true;
}

bool dijun_aidl_parcel_end_read_parcelable(struct dijun_aidl_parcel_buf *p, size_t end_pos)
{
    if (!p || end_pos > p->size || p->pos > end_pos) return false;
    p->pos = end_pos;
    return true;
}

/* ==================== Compact Android camera_metadata_t Codec ==================== */

bool dijun_android_meta_find_u8(const uint8_t *blob, size_t len, uint32_t tag, uint8_t *out, size_t max_n, size_t *out_n)
{
    uint32_t cnt = 0u;
    const uint8_t *raw = android_meta_find_raw(blob, len, tag, 0u, &cnt);
    if (!raw) return false;
    if (out_n) *out_n = cnt;
    if (out && max_n > 0u) {
        const size_t n = (cnt < max_n) ? cnt : max_n;
        memcpy(out, raw, n);
    }
    return true;
}

bool dijun_android_meta_find_i32(const uint8_t *blob, size_t len, uint32_t tag, int32_t *out, size_t max_n, size_t *out_n)
{
    uint32_t cnt = 0u;
    const uint8_t *raw = android_meta_find_raw(blob, len, tag, 1u, &cnt);
    if (!raw) return false;
    if (out_n) *out_n = cnt;
    if (out && max_n > 0u) {
        const size_t n = (cnt < max_n) ? cnt : max_n;
        memcpy(out, raw, n * sizeof(int32_t));
    }
    return true;
}

bool dijun_android_meta_find_i64(const uint8_t *blob, size_t len, uint32_t tag, int64_t *out, size_t max_n, size_t *out_n)
{
    uint32_t cnt = 0u;
    const uint8_t *raw = android_meta_find_raw(blob, len, tag, 3u, &cnt);
    if (!raw) return false;
    if (out_n) *out_n = cnt;
    if (out && max_n > 0u) {
        const size_t n = (cnt < max_n) ? cnt : max_n;
        memcpy(out, raw, n * sizeof(int64_t));
    }
    return true;
}

bool dijun_android_meta_find_f32(const uint8_t *blob, size_t len, uint32_t tag, float *out, size_t max_n, size_t *out_n)
{
    uint32_t cnt = 0u;
    const uint8_t *raw = android_meta_find_raw(blob, len, tag, 2u, &cnt);
    if (!raw) return false;
    if (out_n) *out_n = cnt;
    if (out && max_n > 0u) {
        const size_t n = (cnt < max_n) ? cnt : max_n;
        memcpy(out, raw, n * sizeof(float));
    }
    return true;
}

size_t dijun_android_meta_build_simple(
    uint8_t *out_buf,
    size_t out_cap,
    const uint32_t *tags,
    const uint8_t *types,
    const uint32_t *counts,
    const void *const *datas,
    size_t entry_count)
{
    constexpr size_t kAndroidMetaMaxEntries = 16384u;
    if (!out_buf || out_cap < sizeof(AndroidMetaHeader)) return 0u;
    if (entry_count > 0u && (!tags || !types || !counts || !datas)) return 0u;
    const size_t entries_start = sizeof(AndroidMetaHeader);
    const size_t max_u32_aligned = static_cast<size_t>(UINT32_MAX) & ~static_cast<size_t>(7u);
    const size_t effective_cap = (out_cap > max_u32_aligned) ? max_u32_aligned : out_cap;
    const size_t cap_max_entries = (effective_cap - entries_start) / sizeof(AndroidMetaEntry);
    if (entry_count > kAndroidMetaMaxEntries || entry_count > cap_max_entries) return 0u;
    const size_t entries_bytes = entry_count * sizeof(AndroidMetaEntry);
    const size_t data_start = (entries_start + entries_bytes + 7u) & ~static_cast<size_t>(7u);
    if (data_start > effective_cap) return 0u;

    memset(out_buf, 0, data_start);
    size_t data_pos = 0u;

    for (size_t i = 0u; i < entry_count; ++i) {
        const size_t esz = android_meta_type_size(types[i]);
        if (esz == 0u || counts[i] == 0u || !datas[i]) return 0u;
        if (static_cast<size_t>(counts[i]) > (SIZE_MAX / esz)) return 0u;
        const size_t total = static_cast<size_t>(counts[i]) * esz;
        AndroidMetaEntry e{};
        e.tag = tags[i];
        e.count = counts[i];
        e.type = types[i];
        if (total <= 4u) {
            memcpy(e.data.value, datas[i], total);
        } else {
            if (data_pos > effective_cap - data_start) return 0u;
            const size_t aligned_pos = (data_pos + 7u) & ~static_cast<size_t>(7u);
            if (aligned_pos < data_pos || aligned_pos > effective_cap - data_start) return 0u;
            data_pos = aligned_pos;
            const size_t rem = effective_cap - data_start - data_pos;
            if (total > rem || total > (SIZE_MAX - 7u)) return 0u;
            const size_t aligned_total = (total + 7u) & ~static_cast<size_t>(7u);
            if (aligned_total > rem) return 0u;
            e.data.offset = static_cast<uint32_t>(data_pos);
            memcpy(out_buf + data_start + data_pos, datas[i], total);
            if (aligned_total > total) {
                memset(out_buf + data_start + data_pos + total, 0, aligned_total - total);
            }
            data_pos += aligned_total;
        }
        memcpy(out_buf + entries_start + i * sizeof(AndroidMetaEntry), &e, sizeof(e));
    }

    /* Sort entries ascending by tag so libcamera_metadata.so FLAG_SORTED binary search works natively */
    for (size_t i = 1u; i < entry_count; ++i) {
        AndroidMetaEntry key{};
        memcpy(&key, out_buf + entries_start + i * sizeof(AndroidMetaEntry), sizeof(key));
        size_t j = i;
        while (j > 0u) {
            AndroidMetaEntry prev{};
            memcpy(&prev, out_buf + entries_start + (j - 1u) * sizeof(AndroidMetaEntry), sizeof(prev));
            if (prev.tag <= key.tag) break;
            memcpy(out_buf + entries_start + j * sizeof(AndroidMetaEntry), &prev, sizeof(prev));
            --j;
        }
        memcpy(out_buf + entries_start + j * sizeof(AndroidMetaEntry), &key, sizeof(key));
    }

    if (data_pos > effective_cap - data_start) return 0u;
    const size_t total_size = (data_start + data_pos + 7u) & ~static_cast<size_t>(7u);
    if (total_size > effective_cap) return 0u;

    AndroidMetaHeader hdr{};
    hdr.size = static_cast<uint32_t>(total_size);
    hdr.version = 1u;
    hdr.flags = 1u; /* FLAG_SORTED */
    hdr.entry_count = static_cast<uint32_t>(entry_count);
    hdr.entry_capacity = static_cast<uint32_t>(entry_count);
    hdr.entries_start = static_cast<uint32_t>(entries_start);
    hdr.data_count = static_cast<uint32_t>(data_pos);
    hdr.data_capacity = static_cast<uint32_t>(data_pos);
    hdr.data_start = static_cast<uint32_t>(data_start);
    hdr.padding = 0u;
    hdr.vendor_id = UINT64_MAX; /* CAMERA_METADATA_INVALID_VENDOR_ID */
    memcpy(out_buf, &hdr, sizeof(hdr));
    return total_size;
}

const char *dijun_aidl_state_name(uint32_t st)
{
    switch (st) {
        case DIJUN_AIDL_STATE_UNINIT:         return "UNINIT";
        case DIJUN_AIDL_STATE_STANDBY_IDLE:   return "STANDBY_IDLE";
        case DIJUN_AIDL_STATE_READY:          return "READY";
        case DIJUN_AIDL_STATE_STREAMING:      return "STREAMING";
        case DIJUN_AIDL_STATE_YIELDED_ROUTEB: return "YIELDED_ROUTEB";
        case DIJUN_AIDL_STATE_FAILED:         return "FAILED";
        default:                              return "UNKNOWN";
    }
}

const char *dijun_aidl_stage_name(uint32_t stage)
{
    switch (stage) {
        case DIJUN_AIDL_STAGE_NONE:               return "none";
        case DIJUN_AIDL_STAGE_CONFIG_LOAD:        return "config_load";
        case DIJUN_AIDL_STAGE_CONFIG_DISABLED:    return "config_disabled";
        case DIJUN_AIDL_STAGE_PROVIDER_LEASE:     return "provider_lease";
        case DIJUN_AIDL_STAGE_BINDER_OPEN:        return "binder_open";
        case DIJUN_AIDL_STAGE_CHECK_SERVICE:      return "check_service";
        case DIJUN_AIDL_STAGE_SET_CALLBACK:       return "set_callback";
        case DIJUN_AIDL_STAGE_GET_VENDOR_TAGS:    return "get_vendor_tags";
        case DIJUN_AIDL_STAGE_GET_CAMERA_IDS:     return "get_camera_ids";
        case DIJUN_AIDL_STAGE_GET_CHARS:          return "get_characteristics";
        case DIJUN_AIDL_STAGE_OPEN_DEVICE:        return "open_device";
        case DIJUN_AIDL_STAGE_CONFIGURE_STREAMS:  return "configure_streams";
        case DIJUN_AIDL_STAGE_CAPTURE_REQUEST:    return "capture_request";
        case DIJUN_AIDL_STAGE_ARBITRATION_YIELD:  return "arbitration_yield";
        case DIJUN_AIDL_STAGE_FRAME_WAIT_TIMEOUT: return "frame_wait_timeout";
        case DIJUN_AIDL_STAGE_STILL_CAPTURE:      return "still_capture";
        default:                                  return "unknown";
    }
}

/* ==================== Os4AidlHalBackend Implementation ==================== */

void dijun_swap_vu_to_uv_scalar(uint8_t *dst, const uint8_t *src, size_t n) noexcept
{
    if (!dst || !src) return;
    size_t i = 0u;
    for (; i + 1u < n; i += 2u) {
        const uint8_t v = src[i];
        const uint8_t u = src[i + 1u];
        dst[i] = u;
        dst[i + 1u] = v;
    }
    if (i < n) {
        dst[i] = src[i];
    }
}

void dijun_swap_vu_to_uv(uint8_t *dst, const uint8_t *src, size_t n) noexcept
{
    if (!dst || !src) return;
    size_t i = 0u;
#if defined(__aarch64__) || defined(__ARM_NEON)
    for (; i + 32u <= n; i += 32u) {
        uint8x16x2_t vu = vld2q_u8(src + i);
        uint8x16x2_t uv;
        uv.val[0] = vu.val[1];
        uv.val[1] = vu.val[0];
        vst2q_u8(dst + i, uv);
    }
#endif
    for (; i + 1u < n; i += 2u) {
        const uint8_t v = src[i];
        const uint8_t u = src[i + 1u];
        dst[i] = u;
        dst[i + 1u] = v;
    }
    if (i < n) {
        dst[i] = src[i];
    }
}

void Os4AidlHalBackend::InitDefaultConfig(struct dijun_aidl_backend_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    copy_str(cfg->control_sock_path, sizeof(cfg->control_sock_path), DIJUN_AIDL_DEFAULT_PROV_SOCK);
    copy_str(cfg->binder_dev_path, sizeof(cfg->binder_dev_path), DIJUN_AIDL_DEFAULT_BINDER_PATH);
    copy_str(cfg->provider_service_name, sizeof(cfg->provider_service_name), DIJUN_AIDL_PROVIDER_SVC_NAME);
    copy_str(cfg->truth_dict_path, sizeof(cfg->truth_dict_path), DIJUN_AIDL_DEFAULT_TRUTH_CONF);
    copy_str(cfg->truth_dict_override_path, sizeof(cfg->truth_dict_override_path), DIJUN_AIDL_OVERRIDE_TRUTH_CONF);
    cfg->lease_timeout_ms = 13000u;
    cfg->yield_budget_ms = DIJUN_AIDL_DEFAULT_YIELD_BUDGET_MS;
    cfg->frame_wait_timeout_ms = DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS;
    cfg->transact_timeout_ms = 0u;
    cfg->allow_sat_0x9002 = true;
    cfg->preview_pipeline_depth = 0u;
    const char *afbc_env = getenv("DIJUN_CAM_AFBC_ZERO_COPY");
    cfg->allow_afbc_zero_copy = (afbc_env && afbc_env[0] == '1' && afbc_env[1] == '\0');
    const char *shd_env = getenv("DIJUN_CAM_ENABLE_0X9004");
    cfg->allow_super_hd_0x9004 = (shd_env && shd_env[0] == '1' && shd_env[1] == '\0');
    /* b000046-r4 P0-2 (NEW-AG): Fail-Closed false by default so first 50MP shutter routes
     * directly onto zero-SIGABRT 4096x3072 HW JPEG. Explicit DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE=1
     * only permits ProbeHighResOpenClUpscaleSupport() to run its isolated OpenCL context probe;
     * it never bypasses the runtime probe inside InitDefaultConfig(). */
    cfg->highres_gpm_upscale_supported = false;
    cfg->night_supernight_stage_timeout_ms = 0u;
    cfg->night_reconnect_budget_ms = 0u;
}

Os4AidlHalBackend::Os4AidlHalBackend()
    : frame_cv_init_(false),
      cb_looper_started_(false),
      cb_looper_stop_flag_(0),
      cb_looper_active_atomic_(0),
      cb_looper_wake_efd_(-1),
      binder_ctx_(this),
      lease_ctx_(this),
      custom_lease_ops_(false),
      lease_sock_fd_(-1),
      camera_count_(0u),
      vendor_tags_(nullptr),
      vendor_tag_count_(0u),
      truth_binding_count_(0u),
      preview_pipe_head_(0u),
      preview_pipe_count_(0u),
      preview_pipe_next_fn_(1u),
      session_next_hal_fn_(1u),
      next_buffer_id_(1ULL),
      latest_cc_valid_(0u),
      video_snap_buf_(nullptr),
      video_snap_cap_(0u),
      video_snap_w_(0u),
      video_snap_h_(0u),
      video_snap_session_handle_(0u),
      video_snap_last_cache_us_(0ULL),
      video_snap_valid_(false),
      tx_buf_(nullptr),
      rx_buf_(nullptr),
      binder_open_(false),
      transport_dead_(false),
      transport_dead_atomic_(0),
      cancel_acquire_atomic_(0),
      acquire_canceled_dirty_atomic_(0),
      active_isolated_workers_atomic_(0u),
      initialized_(false),
      has_cfg_(false),
      active_camera_hbm_(false),
      active_camera_w_(4096u),
      active_camera_h_(3072u),
      active_camera_max_jpeg_size_(DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES),
      last_settings_fps_min_(0),
      last_settings_fps_max_(0),
      active_transact_timeout_override_ms_(0u),
      active_transact_deadline_us_(0ULL),
      session_invalidated_(false),
      super_hd_0x9004_runtime_latched_off_(false),
      normal_highres_8192_gpm_latched_off_(false),
      night_supernight_latched_off_(false),
      hfr_0x0001_runtime_latched_off_(false),
      hfr_overlap_latched_off_(false),
      hfr_consec_error_frames_(0u),
      hfr_batch_index_(0u),
      reconnect_not_before_us_(0ULL),
      active_transact_deferred_(nullptr),
      dps_mgr_(&owned_dps_mgr_),
      deferred_idle_reclaim_pending_(0)
{
    pthread_mutex_init(&io_mu_, nullptr);
    pthread_rwlock_init(&binder_rwlock_, nullptr);
    pthread_mutex_init(&binder_tid_mu_, nullptr);
    pthread_mutex_init(&map_mu_, nullptr);
    pthread_mutex_init(&video_snap_mu_, nullptr);
    pthread_mutex_init(&mu_, nullptr);
    memset(&cb_looper_thread_, 0, sizeof(cb_looper_thread_));
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) == 0) {
        (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        if (pthread_cond_init(&frame_cv_, &cattr) == 0) {
            frame_cv_init_ = true;
        }
        pthread_condattr_destroy(&cattr);
    }
    if (!frame_cv_init_) {
        (void)pthread_cond_init(&frame_cv_, nullptr);
        frame_cv_init_ = true;
    }

    InitDefaultConfig(&cfg_);
    memset(&binder_ops_, 0, sizeof(binder_ops_));
    binder_ops_.open_binder = &Os4AidlHalBackend::DefaultOpenBinder;
    binder_ops_.close_binder = &Os4AidlHalBackend::DefaultCloseBinder;
    binder_ops_.transact = &Os4AidlHalBackend::DefaultTransact;
    binder_ops_.acquire_handle = &Os4AidlHalBackend::DefaultAcquireHandle;
    binder_ops_.release_handle = &Os4AidlHalBackend::DefaultReleaseHandle;
    binder_ops_.pump_callbacks = &Os4AidlHalBackend::DefaultPumpCallbacks;
    binder_ops_.now_us = &Os4AidlHalBackend::DefaultNowUs;

    lease_ops_.request = &Os4AidlHalBackend::DefaultLeaseRequest;
    memset(&cb_sink_, 0, sizeof(cb_sink_));
    linux_binder_.fd = -1;
    linux_binder_.mmap_base = nullptr;
    linux_binder_.mmap_size = 0u;
    memset(linux_binder_.looper_tids, 0, sizeof(linux_binder_.looper_tids));
    linux_binder_.looper_tid_count = 0u;
    memset(linux_binder_.dirty_tids, 0, sizeof(linux_binder_.dirty_tids));
    linux_binder_.dirty_tid_count = 0u;
    linux_binder_.dirty_tids_overflow = false;

    memset(&diag_, 0, sizeof(diag_));
    diag_.state = DIJUN_AIDL_STATE_UNINIT;
    diag_.torch_single_writer_guarded = true;
    diag_.route_zoom_x100 = 100u;
    diag_.active_rel_zoom_x100 = 100u;
    diag_.video_pixel_format = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    diag_.video_dataspace = DIJUN_HAL_DATASPACE_BT709;
    diag_.video_chroma_order = DIJUN_AIDL_CHROMA_UV_YCBCR;

    memset(cameras_, 0, sizeof(cameras_));
    memset(truth_bindings_, 0, sizeof(truth_bindings_));
    memset(configured_streams_, 0, sizeof(configured_streams_));
    memset(&last_stream_cfg_, 0, sizeof(last_stream_cfg_));
    memset(inflight_frames_, 0, sizeof(inflight_frames_));
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
        inflight_frames_[i].release_fence_fd = -1;
    }
    memset(preview_pipe_, 0, sizeof(preview_pipe_));
    memset(hbm_pool_, 0, sizeof(hbm_pool_));
    memset(&latest_hw_meta_, 0, sizeof(latest_hw_meta_));
    latest_cc_gains_[0] = latest_cc_gains_[1] = latest_cc_gains_[2] = latest_cc_gains_[3] = 1.0f;

    tx_buf_ = static_cast<uint8_t *>(malloc(DIJUN_AIDL_MAX_PARCEL_BYTES));
    rx_buf_ = static_cast<uint8_t *>(malloc(DIJUN_AIDL_MAX_PARCEL_BYTES));
}

Os4AidlHalBackend::~Os4AidlHalBackend()
{
    SetCallbackSink(nullptr);
    Shutdown();
    free(vendor_tags_);
    vendor_tags_ = nullptr;
    free(tx_buf_);
    tx_buf_ = nullptr;
    free(rx_buf_);
    rx_buf_ = nullptr;
    if (frame_cv_init_) {
        pthread_cond_destroy(&frame_cv_);
        frame_cv_init_ = false;
    }
    pthread_mutex_destroy(&mu_);
    ClearVideoSnapshotCache(true);
    pthread_mutex_destroy(&video_snap_mu_);
    pthread_mutex_destroy(&map_mu_);
    pthread_mutex_destroy(&binder_tid_mu_);
    pthread_rwlock_destroy(&binder_rwlock_);
    pthread_mutex_destroy(&io_mu_);
}

void Os4AidlHalBackend::SetTransportOps(const struct dijun_aidl_binder_ops *ops, void *ctx)
{
    pthread_mutex_lock(&io_mu_);
    pthread_mutex_lock(&mu_);
    if (ops) {
        binder_ops_ = *ops;
        binder_ctx_ = ctx;
    } else {
        binder_ops_.open_binder = &Os4AidlHalBackend::DefaultOpenBinder;
        binder_ops_.close_binder = &Os4AidlHalBackend::DefaultCloseBinder;
        binder_ops_.transact = &Os4AidlHalBackend::DefaultTransact;
        binder_ops_.acquire_handle = &Os4AidlHalBackend::DefaultAcquireHandle;
        binder_ops_.release_handle = &Os4AidlHalBackend::DefaultReleaseHandle;
        binder_ops_.pump_callbacks = &Os4AidlHalBackend::DefaultPumpCallbacks;
        binder_ops_.now_us = &Os4AidlHalBackend::DefaultNowUs;
        binder_ctx_ = this;
    }
    pthread_mutex_unlock(&mu_);
    pthread_mutex_unlock(&io_mu_);
}

void Os4AidlHalBackend::SetLeaseOps(const struct dijun_aidl_lease_ops *ops, void *ctx)
{
    pthread_mutex_lock(&io_mu_);
    pthread_mutex_lock(&mu_);
    if (ops && ops->request) {
        lease_ops_ = *ops;
        lease_ctx_ = ctx;
        custom_lease_ops_ = true;
    } else {
        lease_ops_.request = &Os4AidlHalBackend::DefaultLeaseRequest;
        lease_ctx_ = this;
        custom_lease_ops_ = false;
    }
    pthread_mutex_unlock(&mu_);
    pthread_mutex_unlock(&io_mu_);
}

void Os4AidlHalBackend::SetCallbackSink(const struct dijun_aidl_callback_sink *sink)
{
    pthread_mutex_lock(&mu_);
    if (sink) {
        cb_sink_ = *sink;
    } else {
        memset(&cb_sink_, 0, sizeof(cb_sink_));
    }
    pthread_mutex_unlock(&mu_);
}

uint64_t Os4AidlHalBackend::NowUs() const
{
    if (binder_ops_.now_us) {
        return binder_ops_.now_us(binder_ctx_);
    }
    return DefaultNowUs(nullptr);
}

void Os4AidlHalBackend::LatchFailLocked(enum dijun_aidl_fail_stage stage, int err, const char *reason)
{
    diag_.state = DIJUN_AIDL_STATE_FAILED;
    diag_.fail_stage = stage;
    diag_.last_errno = (err < 0) ? -err : err;
    copy_str(diag_.reason, sizeof(diag_.reason), (reason && reason[0]) ? reason : dijun_aidl_stage_name(stage));
}

bool Os4AidlHalBackend::IsLeasePeerBrokenLocked() const
{
    if (custom_lease_ops_) return false;
    if (lease_sock_fd_ < 0) return diag_.provider_lease_id != 0ULL;
    struct pollfd pfd{};
    pfd.fd = lease_sock_fd_;
    pfd.events = POLLIN;
    int pr = poll(&pfd, 1, 0);
    if (pr < 0) return true;
    if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
        return true;
    }
    return false;
}

bool Os4AidlHalBackend::IsTransportBrokenLocked() const
{
    if (transport_dead_ || session_invalidated_ || !initialized_ || !binder_open_) return true;
    if (IsLeasePeerBrokenLocked()) return true;
    return false;
}

int Os4AidlHalBackend::AcquireProviderLeaseIo(uint32_t budget_ms_override)
{
    static constexpr uint32_t kLeaseRetryIntervalMs = 150u;
    static constexpr uint32_t kLeaseRetryBudgetMs   = 3000u;
    const auto is_transient_lease_busy = [](const char *r) -> bool {
        if (!r) return false;
        /* Accept both -EAGAIN (-11) during STOPPING/BACKOFF and -ECHILD (-10) when ACQUIRE
         * observes a freshly crashed critical provider before SIGCHLD tick transitions state. */
        if (strncmp(r, "ERR -11 ", 8u) != 0 && strncmp(r, "ERR -10 ", 8u) != 0) return false;
        const char *st = r + 8u;
        return (strcmp(st, "STOPPING") == 0 ||
                strcmp(st, "BACKOFF") == 0 ||
                strncmp(st, "STOPPING ", 9u) == 0 ||
                strncmp(st, "BACKOFF ", 8u) == 0);
    };
    const auto sleep_ms_bounded = [this](uint32_t ms) {
        uint32_t rem_total = ms;
        while (rem_total > 0u && !IsAcquireCanceled()) {
            const uint32_t chunk = (rem_total > 20u) ? 20u : rem_total;
            struct timespec req{};
            req.tv_sec = static_cast<time_t>(chunk / 1000u);
            req.tv_nsec = static_cast<long>((chunk % 1000u) * 1000000u);
            struct timespec rem{};
            while (nanosleep(&req, &rem) < 0 && errno == EINTR) {
                if (IsAcquireCanceled()) return;
                req = rem;
            }
            rem_total -= chunk;
        }
    };

    if (IsAcquireCanceled()) {
        return -ECANCELED;
    }

    const uint32_t base_req_timeout_ms = cfg_.lease_timeout_ms ? cfg_.lease_timeout_ms : 13000u;
    const uint32_t eff_retry_budget_ms =
        (budget_ms_override > 0u && budget_ms_override < kLeaseRetryBudgetMs)
            ? budget_ms_override
            : kLeaseRetryBudgetMs;
    const uint32_t eff_retry_interval_ms =
        (budget_ms_override > 0u && budget_ms_override < 500u) ? 25u : kLeaseRetryIntervalMs;
    const uint64_t retry_t0_us = NowUs();
    uint32_t waited_ms = 0u;
    char resp[256];
    const auto compute_attempt_timeout = [&](uint64_t *out_spent_ms) -> uint32_t {
        const uint64_t now_us = NowUs();
        const uint64_t elapsed_ms = (now_us >= retry_t0_us) ? ((now_us - retry_t0_us) / 1000ULL) : 0ULL;
        const uint64_t spent_ms = (elapsed_ms > waited_ms) ? elapsed_ms : waited_ms;
        if (out_spent_ms) *out_spent_ms = spent_ms;
        if (budget_ms_override == 0u) return base_req_timeout_ms;
        if (spent_ms >= budget_ms_override) return 0u;
        const uint32_t rem = static_cast<uint32_t>(budget_ms_override - spent_ms);
        return (rem < base_req_timeout_ms) ? rem : base_req_timeout_ms;
    };

    if (custom_lease_ops_) {
        if (!lease_ops_.request) return -EINVAL;
        for (;;) {
            if (IsAcquireCanceled()) {
                return -ECANCELED;
            }
            uint64_t spent_before = 0ULL;
            const uint32_t attempt_timeout_ms = compute_attempt_timeout(&spent_before);
            if (budget_ms_override > 0u && attempt_timeout_ms == 0u) {
                pthread_mutex_lock(&mu_);
                copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), "lease_budget_exceeded");
                LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ETIMEDOUT, "cam_provider_v1_acquire_budget_exceeded");
                pthread_mutex_unlock(&mu_);
                return -ETIMEDOUT;
            }
            memset(resp, 0, sizeof(resp));
            int rc = lease_ops_.request(
                cfg_.control_sock_path,
                "ACQUIRE xring_cam_host",
                resp,
                sizeof(resp),
                attempt_timeout_ms,
                lease_ctx_);
            if (rc == -ECANCELED || IsAcquireCanceled()) {
                return -ECANCELED;
            }
            if (rc != 0) {
                pthread_mutex_lock(&mu_);
                copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), "lease_ipc_failed");
                LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, rc, "cam_provider_v1_acquire_ipc_failed");
                pthread_mutex_unlock(&mu_);
                return rc;
            }
            if (strncmp(resp, "OK ", 3u) == 0) {
                pthread_mutex_lock(&mu_);
                copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
                const char *lid_p = strstr(resp, "lease=");
                diag_.provider_lease_id = lid_p ? static_cast<uint64_t>(strtoull(lid_p + 6u, nullptr, 10)) : 1ULL;
                diag_.lease_keepalive_active = true;
                pthread_mutex_unlock(&mu_);
                return 0;
            }
            if (is_transient_lease_busy(resp)) {
                const uint64_t now_us = NowUs();
                const uint64_t elapsed_ms = (now_us >= retry_t0_us) ? ((now_us - retry_t0_us) / 1000ULL) : 0ULL;
                const uint64_t spent_ms = (elapsed_ms > waited_ms) ? elapsed_ms : waited_ms;
                if (spent_ms >= eff_retry_budget_ms) {
                    pthread_mutex_lock(&mu_);
                    copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
                    LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ETIMEDOUT, resp);
                    pthread_mutex_unlock(&mu_);
                    return -ETIMEDOUT;
                }
                const uint32_t rem_ms = static_cast<uint32_t>(eff_retry_budget_ms - spent_ms);
                const uint32_t step_ms = (rem_ms < eff_retry_interval_ms) ? rem_ms : eff_retry_interval_ms;
                sleep_ms_bounded(step_ms);
                waited_ms += step_ms;
                continue;
            }
            pthread_mutex_lock(&mu_);
            copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
            LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -EIO, resp);
            pthread_mutex_unlock(&mu_);
            return -EIO;
        }
    }

    /* Production path: open PERSISTENT SOCK_SEQPACKET bound-lease connection so
     * cam_provider_sidecar_ctrl NEVER sees EOF / premature 30s idle teardown! */
    int old_lfd = -1;
    pthread_mutex_lock(&mu_);
    old_lfd = lease_sock_fd_;
    lease_sock_fd_ = -1;
    pthread_mutex_unlock(&mu_);
    if (old_lfd >= 0) {
        close(old_lfd);
    }
    if (!is_safe_abs_path(cfg_.control_sock_path)) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -EINVAL, "invalid_control_sock_path");
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const size_t slen = strlen(cfg_.control_sock_path);
    if (slen >= sizeof(addr.sun_path)) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ENAMETOOLONG, "cam_provider_v1_path_too_long");
        pthread_mutex_unlock(&mu_);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, cfg_.control_sock_path, slen + 1u);

    for (;;) {
        if (IsAcquireCanceled()) {
            return -ECANCELED;
        }
        uint64_t spent_before = 0ULL;
        const uint32_t attempt_timeout_ms = compute_attempt_timeout(&spent_before);
        if (budget_ms_override > 0u && attempt_timeout_ms == 0u) {
            pthread_mutex_lock(&mu_);
            copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), "lease_budget_exceeded");
            LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ETIMEDOUT, "cam_provider_v1_acquire_budget_exceeded");
            pthread_mutex_unlock(&mu_);
            return -ETIMEDOUT;
        }
        memset(resp, 0, sizeof(resp));
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            int e = -errno;
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, e, "cam_provider_v1_socket_failed");
            pthread_mutex_unlock(&mu_);
            return e;
        }
        if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
            int e = -errno;
            close(fd);
            pthread_mutex_lock(&mu_);
            copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), "lease_connect_failed");
            LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, e, "cam_provider_v1_connect_failed");
            pthread_mutex_unlock(&mu_);
            return e;
        }

        int rc = seqpacket_exchange_on_fd(
            fd, "ACQUIRE xring_cam_host", resp, sizeof(resp), attempt_timeout_ms, &cancel_acquire_atomic_);
        if (rc == -ECANCELED) {
            close(fd);
            __atomic_store_n(&acquire_canceled_dirty_atomic_, 1, __ATOMIC_RELEASE);
            ReclaimProviderStackIo(/*force=*/true, 60u);
            return -ECANCELED;
        }
        if (rc != 0) {
            close(fd);
            pthread_mutex_lock(&mu_);
            copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), "lease_ipc_failed");
            LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, rc, "cam_provider_v1_acquire_ipc_failed");
            pthread_mutex_unlock(&mu_);
            return rc;
        }

        if (strncmp(resp, "OK ", 3u) == 0) {
            __atomic_store_n(&acquire_canceled_dirty_atomic_, 0, __ATOMIC_RELEASE);
            pthread_mutex_lock(&mu_);
            copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
            const char *lid_p = strstr(resp, "lease=");
            diag_.provider_lease_id = lid_p ? static_cast<uint64_t>(strtoull(lid_p + 6u, nullptr, 10)) : 1ULL;
            lease_sock_fd_ = fd; /* KEEP OPEN for persistent bound lease keepalive! */
            diag_.lease_keepalive_active = true;
            pthread_mutex_unlock(&mu_);
            return 0;
        }

        close(fd);
        if (is_transient_lease_busy(resp)) {
            const uint64_t now_us = NowUs();
            const uint64_t elapsed_ms = (now_us >= retry_t0_us) ? ((now_us - retry_t0_us) / 1000ULL) : 0ULL;
            const uint64_t spent_ms = (elapsed_ms > waited_ms) ? elapsed_ms : waited_ms;
            if (spent_ms >= eff_retry_budget_ms) {
                pthread_mutex_lock(&mu_);
                copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
                LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ETIMEDOUT, resp);
                pthread_mutex_unlock(&mu_);
                return -ETIMEDOUT;
            }
            const uint32_t rem_ms = static_cast<uint32_t>(eff_retry_budget_ms - spent_ms);
            const uint32_t step_ms = (rem_ms < eff_retry_interval_ms) ? rem_ms : eff_retry_interval_ms;
            sleep_ms_bounded(step_ms);
            waited_ms += step_ms;
            continue;
        }

        pthread_mutex_lock(&mu_);
        copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
        LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -EIO, resp);
        pthread_mutex_unlock(&mu_);
        return -EIO;
    }
}

void Os4AidlHalBackend::ReleaseProviderLeaseIo()
{
    pthread_mutex_lock(&mu_);
    const uint64_t lid = diag_.provider_lease_id;
    const uint64_t dl_us = active_transact_deadline_us_;
    diag_.provider_lease_id = 0ULL;
    diag_.lease_keepalive_active = false;
    int lfd = -1;
    if (!custom_lease_ops_) {
        lfd = lease_sock_fd_;
        lease_sock_fd_ = -1;
    }
    pthread_mutex_unlock(&mu_);

    if (custom_lease_ops_) {
        if (lid != 0ULL && lease_ops_.request) {
            uint32_t rel_to = 1000u;
            if (dl_us > 0ULL) {
                const uint32_t rem = remaining_deadline_ms(NowUs(), dl_us);
                if (rem == 0u) return;
                if (rem < rel_to) rel_to = rem;
            }
            char cmd[64];
            char resp[160];
            snprintf(cmd, sizeof(cmd), "RELEASE %llu", static_cast<unsigned long long>(lid));
            (void)lease_ops_.request(cfg_.control_sock_path, cmd, resp, sizeof(resp), rel_to, lease_ctx_);
        }
        return;
    }

    if (lfd >= 0) {
        if (lid != 0ULL) {
            uint32_t rel_to = 500u;
            bool skip_ipc = false;
            if (dl_us > 0ULL) {
                const uint32_t rem = remaining_deadline_ms(NowUs(), dl_us);
                if (rem == 0u) {
                    skip_ipc = true;
                } else if (rem < rel_to) {
                    rel_to = rem;
                }
            }
            if (!skip_ipc) {
                char cmd[64];
                char resp[160];
                snprintf(cmd, sizeof(cmd), "RELEASE %llu", static_cast<unsigned long long>(lid));
                (void)seqpacket_exchange_on_fd(lfd, cmd, resp, sizeof(resp), rel_to);
            }
        }
        close(lfd);
    }
}

void Os4AidlHalBackend::ReclaimProviderStackIo(bool force, uint32_t budget_ms)
{
    if (custom_lease_ops_) {
        __atomic_store_n(&acquire_canceled_dirty_atomic_, 0, __ATOMIC_RELEASE);
        return;
    }
    char sock_path[sizeof(cfg_.control_sock_path)];
    pthread_mutex_lock(&mu_);
    copy_str(sock_path, sizeof(sock_path), cfg_.control_sock_path);
    pthread_mutex_unlock(&mu_);
    if (!is_safe_abs_path(sock_path)) return;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const size_t slen = strlen(sock_path);
    if (slen >= sizeof(addr.sun_path)) return;
    memcpy(addr.sun_path, sock_path, slen + 1u);

    const uint64_t t0_us = NowUs();
    const uint64_t budget_us = static_cast<uint64_t>(budget_ms ? budget_ms : 80u) * 1000ULL;
    const uint64_t deadline_us = t0_us + budget_us;
    const char *cmd = force ? "RECLAIM FORCE" : "RECLAIM";

    for (;;) {
        const uint32_t rem_total_ms = remaining_deadline_ms(NowUs(), deadline_us);
        if (rem_total_ms == 0u) return;
        const uint32_t rem_ms = (rem_total_ms > 50u) ? 50u : rem_total_ms;
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) return;
        if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
            close(fd);
            return;
        }
        char resp[160];
        memset(resp, 0, sizeof(resp));
        int rc = seqpacket_exchange_on_fd(fd, cmd, resp, sizeof(resp), rem_ms);
        close(fd);
        if (rc != 0) return;
        if (strncmp(resp, "OK IDLE", 7u) == 0 || strncmp(resp, "OK BACKOFF", 10u) == 0) {
            __atomic_store_n(&acquire_canceled_dirty_atomic_, 0, __ATOMIC_RELEASE);
            return;
        }
        if (strncmp(resp, "OK STOPPING", 11u) != 0) {
            if (force) {
                __atomic_store_n(&acquire_canceled_dirty_atomic_, 0, __ATOMIC_RELEASE);
            }
            return;
        }
        if (remaining_deadline_ms(NowUs(), deadline_us) == 0u) {
            return;
        }
        struct timespec req{};
        req.tv_sec = 0;
        req.tv_nsec = 5000000L;
        (void)nanosleep(&req, nullptr);
    }
}

int Os4AidlHalBackend::SendLeaseHeartbeat()
{
    pthread_mutex_lock(&io_mu_);
    if (custom_lease_ops_) {
        char resp[160];
        memset(resp, 0, sizeof(resp));
        int rc = lease_ops_.request
                     ? lease_ops_.request(cfg_.control_sock_path, "HEARTBEAT", resp, sizeof(resp), 1000u, lease_ctx_)
                     : -EINVAL;
        pthread_mutex_lock(&mu_);
        if (rc == 0 && strncmp(resp, "OK ", 3u) == 0) {
            ++diag_.lease_heartbeats_ok;
            pthread_mutex_unlock(&mu_);
            pthread_mutex_unlock(&io_mu_);
            return 0;
        }
        SetTransportDeadLocked(true);
        pthread_mutex_unlock(&mu_);
        pthread_mutex_unlock(&io_mu_);
        return (rc != 0) ? rc : -EPIPE;
    }

    if (lease_sock_fd_ < 0) {
        pthread_mutex_lock(&mu_);
        SetTransportDeadLocked(true);
        pthread_mutex_unlock(&mu_);
        pthread_mutex_unlock(&io_mu_);
        return -EPIPE;
    }
    char resp[160];
    memset(resp, 0, sizeof(resp));
    int rc = seqpacket_exchange_on_fd(lease_sock_fd_, "HEARTBEAT", resp, sizeof(resp), 1000u);
    pthread_mutex_lock(&mu_);
    if (rc == 0 && strncmp(resp, "OK ", 3u) == 0) {
        ++diag_.lease_heartbeats_ok;
        copy_str(diag_.provider_status_line, sizeof(diag_.provider_status_line), resp);
        pthread_mutex_unlock(&mu_);
        pthread_mutex_unlock(&io_mu_);
        return 0;
    }
    SetTransportDeadLocked(true);
    diag_.lease_keepalive_active = false;
    pthread_mutex_unlock(&mu_);
    pthread_mutex_unlock(&io_mu_);
    return (rc != 0) ? rc : -EPIPE;
}

int Os4AidlHalBackend::OpenBinderTransportIo()
{
    if (!binder_ops_.open_binder) return -EINVAL;
    int rc = binder_ops_.open_binder(cfg_.binder_dev_path, binder_ctx_);
    pthread_mutex_lock(&mu_);
    if (rc != 0) {
        LatchFailLocked(DIJUN_AIDL_STAGE_BINDER_OPEN, rc, "isolated_binderfs_open_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }
    binder_open_ = true;
    SetTransportDeadLocked(false);
    session_invalidated_ = false;
    pthread_mutex_unlock(&mu_);
    /* Start dedicated resident Linux Binder Callback Looper thread when using default Linux Binder */
    if (binder_ops_.pump_callbacks == &Os4AidlHalBackend::DefaultPumpCallbacks &&
        binder_ctx_ == this) {
        StartCallbackLooperIo();
    }
    return 0;
}

void Os4AidlHalBackend::CloseBinderTransportIo()
{
    CloseActiveSessionIo();
    ClosePostProcServiceIo();
    CloseAllDeviceHandlesIo();
    StopCallbackLooperIo();
    pthread_mutex_lock(&mu_);
    FreeOwnedHbmSlotsLocked();
    const uint32_t ph = diag_.provider_handle;
    const uint32_t ah = diag_.allocator_handle;
    const uint32_t bgh = diag_.bgservice_handle;
    const bool dead = transport_dead_;
    diag_.provider_handle = 0u;
    diag_.allocator_handle = 0u;
    diag_.bgservice_handle = 0u;
    diag_.bgservice_registered = false;
    const bool was_open = binder_open_;
    binder_open_ = false;
    session_invalidated_ = false;
    pthread_mutex_unlock(&mu_);

    if (!dead && ph != 0u) {
        (void)ClearDeathNotificationIo(ph, kDeathCookieProvider);
    }

    if (bgh != 0u && bgh != ph && bgh != ah && binder_ops_.release_handle) {
        (void)binder_ops_.release_handle(bgh, binder_ctx_);
    }
    if (ah != 0u && ah != ph && binder_ops_.release_handle) {
        (void)binder_ops_.release_handle(ah, binder_ctx_);
    }
    if (ph != 0u && binder_ops_.release_handle) {
        (void)binder_ops_.release_handle(ph, binder_ctx_);
    }
    const bool has_live_linux_fd = (binder_ops_.close_binder == &Os4AidlHalBackend::DefaultCloseBinder &&
                                    binder_ctx_ == this &&
                                    linux_binder_.fd >= 0);
    if ((was_open || has_live_linux_fd) && binder_ops_.close_binder) {
        binder_ops_.close_binder(binder_ctx_);
    }
}

void Os4AidlHalBackend::StartCallbackLooperIo()
{
    if (cb_looper_started_) return;
    pthread_rwlock_rdlock(&binder_rwlock_);
    const int bfd = linux_binder_.fd;
    pthread_rwlock_unlock(&binder_rwlock_);
    if (bfd < 0) return;

    int wefd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wefd < 0) return;

    cb_looper_wake_efd_ = wefd;
    __atomic_store_n(&cb_looper_stop_flag_, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&cb_looper_active_atomic_, 1, __ATOMIC_RELEASE);
    if (pthread_create(&cb_looper_thread_, nullptr, &Os4AidlHalBackend::CallbackLooperThreadEntry, this) != 0) {
        __atomic_store_n(&cb_looper_active_atomic_, 0, __ATOMIC_RELEASE);
        close(cb_looper_wake_efd_);
        cb_looper_wake_efd_ = -1;
        return;
    }
    cb_looper_started_ = true;
    pthread_mutex_lock(&mu_);
    diag_.cb_looper_active = true;
    pthread_mutex_unlock(&mu_);
}

void Os4AidlHalBackend::StopCallbackLooperIo()
{
    if (!cb_looper_started_) return;
    __atomic_store_n(&cb_looper_stop_flag_, 1, __ATOMIC_RELEASE);
    if (cb_looper_wake_efd_ >= 0) {
        const uint64_t one = 1ULL;
        (void)write(cb_looper_wake_efd_, &one, sizeof(one));
    }
    (void)pthread_join(cb_looper_thread_, nullptr);
    memset(&cb_looper_thread_, 0, sizeof(cb_looper_thread_));
    cb_looper_started_ = false;
    __atomic_store_n(&cb_looper_active_atomic_, 0, __ATOMIC_RELEASE);
    if (cb_looper_wake_efd_ >= 0) {
        close(cb_looper_wake_efd_);
        cb_looper_wake_efd_ = -1;
    }
    pthread_mutex_lock(&mu_);
    diag_.cb_looper_active = false;
    pthread_mutex_unlock(&mu_);
}

void *Os4AidlHalBackend::CallbackLooperThreadEntry(void *arg)
{
    auto *self = static_cast<Os4AidlHalBackend *>(arg);
    if (self) {
        self->RunCallbackLooperThread();
    }
    return nullptr;
}

void Os4AidlHalBackend::ReleaseHbmCachedMap(HbmCachedMap *cm)
{
    if (!cm) return;
    bool should_destroy = false;
    pthread_mutex_lock(&mu_);
    if (cm->refs > 0u) {
        --cm->refs;
        if (cm->refs == 0u) {
            should_destroy = true;
        }
    }
    pthread_mutex_unlock(&mu_);
    if (should_destroy) {
        if (cm->mapped_ptr && cm->mapped_size > 0u) {
            munmap(cm->mapped_ptr, cm->mapped_size);
        }
        if (cm->owns_fd && cm->dmabuf_fd >= 0) {
            close(cm->dmabuf_fd);
        }
        free(cm);
    }
}

void Os4AidlHalBackend::FreeOwnedHbmSlotsLocked()
{
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (!hbm_pool_[i].in_use) continue;
        if (hbm_pool_[i].owns_fds) {
            HbmCachedMap *cm = hbm_pool_[i].cached_map;
            hbm_pool_[i].cached_map = nullptr;
            if (cm) {
                if (cm->refs > 0u) --cm->refs;
                if (cm->refs == 0u) {
                    if (cm->mapped_ptr && cm->mapped_size > 0u) {
                        munmap(cm->mapped_ptr, cm->mapped_size);
                    }
                    if (cm->owns_fd && cm->dmabuf_fd >= 0) {
                        close(cm->dmabuf_fd);
                    }
                    free(cm);
                }
            } else if (hbm_pool_[i].dmabuf_fd >= 0) {
                close(hbm_pool_[i].dmabuf_fd);
            }
            if (hbm_pool_[i].attr_fd >= 0 && hbm_pool_[i].attr_fd != hbm_pool_[i].dmabuf_fd) {
                close(hbm_pool_[i].attr_fd);
            }
            memset(&hbm_pool_[i], 0, sizeof(hbm_pool_[i]));
            hbm_pool_[i].dmabuf_fd = -1;
            hbm_pool_[i].attr_fd = -1;
        }
    }
    uint32_t active_allocs = 0u;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (hbm_pool_[i].in_use && hbm_pool_[i].is_alloc_slot) {
            ++active_allocs;
        }
    }
    diag_.alloc_buffers_active = active_allocs;
}

void Os4AidlHalBackend::ClearInflightFramesLocked()
{
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
        if (inflight_frames_[i].release_fence_fd >= 0) {
            close(inflight_frames_[i].release_fence_fd);
        }
        memset(&inflight_frames_[i], 0, sizeof(inflight_frames_[i]));
        inflight_frames_[i].release_fence_fd = -1;
    }
}

void Os4AidlHalBackend::ClearPreviewPipelineLocked()
{
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
        if (preview_pipe_[i].active &&
            preview_pipe_[i].alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
            hbm_pool_[preview_pipe_[i].alloc_slot_idx].in_use &&
            hbm_pool_[preview_pipe_[i].alloc_slot_idx].buffer_id == preview_pipe_[i].req_buffer_id) {
            hbm_pool_[preview_pipe_[i].alloc_slot_idx].checked_out = false;
        }
    }
    memset(preview_pipe_, 0, sizeof(preview_pipe_));
    preview_pipe_head_ = 0u;
    preview_pipe_count_ = 0u;
}

uint32_t Os4AidlHalBackend::ResolveTransactTimeoutMsLocked(uint32_t code) const
{
    if (active_transact_timeout_override_ms_ > 0u) {
        return active_transact_timeout_override_ms_;
    }
    if (cfg_.transact_timeout_ms > 0u) {
        return cfg_.transact_timeout_ms;
    }
    const char *env_to = getenv("DIJUN_CAM_AIDL_TRANSACT_TIMEOUT_MS");
    if (env_to && env_to[0]) {
        int v = atoi(env_to);
        if (v >= 20 && v <= 30000) {
            return static_cast<uint32_t>(v);
        }
    }
    switch (code) {
        case DIJUN_AIDL_TX_SESS_PROC_REQ:
            return DIJUN_AIDL_DEFAULT_PREVIEW_PROC_REQ_TIMEOUT_MS;
        case DIJUN_AIDL_TX_SESS_FLUSH:
        case DIJUN_AIDL_TX_SESS_CLOSE:
            return 1200u;
        case DIJUN_AIDL_TX_DEV_OPEN:
        case DIJUN_AIDL_TX_SESS_CONFIGURE:
            return 5000u;
        default:
            return 3000u;
    }
}

int Os4AidlHalBackend::TransactBoundedIo(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *rep,
    uint32_t default_timeout_ms)
{
    pthread_mutex_lock(&mu_);
    const uint64_t dl_us = active_transact_deadline_us_;
    const uint32_t cfg_to = cfg_.transact_timeout_ms;
    pthread_mutex_unlock(&mu_);

    if (dl_us > 0ULL) {
        const uint32_t step_rem = remaining_deadline_ms(NowUs(), dl_us);
        if (step_rem == 0u) {
            return -ETIMEDOUT;
        }
        const uint32_t orig_to = cfg_to ? cfg_to : default_timeout_ms;
        const uint32_t eff_to = (orig_to > 0u && orig_to < step_rem) ? orig_to : step_rem;
        ScopedTransactTimeoutOverride step_guard(&mu_, &active_transact_timeout_override_ms_, eff_to);
        return binder_ops_.transact(handle, code, flags, req, rep, binder_ctx_);
    }
    return binder_ops_.transact(handle, code, flags, req, rep, binder_ctx_);
}

int Os4AidlHalBackend::CheckAllocatorServiceIo()
{
    pthread_mutex_lock(&mu_);
    const uint32_t ph = diag_.provider_handle;
    pthread_mutex_unlock(&mu_);

    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_ISM_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_string16(&req, DIJUN_AIDL_ALLOCATOR_SVC_NAME)) {
        return -ENOSPC;
    }
    int rc = TransactBoundedIo(0u, DIJUN_AIDL_TX_ISM_CHECK_SERVICE, kBinderFlagAcceptFds, &req, &rep, 3000u);
    if (rc != 0) {
        return rc;
    }
    int32_t exc = 0, serr = 0;
    uint32_t ah = 0u;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
        !dijun_aidl_parcel_read_strong_binder_handle(&rep, &ah) || ah == 0u) {
        return -ENOENT;
    }
    /* Guard against mock IServiceManager returning the provider handle for every lookup */
    if (ah == ph) {
        return -ENOENT;
    }
    /* Verify the remote service actually implements android.hardware.graphics.allocator.IAllocator */
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    int irc = TransactBoundedIo(ah, DIJUN_AIDL_TX_INTERFACE, 0u, &req, &rep, 3000u);
    char iface[128];
    iface[0] = '\0';
    bool iface_ok = (irc == 0) &&
                    dijun_aidl_parcel_read_string16(&rep, iface, sizeof(iface)) &&
                    (strcmp(iface, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR) == 0);
    if (!iface_ok) {
        if (binder_ops_.release_handle) {
            (void)binder_ops_.release_handle(ah, binder_ctx_);
        }
        return (irc == -ETIMEDOUT) ? -ETIMEDOUT : -ENOENT;
    }
    pthread_mutex_lock(&mu_);
    diag_.allocator_handle = ah;
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::RegisterBgServiceCallbackIo()
{
    /* Best-effort registration with stock OS4 in-process IBGService/default
     * (binary-verified from vendor.xiaomi.hardware.aidlbgservice-V1-{ndk,impl}.so):
     *   tx=2 setEventCallback(int32 clientId, IEventCallback cb) -> (status, int32 serverPid)
     * Populates BGServiceWrap::mClientId & callback map so BGService.cpp:278 never blocks 2000ms
     * on pthread_cond_clockwait during still capture. Gracefully degrades if service is absent. */
    pthread_mutex_lock(&mu_);
    const uint32_t ph = diag_.provider_handle;
    const uint32_t ah = diag_.allocator_handle;
    pthread_mutex_unlock(&mu_);

    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_ISM_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_string16(&req, DIJUN_AIDL_BGSERVICE_SVC_NAME)) {
        return -ENOSPC;
    }
    int rc = TransactBoundedIo(0u, DIJUN_AIDL_TX_ISM_CHECK_SERVICE, kBinderFlagAcceptFds, &req, &rep, 3000u);
    if (rc != 0) {
        return rc;
    }
    int32_t exc = 0, serr = 0;
    uint32_t bgh = 0u;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
        !dijun_aidl_parcel_read_strong_binder_handle(&rep, &bgh) || bgh == 0u) {
        return -ENOENT;
    }
    /* Guard against minimal mock IServiceManager returning provider/allocator handle for every lookup */
    if (bgh == ph || (ah != 0u && bgh == ah)) {
        return -ENOENT;
    }
    /* Verify remote binder genuinely implements vendor.xiaomi.hardware.aidlbgservice.IBGService */
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    int irc = TransactBoundedIo(bgh, DIJUN_AIDL_TX_INTERFACE, 0u, &req, &rep, 3000u);
    char iface[128];
    iface[0] = '\0';
    bool iface_ok = (irc == 0) &&
                    dijun_aidl_parcel_read_string16(&rep, iface, sizeof(iface)) &&
                    (strcmp(iface, DIJUN_AIDL_BGSERVICE_DESCRIPTOR) == 0);
    if (!iface_ok) {
        if (binder_ops_.release_handle) {
            (void)binder_ops_.release_handle(bgh, binder_ctx_);
        }
        return (irc == -ETIMEDOUT) ? -ETIMEDOUT : -ENOENT;
    }

    int32_t client_id = static_cast<int32_t>(getpid());
    if (client_id <= 0) client_id = 1;

    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_BGSERVICE_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_i32(&req, client_id) ||
        !dijun_aidl_parcel_write_strong_binder_local(&req, kLocalBgEventCbPtr, kLocalBgEventCbPtr, kVintfStability)) {
        if (binder_ops_.release_handle) {
            (void)binder_ops_.release_handle(bgh, binder_ctx_);
        }
        return -ENOSPC;
    }
    rc = TransactBoundedIo(bgh, DIJUN_AIDL_TX_BGS_SET_EVENT_CB, kBinderFlagAcceptFds, &req, &rep, 3000u);
    exc = 0;
    serr = 0;
    if (rc != 0 || !dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0) {
        if (binder_ops_.release_handle) {
            (void)binder_ops_.release_handle(bgh, binder_ctx_);
        }
        return (rc != 0) ? rc : -EIO;
    }
    int32_t server_pid = 0;
    (void)dijun_aidl_parcel_read_i32(&rep, &server_pid);

    pthread_mutex_lock(&mu_);
    diag_.bgservice_handle = bgh;
    diag_.bgservice_client_id = client_id;
    diag_.bgservice_registered = true;
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::ProbePostProcServiceIo()
{
    /* Binary-verified vendor.xiaomi.hardware.postprocservice-V1-ndk.so:
     *   Descriptor: vendor.xiaomi.hardware.postprocservice.IPostProcService
     *   Hash      : 1099e5955deeaf6e5cfdb7ca38b64d16fef7cbcc (v1)
     *   tx=1 configureSurface(SurfaceInfo, NativeWindow), tx=2 close() */
    pthread_mutex_lock(&mu_);
    const uint32_t ph = diag_.provider_handle;
    const uint32_t ah = diag_.allocator_handle;
    const uint32_t bgh = diag_.bgservice_handle;
    const uint32_t existing = diag_.postproc_handle;
    pthread_mutex_unlock(&mu_);
    if (existing != 0u) return 0;

    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_ISM_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_string16(&req, DIJUN_POSTPROC_SVC_NAME)) {
        return -ENOSPC;
    }
    int rc = TransactBoundedIo(0u, DIJUN_AIDL_TX_ISM_CHECK_SERVICE, kBinderFlagAcceptFds, &req, &rep, 3000u);
    if (rc != 0) return rc;

    int32_t exc = 0, serr = 0;
    uint32_t pph = 0u;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
        !dijun_aidl_parcel_read_strong_binder_handle(&rep, &pph) || pph == 0u) {
        return -ENOENT;
    }
    if (pph == ph || (ah != 0u && pph == ah) || (bgh != 0u && pph == bgh)) {
        return -ENOENT;
    }

    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    int irc = TransactBoundedIo(pph, DIJUN_AIDL_TX_INTERFACE, 0u, &req, &rep, 3000u);
    char iface[128];
    iface[0] = '\0';
    const bool iface_ok = (irc == 0) &&
                          dijun_aidl_parcel_read_string16(&rep, iface, sizeof(iface)) &&
                          (strcmp(iface, DIJUN_POSTPROC_DESCRIPTOR) == 0);
    if (!iface_ok) {
        if (binder_ops_.release_handle) {
            (void)binder_ops_.release_handle(pph, binder_ctx_);
        }
        return (irc == -ETIMEDOUT) ? -ETIMEDOUT : -ENOENT;
    }

    pthread_mutex_lock(&mu_);
    diag_.postproc_handle = pph;
    diag_.postproc_registered = true;
    pthread_mutex_unlock(&mu_);
    return 0;
}

void Os4AidlHalBackend::ClosePostProcServiceIo()
{
    pthread_mutex_lock(&mu_);
    const uint32_t pph = diag_.postproc_handle;
    const bool dead = transport_dead_;
    diag_.postproc_handle = 0u;
    diag_.postproc_registered = false;
    pthread_mutex_unlock(&mu_);
    if (pph == 0u) return;

    if (!dead && tx_buf_ && rx_buf_ && binder_ops_.transact) {
        struct dijun_aidl_parcel_buf req{}, rep{};
        if (dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) &&
            dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) &&
            dijun_aidl_parcel_write_interface_token(&req, DIJUN_POSTPROC_DESCRIPTOR)) {
            (void)TransactBoundedIo(pph, DIJUN_POSTPROC_TX_CLOSE, 0u, &req, &rep, 1200u);
        }
    }
    if (binder_ops_.release_handle) {
        (void)binder_ops_.release_handle(pph, binder_ctx_);
    }
}

void Os4AidlHalBackend::AttachDpsSessionManager(DijunDpsSessionManager *dps_mgr)
{
    pthread_mutex_lock(&mu_);
    dps_mgr_ = dps_mgr ? dps_mgr : &owned_dps_mgr_;
    pthread_mutex_unlock(&mu_);
}

DijunDpsSessionManager *Os4AidlHalBackend::GetDpsSessionManager() noexcept
{
    pthread_mutex_lock(&mu_);
    DijunDpsSessionManager *mgr = dps_mgr_;
    pthread_mutex_unlock(&mu_);
    return mgr;
}

uint32_t Os4AidlHalBackend::ReapExpiredDpsJobs(uint64_t now_ms)
{
    pthread_mutex_lock(&mu_);
    DijunDpsSessionManager *mgr = dps_mgr_;
    pthread_mutex_unlock(&mu_);
    if (!mgr) return 0u;
    const uint64_t eff_ms = (now_ms > 0ULL) ? now_ms : (NowUs() / 1000ULL);
    const uint32_t reaped = mgr->ReapExpiredJobs(eff_ms);
    if (reaped > 0u) {
        pthread_mutex_lock(&mu_);
        diag_.dps_timeouts_reaped += reaped;
        pthread_mutex_unlock(&mu_);
    }
    return reaped;
}

uint32_t Os4AidlHalBackend::ActiveDpsJobCount()
{
    (void)ReapExpiredDpsJobs(0ULL);
    pthread_mutex_lock(&mu_);
    DijunDpsSessionManager *mgr = dps_mgr_;
    pthread_mutex_unlock(&mu_);
    if (!mgr) return 0u;
    struct dijun_dps_stats st{};
    mgr->GetStats(&st);
    return st.current_pending;
}

int Os4AidlHalBackend::ProbePostProcService()
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = ProbePostProcServiceIo();
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::ClosePostProcService()
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    ClosePostProcServiceIo();
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return 0;
}

int Os4AidlHalBackend::NotifyBgServiceRequestCompleted(
    int64_t frame_number,
    const char *image_name,
    uint64_t abs_deadline_us)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = -ENODEV;
    {
        ScopedTransactDeadline bg_dl(&mu_, &active_transact_deadline_us_, abs_deadline_us);
        pthread_mutex_lock(&mu_);
        const uint32_t bgh = diag_.bgservice_handle;
        const bool reg = diag_.bgservice_registered;
        const bool dead = transport_dead_;
        pthread_mutex_unlock(&mu_);

        if (reg && bgh != 0u && !dead && tx_buf_ && rx_buf_ && binder_ops_.transact) {
            struct dijun_aidl_parcel_buf req{}, rep{};
            dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
            dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
            rc = -ENOSPC;
            if (dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_BGSERVICE_DESCRIPTOR) &&
                dijun_aidl_parcel_write_i64(&req, frame_number)) {
                rc = TransactBoundedIo(bgh, DIJUN_BGS_TX_SET_REQ_COMPLETED, 0u, &req, &rep, 1500u);
            }
            if (rc == 0 && image_name && image_name[0]) {
                dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
                dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
                if (dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_BGSERVICE_DESCRIPTOR) &&
                    dijun_aidl_parcel_write_string16(&req, image_name)) {
                    rc = TransactBoundedIo(bgh, DIJUN_BGS_TX_SET_REQ_IMG_NAME, 0u, &req, &rep, 1500u);
                } else {
                    rc = -ENOSPC;
                }
            }
        }
    }
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::AllocateGrallocSlotIo(
    int32_t stream_id,
    uint32_t width,
    uint32_t height,
    int32_t hal_format,
    uint64_t usage,
    size_t *out_pool_idx)
{
    if (out_pool_idx) *out_pool_idx = DIJUN_AIDL_MAX_HBM_POOL;
    pthread_mutex_lock(&mu_);
    const uint32_t ah = diag_.allocator_handle;
    pthread_mutex_unlock(&mu_);
    const bool is_blob_fmt = (hal_format == DIJUN_HAL_PIXEL_FMT_BLOB);
    if (ah == 0u || width < 2u || height < (is_blob_fmt ? 1u : 2u)) {
        return -ENODEV;
    }
    /* Stock android.hardware.graphics.allocator-V2-xring.so enforces:
     *   if (format == HAL_PIXEL_FORMAT_BLOB && height != 1) -> ERROR: Height for format BLOB must be 1. */
    const uint32_t alloc_h = is_blob_fmt ? 1u : height;

    /* Binary-verified BpAllocator::allocate2 (@ allocator_v2_ndk.so 0x9f6c..0xa1ac) &
     * BufferDescriptorInfo::writeToParcel (@ 0x890c..0x8a08):
     *   token(IAllocator) -> i32(1) -> Parcelable(byte[128] name, i32 w, i32 h, i32 layers=1,
     *   i32 fmt, i64 usage, i64 reservedSize=0, ExtendableType[] additionalOptions(0)) -> i32(count=1) */
    uint8_t name128[128];
    memset(name128, 0, sizeof(name128));
    snprintf(reinterpret_cast<char *>(name128), sizeof(name128), "dijun_cam_s%d", stream_id);

    const bool is_preview_or_video =
        (stream_id == DIJUN_AIDL_STREAM_PREVIEW || stream_id == DIJUN_AIDL_STREAM_VIDEO);
    pthread_mutex_lock(&mu_);
    const bool allow_afbc_zc = cfg_.allow_afbc_zero_copy && is_preview_or_video && !is_blob_fmt &&
                               (hal_format != DIJUN_HAL_PIXEL_FMT_RAW16);
    pthread_mutex_unlock(&mu_);

    const int32_t eff_fmt = (hal_format != 0) ? hal_format : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    const uint64_t primary_usage =
        is_blob_fmt
            ? ((usage & ~0x100ULL) | 0x03ULL | 0x20000ULL)
            : (allow_afbc_zc
                   ? ((usage & ~0x33ULL) | 0x20000ULL)
                   : (usage | 0x03ULL /* GRALLOC_USAGE_SW_READ_OFTEN */ | 0x20000ULL /* HW_CAMERA_WRITE */));
    const uint64_t linear_fallback_usage =
        (stream_id == DIJUN_AIDL_STREAM_VIDEO) ? 0x30003ULL : 0x20103ULL;
    const uint64_t fallback_usage = (eff_fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || eff_fmt == DIJUN_HAL_PIXEL_FMT_BLOB)
                                        ? 0x20003ULL
                                        : (allow_afbc_zc
                                               ? ((stream_id == DIJUN_AIDL_STREAM_VIDEO) ? 0x30000ULL : 0x20100ULL)
                                               : linear_fallback_usage);

    struct AllocAttempt {
        int32_t  fmt;
        uint64_t usage;
    };
    AllocAttempt attempts[3];
    size_t attempt_count = 0u;
    attempts[attempt_count++] = {eff_fmt, primary_usage};
    if (fallback_usage != primary_usage) {
        attempts[attempt_count++] = {eff_fmt, fallback_usage};
    }
    /* When MIVI leaves overrideFormat as 0x22 (IMPLEMENTATION_DEFINED) and allocate2()
     * with SW_READ_OFTEN fails, retry once with explicit YCBCR_420_888 (0x23) while
     * preserving HW_VIDEO_ENCODER (0x10000) for VIDEO streams. */
    if (eff_fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
        attempts[attempt_count++] = {DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, linear_fallback_usage};
    }

    int nh_fds[8];
    size_t nh_fd_cnt = 0u;
    int32_t nh_ints[64];
    size_t nh_int_cnt = 0u;
    int32_t alloc_stride = 0;
    int32_t used_fmt = eff_fmt;
    int last_err = -EPROTO;
    bool allocated_ok = false;

    for (size_t attempt = 0u; attempt < attempt_count; ++attempt) {
        const int32_t req_fmt = attempts[attempt].fmt;
        const uint64_t req_usage = attempts[attempt].usage;

        struct dijun_aidl_parcel_buf req{}, rep{};
        dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
        dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);

        size_t bdi_sp = 0u;
        bool ok = dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR) &&
                  dijun_aidl_parcel_write_i32(&req, 1) && /* non-null BufferDescriptorInfo */
                  dijun_aidl_parcel_begin_parcelable(&req, &bdi_sp) &&
                  dijun_aidl_parcel_write_byte_array(&req, name128, sizeof(name128)) &&
                  dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(width)) &&
                  dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(alloc_h)) &&
                  dijun_aidl_parcel_write_i32(&req, 1) && /* layerCount */
                  dijun_aidl_parcel_write_i32(&req, req_fmt) &&
                  dijun_aidl_parcel_write_i64(&req, static_cast<int64_t>(req_usage)) &&
                  dijun_aidl_parcel_write_i64(&req, 0LL) && /* reservedSize */
                  dijun_aidl_parcel_write_i32(&req, 0) &&   /* additionalOptions count = 0 */
                  dijun_aidl_parcel_end_parcelable(&req, bdi_sp) &&
                  dijun_aidl_parcel_write_i32(&req, 1);     /* count = 1 */
        if (!ok) return -ENOSPC;

        int rc = TransactBoundedIo(ah, DIJUN_AIDL_TX_ALLOC_ALLOCATE2, kBinderFlagAcceptFds, &req, &rep, 3000u);
        if (rc != 0) {
            last_err = rc;
            if (is_transport_dead_err(rc) || rc == -ETIMEDOUT) {
                return rc;
            }
            continue;
        }

        auto close_all_rep_fds = [&]() {
            for (size_t fi = 0u; fi < rep.fd_count; ++fi) {
                if (rep.fds[fi] >= 0) {
                    close(rep.fds[fi]);
                    rep.fds[fi] = -1;
                }
            }
        };

        /* Verified reply (@ allocator_v2_ndk.so 0xa188..0xa1ac, 0x9eec..0x9f3c, 0x80f4..0x81f0):
         *   status_header(0) -> i32(non_null=1) -> AllocationResult(i32 stride, NativeHandle[] buffers) */
        int32_t exc = 0, serr = 0, res_non_null = 0;
        size_t res_end = 0u;
        int32_t buf_cnt = 0, nh_non_null = 0;
        for (size_t i = 0u; i < 8u; ++i) nh_fds[i] = -1;
        nh_fd_cnt = 0u;
        memset(nh_ints, 0, sizeof(nh_ints));
        nh_int_cnt = 0u;
        alloc_stride = 0;

        bool parsed = dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) &&
                      exc == 0 &&
                      dijun_aidl_parcel_read_i32(&rep, &res_non_null) &&
                      res_non_null != 0 &&
                      dijun_aidl_parcel_begin_read_parcelable(&rep, &res_end) &&
                      dijun_aidl_parcel_read_i32(&rep, &alloc_stride) &&
                      dijun_aidl_parcel_read_i32(&rep, &buf_cnt) &&
                      buf_cnt >= 1 &&
                      dijun_aidl_parcel_read_i32(&rep, &nh_non_null) &&
                      nh_non_null != 0 &&
                      dijun_aidl_parcel_read_native_handle(&rep, nh_fds, 8u, &nh_fd_cnt, nh_ints, 64u, &nh_int_cnt) &&
                      dijun_aidl_parcel_end_read_parcelable(&rep, res_end);
        if (!parsed || nh_fd_cnt != DIJUN_XRING_HANDLE_NUM_FDS ||
            nh_int_cnt != DIJUN_XRING_HANDLE_NUM_INTS ||
            nh_fds[0] < 0 || nh_fds[1] < 0 ||
            static_cast<uint32_t>(nh_ints[0]) != DIJUN_XRING_HANDLE_MAGIC) {
            close_all_rep_fds();
            last_err = -EPROTO;
            continue;
        }

        /* Close any extra unexpected FDs beyond share_fd & attr_fd */
        for (size_t fi = 0u; fi < rep.fd_count; ++fi) {
            if (rep.fds[fi] >= 0 && rep.fds[fi] != nh_fds[0] && rep.fds[fi] != nh_fds[1]) {
                close(rep.fds[fi]);
            }
        }

        /* Verified against stock mapper.xring.so::get_metadata (@ 0x29e68..0x29e90):
         * +0x48 (nh_ints[13]) bits 0x200/0x400 indicate AFBC/AFRC compression; CPU linear
         * copy-back requires uncompressed linear buffers unless AFBC zero-copy is enabled. */
        const bool is_compressed = ((static_cast<uint32_t>(nh_ints[13]) & 0x600u) != 0u);
        if (is_compressed && !allow_afbc_zc) {
            close(nh_fds[0]);
            if (nh_fds[1] != nh_fds[0]) close(nh_fds[1]);
            nh_fds[0] = nh_fds[1] = -1;
            last_err = -ENOTSUP;
            continue;
        }
        used_fmt = req_fmt;
        allocated_ok = true;
        break;
    }
    if (!allocated_ok) {
        return last_err;
    }

    /* Binary-verified stock XRING private_handle_t layout (allocator-V2-xring.so::make_private_handle @ 0x22158
     * and mapper.xring.so::get_metadata @ 0x29c48..0x2a1b4; nh_ints[k] is at struct offset +0x14 + 4*k):
     *   nh_ints[0]  (+0x14): magic (0x03141592)
     *   nh_ints[1]  (+0x18): width
     *   nh_ints[2]  (+0x1c): height
     *   nh_ints[3]  (+0x20): req_format (NOT stride!)
     *   nh_ints[5..6] (+0x28): producer_usage u64 (NOT size!)
     *   nh_ints[10] (+0x3c): stride in pixels
     *   nh_ints[12] (+0x44): alloc_format high u32 -> bits [8:0] = base internal format
     *                        (0x100=NV12, 0x101=NV21, 0x104=P010, 0x20=RAW16)
     *   nh_ints[13] (+0x48): compression/format flags (bits 0x200|0x400 = AFBC/AFRC)
     *   nh_ints[14] (+0x4c): plane_info[0].offset (p0_off)
     *   nh_ints[15] (+0x50): plane_info[0].byte_stride (p0_stride)
     *   nh_ints[21] (+0x68): plane_info[1].offset (p1_off)
     *   nh_ints[22] (+0x6c): plane_info[1].byte_stride (p1_stride)
     *   nh_ints[35] (+0xa0): size in bytes (ALLOCATION_SIZE) */
    int32_t actual_fmt = used_fmt;
    const uint32_t alloc_base_fmt = static_cast<uint32_t>(nh_ints[12]) & 0x1ffu;
    if (used_fmt == DIJUN_HAL_PIXEL_FMT_BLOB || alloc_base_fmt == 0x21u) {
        actual_fmt = DIJUN_HAL_PIXEL_FMT_BLOB;
    } else if (alloc_base_fmt == 0x101u) {
        actual_fmt = DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP; /* NV21 selected by mali_gralloc_select_format */
    } else if (alloc_base_fmt == 0x100u) {
        actual_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888; /* NV12 */
    } else if (alloc_base_fmt == 0x104u) {
        actual_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_P010; /* P010 */
    }

    const bool is_blob_actual = (actual_fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
    const bool is_16b = (actual_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 || actual_fmt == DIJUN_HAL_PIXEL_FMT_RAW16);
    const uint32_t min_row = is_16b ? (width * 2u) : width;
    uint32_t p0_off = static_cast<uint32_t>(nh_ints[14]);
    uint32_t p0_stride = static_cast<uint32_t>(nh_ints[15]);
    uint32_t p1_off = static_cast<uint32_t>(nh_ints[21]);
    uint32_t p1_stride = static_cast<uint32_t>(nh_ints[22]);
    const uint32_t handle_stride_px = static_cast<uint32_t>(nh_ints[10]);
    const uint32_t handle_size = static_cast<uint32_t>(nh_ints[35]);

    uint32_t stride_bytes = (alloc_stride > 0) ? static_cast<uint32_t>(alloc_stride) : handle_stride_px;
    if (is_16b && stride_bytes < min_row) {
        stride_bytes *= 2u;
    }
    if (p0_stride >= min_row && p0_stride <= min_row * 4u) {
        stride_bytes = p0_stride;
    } else if (stride_bytes < min_row || stride_bytes > min_row * 4u) {
        stride_bytes = min_row;
    }
    p0_stride = stride_bytes;

    struct stat st{};
    uint64_t fd_bytes = 0ULL;
    if (fstat(nh_fds[0], &st) == 0 && st.st_size > 0) {
        fd_bytes = static_cast<uint64_t>(st.st_size);
    }
    const uint64_t min_total = (actual_fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || is_blob_actual)
                                   ? (static_cast<uint64_t>(p0_stride) * alloc_h)
                                   : ((static_cast<uint64_t>(p0_stride) * alloc_h * 3ULL) / 2ULL);
    uint64_t alloc_bytes = handle_size;
    if (alloc_bytes < min_total) alloc_bytes = min_total;
    if (fd_bytes > 0ULL) {
        if (fd_bytes < min_total) {
            dijun_cam_write_diag_line(
                "alloc_gralloc_slot_short_fd: stream=%d %ux%u fmt=0x%x fd_bytes=%llu min_total=%llu handle_size=%u",
                stream_id, width, alloc_h, static_cast<unsigned>(actual_fmt),
                static_cast<unsigned long long>(fd_bytes),
                static_cast<unsigned long long>(min_total),
                handle_size);
        }
        if (fd_bytes >= min_total && (alloc_bytes > fd_bytes || handle_size == 0u)) {
            alloc_bytes = fd_bytes;
        } else if (alloc_bytes > fd_bytes) {
            alloc_bytes = fd_bytes;
        }
    }

    if (static_cast<uint64_t>(p0_off) + static_cast<uint64_t>(p0_stride) * alloc_h > alloc_bytes) {
        p0_off = 0u;
    }

    if (actual_fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || is_blob_actual) {
        p1_off = 0u;
        p1_stride = 0u;
    } else {
        const uint64_t min_p1 = static_cast<uint64_t>(p0_off) + static_cast<uint64_t>(p0_stride) * alloc_h;
        if (p1_off < min_p1 || p1_off >= alloc_bytes) {
            p1_off = static_cast<uint32_t>(min_p1);
        }
        if (p1_stride < min_row || p1_stride > min_row * 4u) {
            p1_stride = p0_stride;
        }
    }

    HbmCachedMap *cm = static_cast<HbmCachedMap *>(calloc(1u, sizeof(HbmCachedMap)));
    if (!cm) {
        close(nh_fds[0]);
        if (nh_fds[1] != nh_fds[0]) close(nh_fds[1]);
        return -ENOMEM;
    }
    cm->dmabuf_fd = nh_fds[0];
    cm->owns_fd = true;
    cm->mapped_ptr = nullptr;
    cm->mapped_size = 0u;
    cm->refs = 1u;

    pthread_mutex_lock(&mu_);
    size_t slot_idx = DIJUN_AIDL_MAX_HBM_POOL;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (!hbm_pool_[i].in_use) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx >= DIJUN_AIDL_MAX_HBM_POOL) {
        pthread_mutex_unlock(&mu_);
        free(cm);
        close(nh_fds[0]);
        if (nh_fds[1] != nh_fds[0]) close(nh_fds[1]);
        return -ENOSPC;
    }
    HbmBufferSlot &sl = hbm_pool_[slot_idx];
    memset(&sl, 0, sizeof(sl));
    sl.in_use = true;
    sl.checked_out = false;
    sl.owns_fds = true;
    sl.has_raw_ints = true;
    sl.is_alloc_slot = true;
    sl.hal_cached = false;
    sl.stream_id = stream_id;
    sl.buffer_id = static_cast<int64_t>(next_buffer_id_++);
    sl.dmabuf_fd = nh_fds[0];
    sl.attr_fd = nh_fds[1];
    sl.width = width;
    sl.height = alloc_h;
    sl.stride = p0_stride;
    sl.hal_format = actual_fmt;
    sl.byte_size = static_cast<uint32_t>(alloc_bytes);
    sl.p0_off = p0_off;
    sl.p0_stride = p0_stride;
    sl.p1_off = p1_off;
    sl.p1_stride = p1_stride;
    memcpy(sl.raw_ints, nh_ints, sizeof(sl.raw_ints));
    sl.cached_map = cm;
    ++diag_.alloc_buffers_allocated;
    ++diag_.alloc_buffers_active;
    pthread_mutex_unlock(&mu_);

    if (out_pool_idx) *out_pool_idx = slot_idx;
    return 0;
}

void Os4AidlHalBackend::PopulateStreamAllocPoolIo()
{
    pthread_mutex_lock(&mu_);
    const uint32_t ah = diag_.allocator_handle;
    const uint32_t cur_op = diag_.active_op_mode;
    const uint64_t alloc_dl_us = active_transact_deadline_us_;
    const uint32_t cfg_tx_to = cfg_.transact_timeout_ms;
    ConfiguredStreamCache snap[DIJUN_AIDL_MAX_STREAMS];
    memcpy(snap, configured_streams_, sizeof(snap));
    pthread_mutex_unlock(&mu_);
    if (ah == 0u) return;

    /* Real XRING MIVI HBM pipelines advertise HalStream.maxBuffers in [4..8]:
     *   - 0x0001 CONSTRAINED_HIGH_SPEED (SlowMo HFR): allocate up to 12 VIDEO slots
     *     (6+12+2+2 = 22 <= DIJUN_AIDL_MAX_HBM_POOL=24) so double-buffered 2x4-frame
     *     pipelined batches sustain 120fps without draining the ISP to 0 every 4 frames.
     *   - 0x8004 VIDEO_STD (1080p60/4K60): allocate 8 VIDEO slots for smooth 4-in-flight
     *     async headroom against encoder jitter.
     *   - Photo/UltraRAW (0x9002/0x900B/0x0000): retain exact 6+6+2+2=16 allocation. */
    constexpr int32_t kPreviewMaxSlots = 6;
    constexpr int32_t kVideoMaxSlotsDefault = 6;
    constexpr int32_t kVideoMaxSlotsStdVideo = 8;
    constexpr int32_t kVideoMaxSlotsHfr = 12;
    constexpr int32_t kStillMaxSlots = 2;
    static_assert(static_cast<size_t>(kPreviewMaxSlots + kVideoMaxSlotsHfr + kStillMaxSlots + kStillMaxSlots) <=
                      DIJUN_AIDL_MAX_HBM_POOL,
                  "per-stream HBM alloc caps must fit DIJUN_AIDL_MAX_HBM_POOL");

    for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
        if (!snap[i].valid || snap[i].stream_id <= 0) continue;
        const int32_t target_fmt = snap[i].override_format ? snap[i].override_format : snap[i].format;
        const uint64_t target_usage = snap[i].producer_usage | snap[i].usage;
        int32_t min_slots = 1;
        int32_t cap_slots = kStillMaxSlots;
        if (snap[i].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
            min_slots = 2;
            cap_slots = kPreviewMaxSlots;
        } else if (snap[i].stream_id == DIJUN_AIDL_STREAM_VIDEO) {
            if (cur_op == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                min_slots = 10;
                cap_slots = kVideoMaxSlotsHfr;
            } else if (cur_op == DIJUN_OS4_OPMODE_VIDEO_STD) {
                min_slots = 8;
                cap_slots = kVideoMaxSlotsStdVideo;
            } else {
                min_slots = 6;
                cap_slots = kVideoMaxSlotsDefault;
            }
        }
        int32_t want_slots = snap[i].max_buffers;
        if (want_slots < min_slots) want_slots = min_slots;
        if (want_slots > cap_slots) want_slots = cap_slots;
        for (int32_t k = 0; k < want_slots; ++k) {
            uint32_t alloc_step_to = 0u;
            if (alloc_dl_us > 0ULL) {
                const uint32_t rem = remaining_deadline_ms(NowUs(), alloc_dl_us);
                if (rem == 0u) return;
                const uint32_t orig_to = cfg_tx_to ? cfg_tx_to : 3000u;
                alloc_step_to = (rem < orig_to) ? rem : orig_to;
            }
            ScopedTransactTimeoutOverride alloc_to(&mu_, &active_transact_timeout_override_ms_, alloc_step_to);
            const bool is_blob_st = (target_fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
            const uint32_t alloc_w = is_blob_st
                                         ? (snap[i].buffer_size > 0
                                                ? static_cast<uint32_t>(snap[i].buffer_size)
                                                : DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES)
                                         : snap[i].width;
            const uint32_t alloc_h = is_blob_st ? 1u : snap[i].height;
            if (AllocateGrallocSlotIo(snap[i].stream_id, alloc_w, alloc_h,
                                      target_fmt, target_usage, nullptr) != 0) {
                break;
            }
        }
    }
}

int Os4AidlHalBackend::CheckProviderServiceIo()
{
    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CHECK_SERVICE, -ENOMEM, "parcel_init_failed");
        pthread_mutex_unlock(&mu_);
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_ISM_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_string16(&req, cfg_.provider_service_name)) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CHECK_SERVICE, -ENOSPC, "check_service_marshal_failed");
        pthread_mutex_unlock(&mu_);
        return -ENOSPC;
    }
    int rc = TransactBoundedIo(0u, DIJUN_AIDL_TX_ISM_CHECK_SERVICE, kBinderFlagAcceptFds, &req, &rep, 3000u);
    if (rc != 0) {
        pthread_mutex_lock(&mu_);
        if (is_transport_dead_err(rc)) SetTransportDeadLocked(true);
        LatchFailLocked(DIJUN_AIDL_STAGE_CHECK_SERVICE, rc, "ism_check_service_transact_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }
    int32_t exc = 0, serr = 0;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CHECK_SERVICE, -ENOENT, "ism_check_service_exception");
        pthread_mutex_unlock(&mu_);
        return -ENOENT;
    }
    uint32_t handle = 0u;
    if (!dijun_aidl_parcel_read_strong_binder_handle(&rep, &handle) || handle == 0u) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CHECK_SERVICE, -ENOENT, "provider_service_not_registered");
        pthread_mutex_unlock(&mu_);
        return -ENOENT;
    }
    pthread_mutex_lock(&mu_);
    diag_.provider_handle = handle;
    pthread_mutex_unlock(&mu_);
    (void)RegisterDeathNotificationIo(handle, kDeathCookieProvider);
    return 0;
}

int Os4AidlHalBackend::RegisterDeathNotificationIo(uint32_t handle, uint64_t cookie)
{
    if (handle == 0u) return -EINVAL;
    if (binder_ops_.transact != &Os4AidlHalBackend::DefaultTransact || binder_ctx_ != this) {
        return 0;
    }
    struct {
        uint32_t cmd;
        AidlBinderHandleCookie hc;
    } __attribute__((packed)) wcmd{};
    static_assert(sizeof(wcmd) == 16u, "BC_REQUEST_DEATH_NOTIFICATION packet size");
    wcmd.cmd = kBcRequestDeathNotification;
    wcmd.hc.handle = handle;
    wcmd.hc.cookie = cookie;

    int rc = -EINVAL;
    {
        ScopedRwRdLock rd(&binder_rwlock_);
        if (linux_binder_.fd < 0) return -EINVAL;
        rc = binder_write_raw_cmd(linux_binder_.fd, &wcmd, sizeof(wcmd));
    }
    if (rc == 0) {
        pthread_mutex_lock(&mu_);
        ++diag_.death_notifications_registered;
        pthread_mutex_unlock(&mu_);
    }
    return rc;
}

int Os4AidlHalBackend::ClearDeathNotificationIo(uint32_t handle, uint64_t cookie)
{
    if (handle == 0u) return -EINVAL;
    if (binder_ops_.transact != &Os4AidlHalBackend::DefaultTransact || binder_ctx_ != this) {
        return 0;
    }
    struct {
        uint32_t cmd;
        AidlBinderHandleCookie hc;
    } __attribute__((packed)) wcmd{};
    static_assert(sizeof(wcmd) == 16u, "BC_CLEAR_DEATH_NOTIFICATION packet size");
    wcmd.cmd = kBcClearDeathNotification;
    wcmd.hc.handle = handle;
    wcmd.hc.cookie = cookie;

    ScopedRwRdLock rd(&binder_rwlock_);
    if (linux_binder_.fd < 0) return -EINVAL;
    return binder_write_raw_cmd(linux_binder_.fd, &wcmd, sizeof(wcmd));
}

int Os4AidlHalBackend::RegisterProviderCallbackIo()
{
    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_PROVIDER_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_strong_binder_local(&req, kLocalProvCbPtr, reinterpret_cast<uintptr_t>(this), kVintfStability)) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_SET_CALLBACK, -ENOSPC, "set_callback_marshal_failed");
        pthread_mutex_unlock(&mu_);
        return -ENOSPC;
    }
    pthread_mutex_lock(&mu_);
    const uint32_t ph = diag_.provider_handle;
    pthread_mutex_unlock(&mu_);

    int rc = TransactBoundedIo(ph, DIJUN_AIDL_TX_PROV_SET_CALLBACK, kBinderFlagAcceptFds, &req, &rep, 3000u);
    if (rc != 0) {
        pthread_mutex_lock(&mu_);
        if (is_transport_dead_err(rc)) SetTransportDeadLocked(true);
        LatchFailLocked(DIJUN_AIDL_STAGE_SET_CALLBACK, rc, "provider_set_callback_transact_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }
    int32_t exc = 0, serr = 0;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_SET_CALLBACK, -EIO, "provider_set_callback_rejected");
        pthread_mutex_unlock(&mu_);
        return -EIO;
    }
    return 0;
}

int Os4AidlHalBackend::FetchVendorTagsIo()
{
    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_PROVIDER_DESCRIPTOR)) {
        return -ENOSPC;
    }
    pthread_mutex_lock(&mu_);
    const uint32_t ph = diag_.provider_handle;
    pthread_mutex_unlock(&mu_);

    int rc = TransactBoundedIo(ph, DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS, 0u, &req, &rep, 3000u);
    if (rc != 0) {
        pthread_mutex_lock(&mu_);
        if (is_transport_dead_err(rc)) SetTransportDeadLocked(true);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_VENDOR_TAGS, rc, "provider_get_vendor_tags_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }
    int32_t exc = 0, serr = 0;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_VENDOR_TAGS, -EIO, "provider_get_vendor_tags_exception");
        pthread_mutex_unlock(&mu_);
        return -EIO;
    }
    int32_t sec_cnt = 0;
    if (!dijun_aidl_parcel_read_i32(&rep, &sec_cnt) || sec_cnt < 0 || sec_cnt > 256) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_VENDOR_TAGS, -EPROTO, "invalid_vendor_tag_section_count");
        pthread_mutex_unlock(&mu_);
        return -EPROTO;
    }

    auto *parsed_tags = static_cast<struct dijun_aidl_vendor_tag *>(
        calloc(DIJUN_AIDL_MAX_VENDOR_TAGS, sizeof(struct dijun_aidl_vendor_tag)));
    if (!parsed_tags) return -ENOMEM;
    size_t parsed_cnt = 0u;

    for (int32_t si = 0; si < sec_cnt; ++si) {
        int32_t sec_present = 0;
        if (!dijun_aidl_parcel_read_i32(&rep, &sec_present)) { free(parsed_tags); return -EPROTO; }
        if (sec_present == 0) continue;
        size_t sec_end = 0u;
        if (!dijun_aidl_parcel_begin_read_parcelable(&rep, &sec_end)) { free(parsed_tags); return -EPROTO; }
        char sec_name[64];
        if (!dijun_aidl_parcel_read_string16(&rep, sec_name, sizeof(sec_name))) { free(parsed_tags); return -EPROTO; }
        int32_t tag_cnt = 0;
        if (!dijun_aidl_parcel_read_i32(&rep, &tag_cnt) || tag_cnt < 0 || tag_cnt > 2048) {
            free(parsed_tags);
            return -EPROTO;
        }
        for (int32_t ti = 0; ti < tag_cnt; ++ti) {
            int32_t tag_present = 0;
            if (!dijun_aidl_parcel_read_i32(&rep, &tag_present)) { free(parsed_tags); return -EPROTO; }
            if (tag_present == 0) continue;
            size_t tag_end = 0u;
            if (!dijun_aidl_parcel_begin_read_parcelable(&rep, &tag_end)) { free(parsed_tags); return -EPROTO; }
            int32_t tid = 0, ttype = 0;
            char tname[64];
            bool ok = dijun_aidl_parcel_read_i32(&rep, &tid) &&
                      dijun_aidl_parcel_read_string16(&rep, tname, sizeof(tname)) &&
                      dijun_aidl_parcel_read_i32(&rep, &ttype);
            if (!dijun_aidl_parcel_end_read_parcelable(&rep, tag_end) || !ok) { free(parsed_tags); return -EPROTO; }
            if (parsed_cnt < DIJUN_AIDL_MAX_VENDOR_TAGS) {
                struct dijun_aidl_vendor_tag &vt = parsed_tags[parsed_cnt++];
                vt.tag_id = static_cast<uint32_t>(tid);
                vt.tag_type = ttype;
                copy_str(vt.section, sizeof(vt.section), sec_name);
                copy_str(vt.name, sizeof(vt.name), tname);
            }
        }
        if (!dijun_aidl_parcel_end_read_parcelable(&rep, sec_end)) { free(parsed_tags); return -EPROTO; }
    }

    pthread_mutex_lock(&mu_);
    free(vendor_tags_);
    vendor_tags_ = parsed_tags;
    vendor_tag_count_ = parsed_cnt;
    diag_.vendor_tag_count = static_cast<uint32_t>(parsed_cnt);
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::QueryCharacteristicsIo(
    uint32_t dev_handle,
    const char *phys_id_or_null,
    uint8_t *out_meta,
    size_t cap,
    size_t *out_len)
{
    if (out_len) *out_len = 0u;
    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_DEVICE_DESCRIPTOR)) return -ENOSPC;
    uint32_t tx_code = DIJUN_AIDL_TX_DEV_GET_CHARS;
    if (phys_id_or_null && phys_id_or_null[0]) {
        tx_code = DIJUN_AIDL_TX_DEV_GET_PHYS_CHARS;
        if (!dijun_aidl_parcel_write_string16(&req, phys_id_or_null)) return -ENOSPC;
    }
    int rc = TransactBoundedIo(dev_handle, tx_code, 0u, &req, &rep, 3000u);
    if (rc != 0) return rc;
    int32_t exc = 0, serr = 0;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0) return -EIO;
    if (!read_camera_metadata_parcelable(&rep, out_meta, cap, out_len)) return -EPROTO;
    return 0;
}

void Os4AidlHalBackend::ParseCameraCharacteristicsIntoEntry(
    const uint8_t *meta,
    size_t meta_len,
    struct dijun_aidl_camera_entry *ent,
    uint32_t xiaomi_role_tag_id)
{
    if (!ent) return;
    ent->facing = DIJUN_CAM_FACING_BACK;
    ent->orientation = 90;
    ent->focal_length_mm = 6.80f;
    ent->equiv_focal_mm = 24;
    ent->active_w = 4096u;
    ent->active_h = 3072u;
    ent->max_jpeg_size = DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES;
    ent->flash_available = true;
    ent->is_logical = false;
    ent->is_external = false;
    ent->is_auxiliary = false;
    ent->xiaomi_role_id = -1;
    ent->sat_capable = false;
    ent->hbm_supported = false;
    ent->physical_count = 0u;

    if (!meta || meta_len < kAndroidMetaMinHeaderBytes) return;

    uint8_t facing = DIJUN_ANDROID_LENS_FACING_BACK;
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_LENS_FACING, &facing, 1u, nullptr)) {
        if (facing == DIJUN_ANDROID_LENS_FACING_EXTERNAL) {
            /* OS4 MIVI MockCamera (ID 9/10) declares LENS_FACING_EXTERNAL=2 and no hardware sensor;
             * NEVER coerce it into BACK physical wide or count it toward hardware lenses. */
            ent->is_external = true;
            ent->facing = DIJUN_CAM_FACING_BACK;
            ent->flash_available = false;
        } else if (facing == DIJUN_ANDROID_LENS_FACING_FRONT) {
            ent->facing = DIJUN_CAM_FACING_FRONT;
            ent->orientation = 270;
            ent->flash_available = false;
        } else {
            ent->facing = DIJUN_CAM_FACING_BACK;
        }
    }
    int32_t orient = ent->orientation;
    if (dijun_android_meta_find_i32(meta, meta_len, DIJUN_ANDROID_SENSOR_ORIENTATION, &orient, 1u, nullptr)) {
        ent->orientation = orient;
    }
    uint8_t flash = ent->flash_available ? 1u : 0u;
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_FLASH_INFO_AVAILABLE, &flash, 1u, nullptr)) {
        ent->flash_available = (flash != 0u);
    }
    float fl = ent->focal_length_mm;
    if (dijun_android_meta_find_f32(meta, meta_len, DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS, &fl, 1u, nullptr) && fl > 0.5f) {
        ent->focal_length_mm = fl;
    }
    int32_t active[4] = {0, 0, 4096, 3072};
    size_t an = 0u;
    if (dijun_android_meta_find_i32(meta, meta_len, DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE, active, 4u, &an) && an >= 4u) {
        if (active[2] > 0 && active[3] > 0) {
            ent->active_w = static_cast<uint32_t>(active[2]);
            ent->active_h = static_cast<uint32_t>(active[3]);
        }
    }
    {
        int32_t max_jpg = 0;
        uint32_t eff_jpg = 0u;
        if (dijun_android_meta_find_i32(meta, meta_len, DIJUN_ANDROID_JPEG_MAX_SIZE, &max_jpg, 1u, nullptr) && max_jpg > 0) {
            eff_jpg = static_cast<uint32_t>(max_jpg);
        } else {
            const uint64_t est = (static_cast<uint64_t>(ent->active_w) * static_cast<uint64_t>(ent->active_h) * 3ULL) / 2ULL;
            eff_jpg = (est > static_cast<uint64_t>(DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES))
                          ? static_cast<uint32_t>(est)
                          : DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES;
        }
        constexpr uint32_t kMinJpegBytes = 4u * 1024u * 1024u;
        constexpr uint32_t kMaxJpegBytes = 64u * 1024u * 1024u;
        if (eff_jpg < kMinJpegBytes) eff_jpg = kMinJpegBytes;
        if (eff_jpg > kMaxJpegBytes) eff_jpg = kMaxJpegBytes;
        ent->max_jpeg_size = (eff_jpg + 4095u) & ~4095u;
    }

    uint8_t hbm_ver = 0xFFu;
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION, &hbm_ver, 1u, nullptr) &&
        hbm_ver == 0u) {
        /* Binary-verified stock libmicamera_hal_core.so::CameraDevice::supportBufferManagerAPI (@ 0x29e374):
         * ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION == 0 (HIDL_DEVICE_3_5) enables HAL Buffer Management. */
        ent->hbm_supported = true;
    }

    uint8_t caps[64];
    size_t cap_n = 0u;
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES, caps, sizeof(caps), &cap_n)) {
        const size_t lim = (cap_n < sizeof(caps)) ? cap_n : sizeof(caps);
        for (size_t i = 0u; i < lim; ++i) {
            if (caps[i] == DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA) {
                ent->is_logical = true;
                break;
            }
        }
    }

    uint8_t phys_raw[256];
    size_t phys_n = 0u;
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS, phys_raw, sizeof(phys_raw), &phys_n) && phys_n > 0u) {
        const size_t lim = (phys_n < sizeof(phys_raw)) ? phys_n : sizeof(phys_raw);
        size_t pos = 0u;
        while (pos < lim && ent->physical_count < DIJUN_AIDL_MAX_PHYSICAL_PER_LOGIC) {
            while (pos < lim && phys_raw[pos] == 0u) ++pos;
            if (pos >= lim) break;
            size_t start = pos;
            while (pos < lim && phys_raw[pos] != 0u) ++pos;
            size_t slen = pos - start;
            if (slen > 0u) {
                if (slen >= sizeof(ent->physical_ids[0])) slen = sizeof(ent->physical_ids[0]) - 1u;
                memcpy(ent->physical_ids[ent->physical_count], phys_raw + start, slen);
                ent->physical_ids[ent->physical_count][slen] = '\0';
                ++ent->physical_count;
            }
        }
        if (ent->physical_count >= 2u) {
            ent->is_logical = true;
        }
    }

    /* Dynamically discovered Xiaomi roleId (`com.xiaomi.cameraid.role.cameraId`, INT32):
     * distinguishes primary physical/SAT cameras from auxiliary front AON/SecFace/NSFace
     * (201/202/203) and secondary rear StreetSnapshotCamera (65). */
    if (xiaomi_role_tag_id != 0u) {
        int32_t role_id = -1;
        if (dijun_android_meta_find_i32(meta, meta_len, xiaomi_role_tag_id, &role_id, 1u, nullptr) && role_id >= 0) {
            ent->xiaomi_role_id = role_id;
            if (role_id == DIJUN_XIAOMI_ROLE_FRONT_AON ||
                role_id == DIJUN_XIAOMI_ROLE_FRONT_SEC_FACE ||
                role_id == DIJUN_XIAOMI_ROLE_FRONT_NS_FACE ||
                role_id == DIJUN_XIAOMI_ROLE_REAR_STREET_SNAPSHOT) {
                ent->is_auxiliary = true;
            }
        }
    }

    if (!ent->is_external && ent->facing == DIJUN_CAM_FACING_BACK && ent->is_logical && cfg_.allow_sat_0x9002 &&
        (ent->xiaomi_role_id < 0 || ent->xiaomi_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT)) {
        ent->sat_capable = true;
    }
}

void Os4AidlHalBackend::AssignOhosSensorRolesLocked()
{
    bool has_logical = false;
    bool has_front = false;
    bool has_front_any = false;
    bool has_uw = false;
    bool has_tele = false;
    bool has_wide = false;
    uint32_t phys_cnt = 0u;

    for (size_t i = 0u; i < camera_count_; ++i) {
        struct dijun_aidl_camera_entry &c = cameras_[i];
        if (!c.valid) continue;
        if (c.is_external) {
            c.ohos_sensor_id = DIJUN_OHOS_SENSOR_ID_UNMAPPED;
            c.sat_capable = false;
            continue;
        }
        if (c.facing == DIJUN_CAM_FACING_FRONT) {
            c.ohos_sensor_id = 1u;
            c.equiv_focal_mm = 26;
            has_front_any = true;
            if (!c.is_auxiliary) {
                has_front = true;
            }
            if (!c.is_logical && !c.is_auxiliary) {
                ++phys_cnt;
            }
        } else if (c.is_logical) {
            c.ohos_sensor_id = 0u;
            c.equiv_focal_mm = 24;
            has_logical = true;
        } else {
            if (!c.is_auxiliary) {
                ++phys_cnt;
            }
            if (c.xiaomi_role_id == DIJUN_XIAOMI_ROLE_REAR_ULTRA ||
                (c.xiaomi_role_id < 0 && c.focal_length_mm < 3.5f)) {
                c.ohos_sensor_id = 2u; /* 0.6x Ultra-Wide (s5kjn1, 14mm) */
                c.equiv_focal_mm = 14;
                has_uw = true;
            } else if (c.xiaomi_role_id == DIJUN_XIAOMI_ROLE_REAR_TELE ||
                       (c.xiaomi_role_id < 0 && c.focal_length_mm >= 12.0f)) {
                c.ohos_sensor_id = 3u; /* 5x Periscope Telephoto (imx858, 120mm) */
                c.equiv_focal_mm = 120;
                has_tele = true;
            } else if (c.xiaomi_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE || c.xiaomi_role_id < 0) {
                c.ohos_sensor_id = 4u; /* 1x Physical Wide Main (ovx9100, 24mm) */
                c.equiv_focal_mm = 24;
                has_wide = true;
            } else {
                /* Other rear single-camera virtual/auxiliary role: map by focal length fallback */
                if (c.focal_length_mm < 3.5f) {
                    c.ohos_sensor_id = 2u;
                    c.equiv_focal_mm = 14;
                    has_uw = true;
                } else if (c.focal_length_mm >= 12.0f) {
                    c.ohos_sensor_id = 3u;
                    c.equiv_focal_mm = 120;
                    has_tele = true;
                } else {
                    c.ohos_sensor_id = 4u;
                    c.equiv_focal_mm = 24;
                    has_wide = true;
                }
            }
        }
    }

    if (!has_logical && has_wide) {
        for (size_t i = 0u; i < camera_count_; ++i) {
            if (cameras_[i].valid && !cameras_[i].is_external && cameras_[i].ohos_sensor_id == 4u) {
                cameras_[i].ohos_sensor_id = 0u;
                has_logical = true;
                break;
            }
        }
    }

    diag_.discovered_camera_count = static_cast<uint32_t>(camera_count_);
    diag_.physical_camera_count = phys_cnt;
    diag_.logical_rear_ready = has_logical;
    diag_.sat_0x9002_enabled = has_logical && cfg_.allow_sat_0x9002;
    diag_.uw_06x_ready = has_uw;
    diag_.wide_1x_ready = has_wide || has_logical;
    diag_.tele_5x_ready = has_tele;
    diag_.front_ready = has_front || has_front_any;
}

size_t Os4AidlHalBackend::SelectBestCameraIndexLocked(uint32_t ohos_sensor_id) const
{
    size_t best = camera_count_;
    int32_t expected_role = -1;
    if (ohos_sensor_id == 1u) expected_role = DIJUN_XIAOMI_ROLE_FRONT_MAIN;
    else if (ohos_sensor_id == 2u) expected_role = DIJUN_XIAOMI_ROLE_REAR_ULTRA;
    else if (ohos_sensor_id == 3u) expected_role = DIJUN_XIAOMI_ROLE_REAR_TELE;
    else if (ohos_sensor_id == 4u) expected_role = DIJUN_XIAOMI_ROLE_REAR_WIDE;

    for (size_t i = 0u; i < camera_count_; ++i) {
        const struct dijun_aidl_camera_entry &c = cameras_[i];
        if (!c.valid || c.is_external || c.ohos_sensor_id != ohos_sensor_id) continue;
        if (best >= camera_count_) {
            best = i;
            continue;
        }
        const struct dijun_aidl_camera_entry &b = cameras_[best];
        bool better = false;
        if (ohos_sensor_id == 0u) {
            /* Rear logical slot: strictly prefer primary 3-cam SAT (RoleId 60) over secondary
             * StreetSnapshotCamera (RoleId 65) and 2-cam bokeh logical cameras. */
            const bool c_sat_role = (c.xiaomi_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT);
            const bool b_sat_role = (b.xiaomi_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT);
            if (c.is_logical != b.is_logical) {
                better = c.is_logical;
            } else if (c_sat_role != b_sat_role) {
                better = c_sat_role;
            } else if (c.is_auxiliary != b.is_auxiliary) {
                better = !c.is_auxiliary;
            } else if (c.physical_count != b.physical_count) {
                better = (c.physical_count > b.physical_count);
            } else if (c.sat_capable != b.sat_capable) {
                better = c.sat_capable;
            } else if ((c.device_handle != 0u) != (b.device_handle != 0u)) {
                better = (c.device_handle != 0u);
            } else if (c.numeric_id != b.numeric_id) {
                better = (c.numeric_id < b.numeric_id);
            }
        } else {
            /* Dedicated physical slots (1=front, 2=0.6x UW, 3=5x tele, 4=1x wide):
             * strictly prefer primary physical non-auxiliary camera (e.g. RoleId 1 frontCamera
             * over FrontAON/SecFace/NSFace 201/202/203 and front logical bokeh). */
            const bool c_role_match = (expected_role >= 0 && c.xiaomi_role_id == expected_role);
            const bool b_role_match = (expected_role >= 0 && b.xiaomi_role_id == expected_role);
            if (c.is_logical != b.is_logical) {
                better = !c.is_logical;
            } else if (c.is_auxiliary != b.is_auxiliary) {
                better = !c.is_auxiliary;
            } else if (c_role_match != b_role_match) {
                better = c_role_match;
            } else if ((c.device_handle != 0u) != (b.device_handle != 0u)) {
                better = (c.device_handle != 0u);
            } else if (ohos_sensor_id == 1u && ((c.numeric_id == 1u) != (b.numeric_id == 1u))) {
                better = (c.numeric_id == 1u);
            } else if (c.numeric_id != b.numeric_id) {
                better = (c.numeric_id < b.numeric_id);
            }
        }
        if (better) best = i;
    }
    return best;
}

void Os4AidlHalBackend::PopulateBaselineStandbyCamerasLocked()
{
    /* Static baseline descriptors exposed while in boot-time 0-resident STANDBY_IDLE
     * (replaced by live getCameraIdList + getCameraCharacteristics on first client acquire). */
    camera_count_ = 0u;
    memset(cameras_, 0, sizeof(cameras_));
    struct Spec {
        const char *id;
        uint32_t num;
        uint32_t ohos_sid;
        uint8_t facing;
        bool logical;
        bool flash;
        int32_t orient;
        float fl;
        int32_t eq;
        uint32_t aw;
        uint32_t ah;
    };
    static const Spec kStandby[] = {
        {"device@1.1/vendor_xring/0", 0u, 0u, DIJUN_CAM_FACING_BACK,  true,  true,   90,  6.70f,  24, 4096u, 3072u},
        {"device@1.1/vendor_xring/1", 1u, 1u, DIJUN_CAM_FACING_FRONT, false, false, 270,  2.60f,  26, 3264u, 2448u},
        {"device@1.1/vendor_xring/2", 2u, 2u, DIJUN_CAM_FACING_BACK,  false, true,   90,  2.00f,  14, 4096u, 3072u},
        {"device@1.1/vendor_xring/3", 3u, 3u, DIJUN_CAM_FACING_BACK,  false, true,   90, 22.00f, 120, 4096u, 3072u},
        {"device@1.1/vendor_xring/4", 4u, 4u, DIJUN_CAM_FACING_BACK,  false, true,   90,  6.70f,  24, 4096u, 3072u},
    };
    for (size_t i = 0u; i < sizeof(kStandby) / sizeof(kStandby[0]); ++i) {
        struct dijun_aidl_camera_entry &c = cameras_[camera_count_++];
        c.valid = true;
        copy_str(c.aidl_id, sizeof(c.aidl_id), kStandby[i].id);
        c.numeric_id = kStandby[i].num;
        c.ohos_sensor_id = kStandby[i].ohos_sid;
        c.facing = kStandby[i].facing;
        c.is_logical = kStandby[i].logical;
        c.is_external = false;
        c.is_auxiliary = false;
        c.xiaomi_role_id = -1;
        c.sat_capable = kStandby[i].logical && cfg_.allow_sat_0x9002;
        c.flash_available = kStandby[i].flash;
        c.orientation = kStandby[i].orient;
        c.focal_length_mm = kStandby[i].fl;
        c.equiv_focal_mm = kStandby[i].eq;
        c.active_w = kStandby[i].aw;
        c.active_h = kStandby[i].ah;
        c.max_jpeg_size = DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES;
    }
    AssignOhosSensorRolesLocked();
}

int Os4AidlHalBackend::DiscoverCamerasIo()
{
    struct dijun_aidl_parcel_buf req{}, rep{};
    if (!dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES) ||
        !dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES)) {
        return -ENOMEM;
    }
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_PROVIDER_DESCRIPTOR)) {
        return -ENOSPC;
    }
    pthread_mutex_lock(&mu_);
    const uint32_t ph = diag_.provider_handle;
    pthread_mutex_unlock(&mu_);

    int rc = TransactBoundedIo(ph, DIJUN_AIDL_TX_PROV_GET_CAM_IDS, 0u, &req, &rep, 3000u);
    if (rc != 0) {
        pthread_mutex_lock(&mu_);
        if (is_transport_dead_err(rc)) SetTransportDeadLocked(true);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_CAMERA_IDS, rc, "provider_get_camera_id_list_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }
    int32_t exc = 0, serr = 0;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_CAMERA_IDS, -EIO, "provider_get_camera_id_list_exception");
        pthread_mutex_unlock(&mu_);
        return -EIO;
    }
    int32_t id_cnt = 0;
    if (!dijun_aidl_parcel_read_i32(&rep, &id_cnt) || id_cnt <= 0 || id_cnt > 32) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_CAMERA_IDS, -ENODEV, "provider_returned_zero_cameras");
        pthread_mutex_unlock(&mu_);
        return -ENODEV;
    }

    char raw_ids[DIJUN_AIDL_MAX_CAMERAS][64];
    size_t raw_cnt = 0u;
    for (int32_t i = 0; i < id_cnt; ++i) {
        char id_str[64];
        if (!dijun_aidl_parcel_read_string16(&rep, id_str, sizeof(id_str))) {
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_GET_CAMERA_IDS, -EPROTO, "camera_id_list_parse_error");
            pthread_mutex_unlock(&mu_);
            return -EPROTO;
        }
        if (id_str[0] && raw_cnt < DIJUN_AIDL_MAX_CAMERAS) {
            copy_str(raw_ids[raw_cnt++], sizeof(raw_ids[0]), id_str);
        }
    }
    if (raw_cnt == 0u) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_CAMERA_IDS, -ENODEV, "camera_id_list_empty");
        pthread_mutex_unlock(&mu_);
        return -ENODEV;
    }

    /* >=256 KiB scratch eliminates 16 KiB Characteristics truncation on XRING O1 + 79 MIVI */
    uint8_t *meta_scratch = static_cast<uint8_t *>(malloc(DIJUN_AIDL_MAX_CHARS_BYTES));
    if (!meta_scratch) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_GET_CHARS, -ENOMEM, "meta_scratch_oom");
        pthread_mutex_unlock(&mu_);
        return -ENOMEM;
    }

    /* Dynamically resolve Xiaomi roleId vendor tag (if published by provider getVendorTags) */
    uint32_t xiaomi_role_tag_id = 0u;
    int32_t xiaomi_role_tag_type = -1;
    if (!FindProviderVendorTagByName("com.xiaomi.cameraid.role.cameraId", &xiaomi_role_tag_id, &xiaomi_role_tag_type) ||
        xiaomi_role_tag_type != 1) {
        xiaomi_role_tag_id = 0u;
    }

    struct dijun_aidl_camera_entry tmp_cams[DIJUN_AIDL_MAX_CAMERAS];
    memset(tmp_cams, 0, sizeof(tmp_cams));
    size_t tmp_cnt = 0u;

    auto release_tmp_handles = [&]() {
        if (!binder_ops_.release_handle) return;
        for (size_t k = 0u; k < tmp_cnt; ++k) {
            if (tmp_cams[k].device_handle != 0u) {
                (void)binder_ops_.release_handle(tmp_cams[k].device_handle, binder_ctx_);
                tmp_cams[k].device_handle = 0u;
            }
        }
    };

    for (size_t i = 0u; i < raw_cnt && tmp_cnt < DIJUN_AIDL_MAX_CAMERAS; ++i) {
        struct dijun_aidl_parcel_buf dreq{}, drep{};
        dijun_aidl_parcel_init(&dreq, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
        dijun_aidl_parcel_init(&drep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
        if (!dijun_aidl_parcel_write_interface_token(&dreq, DIJUN_AIDL_PROVIDER_DESCRIPTOR) ||
            !dijun_aidl_parcel_write_string16(&dreq, raw_ids[i])) {
            release_tmp_handles();
            free(meta_scratch);
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_GET_CHARS, -ENOSPC, "get_camera_device_marshal_failed");
            pthread_mutex_unlock(&mu_);
            return -ENOSPC;
        }
        int drc = TransactBoundedIo(ph, DIJUN_AIDL_TX_PROV_GET_CAM_DEV, kBinderFlagAcceptFds, &dreq, &drep, 3000u);
        if (drc != 0) {
            release_tmp_handles();
            free(meta_scratch);
            pthread_mutex_lock(&mu_);
            if (is_transport_dead_err(drc)) SetTransportDeadLocked(true);
            LatchFailLocked(DIJUN_AIDL_STAGE_GET_CHARS, drc, "get_camera_device_interface_failed");
            pthread_mutex_unlock(&mu_);
            return drc;
        }
        int32_t dexc = 0, dserr = 0;
        uint32_t dhandle = 0u;
        if (!dijun_aidl_parcel_read_status_header(&drep, &dexc, &dserr) || dexc != 0 ||
            !dijun_aidl_parcel_read_strong_binder_handle(&drep, &dhandle) || dhandle == 0u) {
            release_tmp_handles();
            free(meta_scratch);
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_GET_CHARS, -EIO, "get_camera_device_handle_null");
            pthread_mutex_unlock(&mu_);
            return -EIO;
        }

        size_t meta_len = 0u;
        int crc = QueryCharacteristicsIo(dhandle, nullptr, meta_scratch, DIJUN_AIDL_MAX_CHARS_BYTES, &meta_len);
        if (crc != 0) {
            if (binder_ops_.release_handle) (void)binder_ops_.release_handle(dhandle, binder_ctx_);
            release_tmp_handles();
            free(meta_scratch);
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_GET_CHARS, crc, "get_camera_characteristics_failed");
            pthread_mutex_unlock(&mu_);
            return crc;
        }

        struct dijun_aidl_camera_entry &ent = tmp_cams[tmp_cnt++];
        ent.valid = true;
        copy_str(ent.aidl_id, sizeof(ent.aidl_id), raw_ids[i]);
        ent.numeric_id = parse_trailing_camera_num(raw_ids[i]);
        ent.device_handle = dhandle;
        ParseCameraCharacteristicsIntoEntry(meta_scratch, meta_len, &ent, xiaomi_role_tag_id);

        if (ent.is_logical && ent.physical_count > 0u) {
            for (uint32_t pi = 0u; pi < ent.physical_count && tmp_cnt < DIJUN_AIDL_MAX_CAMERAS; ++pi) {
                const char *pid_str = ent.physical_ids[pi];
                const uint32_t pid_num = parse_trailing_camera_num(pid_str);
                bool already_seen = false;
                for (size_t k = 0u; k < raw_cnt; ++k) {
                    if (strcmp(raw_ids[k], pid_str) == 0 ||
                        parse_trailing_camera_num(raw_ids[k]) == pid_num) {
                        already_seen = true;
                        break;
                    }
                }
                for (size_t k = 0u; !already_seen && k < tmp_cnt; ++k) {
                    if (strcmp(tmp_cams[k].aidl_id, pid_str) == 0 ||
                        (!tmp_cams[k].is_logical && tmp_cams[k].numeric_id == pid_num)) {
                        already_seen = true;
                        break;
                    }
                }
                if (already_seen) continue;
                size_t pmeta_len = 0u;
                int pqrc = QueryCharacteristicsIo(dhandle, pid_str, meta_scratch, DIJUN_AIDL_MAX_CHARS_BYTES, &pmeta_len);
                if (pqrc == -ETIMEDOUT) {
                    release_tmp_handles();
                    free(meta_scratch);
                    pthread_mutex_lock(&mu_);
                    LatchFailLocked(DIJUN_AIDL_STAGE_GET_CHARS, -ETIMEDOUT, "get_physical_characteristics_timeout");
                    pthread_mutex_unlock(&mu_);
                    return -ETIMEDOUT;
                }
                if (pqrc == 0 && pmeta_len >= kAndroidMetaMinHeaderBytes) {
                    struct dijun_aidl_camera_entry &pent = tmp_cams[tmp_cnt++];
                    pent.valid = true;
                    copy_str(pent.aidl_id, sizeof(pent.aidl_id), pid_str);
                    pent.numeric_id = pid_num;
                    pent.device_handle = 0u;
                    ParseCameraCharacteristicsIntoEntry(meta_scratch, pmeta_len, &pent, xiaomi_role_tag_id);
                    pent.is_logical = false;
                    pent.sat_capable = false;
                }
            }
        }
    }

    free(meta_scratch);

    pthread_mutex_lock(&mu_);
    memcpy(cameras_, tmp_cams, sizeof(cameras_));
    camera_count_ = tmp_cnt;
    AssignOhosSensorRolesLocked();
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::ParseTruthDictFileLocked(const char *path)
{
    if (!path || !path[0]) return -ENOENT;
    if (!is_safe_abs_path(path)) return -EINVAL;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 65536) {
        close(fd);
        return -EINVAL;
    }
    char *buf = static_cast<char *>(malloc(static_cast<size_t>(st.st_size) + 1u));
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t got = 0u;
    while (got < static_cast<size_t>(st.st_size)) {
        ssize_t n = read(fd, buf + got, static_cast<size_t>(st.st_size) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return -errno;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    buf[got] = '\0';

    if (memchr(buf, '\0', got) != nullptr) {
        free(buf);
        return -EINVAL;
    }

    truth_binding_count_ = 0u;
    memset(truth_bindings_, 0, sizeof(truth_bindings_));

    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *line = trim_inplace(p);
        if (line[0] && line[0] != '#') {
            char *eq = strchr(line, '=');
            if (!eq) {
                free(buf);
                truth_binding_count_ = 0u;
                return -EINVAL;
            }
            *eq = '\0';
            char *key = trim_inplace(line);
            char *val = trim_inplace(eq + 1);
            if (!key[0] || !val[0] || strchr(val, '.') == nullptr) {
                free(buf);
                truth_binding_count_ = 0u;
                return -EINVAL;
            }
            /* Hard invariant: forbid hardcoded numeric VendorTag IDs in truth dictionary */
            if ((val[0] == '0' && (val[1] == 'x' || val[1] == 'X')) ||
                (val[0] >= '0' && val[0] <= '9')) {
                free(buf);
                truth_binding_count_ = 0u;
                return -EINVAL;
            }
            /* Deduplicate by semantic_key (last entry wins cleanly without wasting slots) */
            size_t target_idx = truth_binding_count_;
            for (size_t di = 0u; di < truth_binding_count_; ++di) {
                if (strcmp(truth_bindings_[di].semantic_key, key) == 0) {
                    target_idx = di;
                    break;
                }
            }
            if (target_idx < DIJUN_AIDL_MAX_TRUTH_ENTRIES) {
                if (target_idx == truth_binding_count_) {
                    ++truth_binding_count_;
                }
                struct dijun_aidl_truth_binding &tb = truth_bindings_[target_idx];
                copy_str(tb.semantic_key, sizeof(tb.semantic_key), key);
                copy_str(tb.full_tag_name, sizeof(tb.full_tag_name), val);
                tb.resolved_tag_id = 0u;
                tb.resolved_tag_type = -1;
                tb.matched_in_provider = false;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(buf);
    return 0;
}

void Os4AidlHalBackend::ReconcileTruthDictLocked()
{
    uint32_t matched = 0u;
    uint32_t unmatched = 0u;
    for (size_t i = 0u; i < truth_binding_count_; ++i) {
        struct dijun_aidl_truth_binding &tb = truth_bindings_[i];
        tb.matched_in_provider = false;
        tb.resolved_tag_id = 0u;
        tb.resolved_tag_type = -1;
        for (size_t vi = 0u; vi < vendor_tag_count_; ++vi) {
            char full[140];
            snprintf(full, sizeof(full), "%s.%s", vendor_tags_[vi].section, vendor_tags_[vi].name);
            if (strcmp(full, tb.full_tag_name) == 0) {
                tb.resolved_tag_id = vendor_tags_[vi].tag_id;
                tb.resolved_tag_type = vendor_tags_[vi].tag_type;
                tb.matched_in_provider = true;
                break;
            }
        }
        if (tb.matched_in_provider) ++matched;
        else ++unmatched;
    }
    diag_.truth_dict_loaded_count = static_cast<uint32_t>(truth_binding_count_);
    diag_.truth_dict_matched_count = matched;
    diag_.truth_dict_unmatched_count = unmatched;
}

int Os4AidlHalBackend::LoadVendorTagTruthDictionary(const char *override_path, const char *default_path)
{
    pthread_mutex_lock(&mu_);
    int rc = -ENOENT;
    if (override_path && override_path[0]) {
        rc = ParseTruthDictFileLocked(override_path);
        if (rc != -ENOENT) {
            if (rc == 0) ReconcileTruthDictLocked();
            pthread_mutex_unlock(&mu_);
            return rc;
        }
    }
    if (default_path && default_path[0]) {
        rc = ParseTruthDictFileLocked(default_path);
        if (rc == 0) ReconcileTruthDictLocked();
    }
    pthread_mutex_unlock(&mu_);
    return rc;
}

bool Os4AidlHalBackend::LookupVerifiedVendorTag(const char *semantic_key, uint32_t *out_tag_id, int32_t *out_type) const
{
    if (!semantic_key || !semantic_key[0]) return false;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < truth_binding_count_; ++i) {
        if (strcmp(truth_bindings_[i].semantic_key, semantic_key) == 0 &&
            truth_bindings_[i].matched_in_provider &&
            truth_bindings_[i].resolved_tag_id != 0u) {
            if (out_tag_id) *out_tag_id = truth_bindings_[i].resolved_tag_id;
            if (out_type) *out_type = truth_bindings_[i].resolved_tag_type;
            pthread_mutex_unlock(&mu_);
            return true;
        }
    }
    pthread_mutex_unlock(&mu_);
    return false;
}

bool Os4AidlHalBackend::FindProviderVendorTagByName(const char *full_name, uint32_t *out_tag_id, int32_t *out_type) const
{
    if (!full_name || !full_name[0]) return false;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < vendor_tag_count_; ++i) {
        char full[140];
        snprintf(full, sizeof(full), "%s.%s", vendor_tags_[i].section, vendor_tags_[i].name);
        if (strcmp(full, full_name) == 0) {
            if (out_tag_id) *out_tag_id = vendor_tags_[i].tag_id;
            if (out_type) *out_type = vendor_tags_[i].tag_type;
            pthread_mutex_unlock(&mu_);
            return true;
        }
    }
    pthread_mutex_unlock(&mu_);
    return false;
}

bool Os4AidlHalBackend::LookupVerifiedVendorTagTyped(
    const char *semantic_key,
    int32_t expected_type,
    uint32_t *out_tag_id) const
{
    if (out_tag_id) *out_tag_id = 0u;
    uint32_t tid = 0u;
    int32_t ttype = -1;
    if (!LookupVerifiedVendorTag(semantic_key, &tid, &ttype) || tid == 0u) {
        return false;
    }
    if (expected_type >= 0 && ttype != expected_type) {
        pthread_mutex_lock(&mu_);
        ++diag_.vendor_tag_type_mismatches;
        pthread_mutex_unlock(&mu_);
        return false;
    }
    if (out_tag_id) *out_tag_id = tid;
    return true;
}

bool Os4AidlHalBackend::ResolveVendorTagTyped(
    const char *semantic_key,
    const char *fallback_full_name,
    int32_t expected_type,
    uint32_t *out_tag_id) const
{
    if (out_tag_id) *out_tag_id = 0u;
    uint32_t tid = 0u;
    int32_t ttype = -1;
    if (!ResolveVendorTag(semantic_key, fallback_full_name, &tid, &ttype) || tid == 0u) {
        return false;
    }
    if (expected_type >= 0 && ttype != expected_type) {
        pthread_mutex_lock(&mu_);
        ++diag_.vendor_tag_type_mismatches;
        pthread_mutex_unlock(&mu_);
        return false;
    }
    if (out_tag_id) *out_tag_id = tid;
    return true;
}

bool Os4AidlHalBackend::ResolveVendorTag(
    const char *semantic_key,
    const char *fallback_full_name,
    uint32_t *out_tag_id,
    int32_t *out_type) const
{
    if (out_tag_id) *out_tag_id = 0u;
    if (out_type) *out_type = -1;
    if (semantic_key && semantic_key[0] &&
        LookupVerifiedVendorTag(semantic_key, out_tag_id, out_type)) {
        return true;
    }
    if (fallback_full_name && fallback_full_name[0] &&
        FindProviderVendorTagByName(fallback_full_name, out_tag_id, out_type)) {
        return true;
    }
    return false;
}

int Os4AidlHalBackend::ConfigureStandby(const struct dijun_aidl_backend_cfg *cfg)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    CloseBinderTransportIo();
    ReleaseProviderLeaseIo();

    pthread_mutex_lock(&mu_);
    if (cfg) {
        cfg_ = *cfg;
    } else {
        InitDefaultConfig(&cfg_);
    }
    has_cfg_ = true;
    initialized_ = false;
    SetTransportDeadLocked(false);
    diag_.normal_highres_8192_gpm_latched_off = normal_highres_8192_gpm_latched_off_;
    night_supernight_latched_off_ = false;
    diag_.night_supernight_latched_off = false;
    active_camera_hbm_ = false;
    memset(configured_streams_, 0, sizeof(configured_streams_));
    memset(&last_stream_cfg_, 0, sizeof(last_stream_cfg_));
    last_settings_fps_min_ = 0;
    last_settings_fps_max_ = 0;
    ClearInflightFramesLocked();
    session_next_hal_fn_ = 1u;
    memset(hbm_pool_, 0, sizeof(hbm_pool_));

    PopulateBaselineStandbyCamerasLocked();
    diag_.state = DIJUN_AIDL_STATE_STANDBY_IDLE;
    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
    diag_.last_errno = 0;
    diag_.provider_lease_id = 0ULL;
    diag_.lease_keepalive_active = false;
    diag_.torch_single_writer_guarded = true;
    copy_str(diag_.reason, sizeof(diag_.reason), "aidl_standby_0_resident_lazy_init");
    pthread_mutex_unlock(&mu_);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return 0;
}

int Os4AidlHalBackend::InitCoreIo(
    const struct dijun_aidl_backend_cfg *cfg,
    uint32_t budget_ms_override,
    bool preserve_runtime_latches)
{
    if (!tx_buf_ || !rx_buf_) return -ENOMEM;
    const uint64_t init_t0_us = NowUs();
    pthread_mutex_lock(&mu_);
    const uint64_t outer_dl_us = active_transact_deadline_us_;
    pthread_mutex_unlock(&mu_);
    uint64_t init_deadline_us =
        (budget_ms_override > 0u)
            ? (init_t0_us + static_cast<uint64_t>(budget_ms_override) * 1000ULL)
            : 0ULL;
    if (outer_dl_us > 0ULL && (init_deadline_us == 0ULL || outer_dl_us < init_deadline_us)) {
        init_deadline_us = outer_dl_us;
    }
    const bool has_budget = (init_deadline_us > 0ULL);
    ScopedTransactDeadline init_dl_guard(&mu_, &active_transact_deadline_us_, init_deadline_us);

    const auto fail_budget_expired_now = [&](bool close_binder, bool release_lease) {
        if (close_binder) CloseBinderTransportIo();
        if (release_lease) ReleaseProviderLeaseIo();
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ETIMEDOUT, "init_reconnect_budget_exceeded");
        pthread_mutex_unlock(&mu_);
    };
    /* Single-sample budget check per step: eliminates TOCTOU between expiry check and
     * ScopedTransactTimeoutOverride (NEVER passes 0u when budgeted; always min(step_rem, orig)). */
    const auto sample_step_budget = [&](uint32_t orig_timeout_ms,
                                        bool close_binder,
                                        bool release_lease,
                                        uint32_t *out_timeout_ms) -> bool {
        if (!has_budget) {
            if (out_timeout_ms) *out_timeout_ms = 0u;
            return true;
        }
        const uint32_t step_rem = remaining_deadline_ms(NowUs(), init_deadline_us);
        if (step_rem == 0u) {
            fail_budget_expired_now(close_binder, release_lease);
            return false;
        }
        uint32_t capped = step_rem;
        if (orig_timeout_ms > 0u && orig_timeout_ms < capped) {
            capped = orig_timeout_ms;
        }
        if (out_timeout_ms) *out_timeout_ms = capped;
        return true;
    };

    CloseBinderTransportIo();
    ReleaseProviderLeaseIo();

    pthread_mutex_lock(&mu_);
    if (cfg) {
        cfg_ = *cfg;
        has_cfg_ = true;
    } else if (!has_cfg_) {
        InitDefaultConfig(&cfg_);
        has_cfg_ = true;
    }
    const uint32_t keep_reconn_att = diag_.reconnect_attempts;
    const uint32_t keep_reconn_ok = diag_.reconnect_successes;
    const uint32_t keep_idle_rel = diag_.idle_lease_releases;
    const uint32_t keep_yield_cnt = diag_.yield_count;
    const uint32_t keep_reacq_cnt = diag_.reacquire_count;
    const uint64_t keep_max_yield = diag_.max_yield_us;
    const uint32_t keep_torch_blk = diag_.blocked_aidl_torch_calls;
    const uint32_t keep_cap_req = diag_.capture_requests_sent;
    const uint32_t keep_frames_ok = diag_.frames_delivered_ok;
    const uint32_t keep_wait_to = diag_.frame_wait_timeouts;
    const uint32_t keep_tx_to = diag_.transact_timeouts;
    const uint32_t keep_still_ok = diag_.still_captures_ok;
    const uint32_t keep_raw16_ok = diag_.raw16_captures_ok;
    const uint32_t keep_cb_res = diag_.callback_results_received;
    const uint32_t keep_cb_sh = diag_.callback_shutter_events;
    const uint32_t keep_cb_err = diag_.callback_error_events;
    const uint32_t keep_cb_fds = diag_.callback_fds_reclaimed;
    const uint32_t keep_cb_meta = diag_.callback_meta_queries;
    const uint32_t keep_prov_ev = diag_.provider_status_events;
    const uint32_t keep_hbm_req = diag_.hbm_buffer_requests;
    const uint32_t keep_hbm_ret = diag_.hbm_buffer_returns;
    const uint32_t keep_fmq_obs = diag_.fmq_results_observed;
    const uint32_t keep_ref_ack = diag_.binder_ref_acks;
    const uint32_t keep_lens_sw = diag_.lens_switch_count;
    const uint32_t keep_bg_ev = diag_.bgservice_cb_events;
    const uint32_t keep_pipe_peak = diag_.preview_inflight_peak;
    const uint32_t keep_map_hits = diag_.hbm_mmap_cache_hits;
    const uint32_t keep_map_misses = diag_.hbm_mmap_cache_misses;
    const uint32_t keep_still_blob_ok = diag_.still_blob_captures_ok;
    const uint32_t keep_still_blob_rej = diag_.still_blob_integrity_rejects;
    const uint32_t keep_still_yuv_rej = diag_.still_yuv_stride_rejects;
    const uint32_t keep_dead_fast_fails = diag_.dead_transport_fast_fails;
    const uint32_t keep_still_sof_mis = diag_.still_sof_dim_mismatches;
    const uint32_t keep_death_reg = diag_.death_notifications_registered;
    const uint32_t keep_hfr_fb60 = diag_.hfr_fallback_60fps_count;
    const uint32_t keep_macro_tele = diag_.macro_physical_tele_routes;
    const uint32_t keep_highres_wide = diag_.high_res_physical_wide_routes;
    const uint32_t keep_vid_sat = diag_.video_sat_sessions_configured;
    const uint32_t keep_tz_patch = diag_.rear_blob_exif_tz_patched;
    const uint32_t keep_tz_skip = diag_.rear_blob_exif_tz_skipped;
    const uint32_t keep_vid_cap_san = diag_.video_cap_dims_sanitized_count;
    const uint32_t keep_shd_rt_fb = diag_.super_hd_runtime_fallback_normal_count;
    const uint32_t keep_hfr_batch = diag_.hfr_batches_submitted;
    const uint32_t keep_hfr_frames = diag_.hfr_frames_batched;
    const uint32_t keep_hfr_rej = diag_.hfr_cap_rejects;
    const uint32_t keep_ur_ok = diag_.ultraraw_captures_ok;
    const uint32_t keep_dps_ok = diag_.dps_bg_completed;
    const uint32_t keep_dps_fail = diag_.dps_bg_failed;
    const uint32_t keep_dps_reap = diag_.dps_timeouts_reaped;
    const uint32_t keep_vt_mis = diag_.vendor_tag_type_mismatches;
    const uint32_t keep_trunc_err = diag_.gralloc_copy_truncation_errors;
    const uint32_t keep_highres_blob = diag_.highres_blob_sessions_configured;
    const uint32_t keep_cinema_no_sat = diag_.video_cinema_sat_bypass_count;
    const uint32_t keep_highres_dual = diag_.highres_dual_out_requests;
    const uint32_t keep_hr_norm_retry = diag_.highres_normal_reconnect_retry_count;
    const uint32_t keep_hr_gpm_guard = diag_.highres_gpm_preflight_guarded;
    const uint32_t keep_night_fb = diag_.night_still_timeout_fallback_count;
    const uint32_t keep_night_flush = diag_.night_still_flush_count;
    const uint32_t keep_night_reclaim = diag_.night_still_force_reclaim_count;
    const uint32_t keep_hfr_ovlp = diag_.hfr_overlap_batches_submitted;
    /* Process-lifetime hardware-crash latches survive A10 ReleaseIdleLease and re-open;
     * only explicit Shutdown() at xring_cam_host teardown clears them. */
    const bool keep_shd_latched = super_hd_0x9004_runtime_latched_off_;
    const bool keep_norm_hr_latched = normal_highres_8192_gpm_latched_off_;
    const bool keep_night_sn_latched = preserve_runtime_latches && night_supernight_latched_off_;
    const bool keep_standby_ready =
        (diag_.state == DIJUN_AIDL_STATE_STANDBY_IDLE || diag_.state == DIJUN_AIDL_STATE_YIELDED_ROUTEB);
    memset(&diag_, 0, sizeof(diag_));
    diag_.state = keep_standby_ready ? DIJUN_AIDL_STATE_STANDBY_IDLE : DIJUN_AIDL_STATE_UNINIT;
    if (keep_standby_ready) {
        PopulateBaselineStandbyCamerasLocked();
        copy_str(diag_.reason, sizeof(diag_.reason), "aidl_standby_warming_up");
    }
    diag_.torch_single_writer_guarded = true;
    diag_.route_zoom_x100 = 100u;
    diag_.active_rel_zoom_x100 = 100u;
    diag_.video_pixel_format = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    diag_.video_dataspace = DIJUN_HAL_DATASPACE_BT709;
    diag_.video_chroma_order = DIJUN_AIDL_CHROMA_UV_YCBCR;
    diag_.reconnect_attempts = keep_reconn_att;
    diag_.reconnect_successes = keep_reconn_ok;
    diag_.idle_lease_releases = keep_idle_rel;
    diag_.yield_count = keep_yield_cnt;
    diag_.reacquire_count = keep_reacq_cnt;
    diag_.max_yield_us = keep_max_yield;
    diag_.blocked_aidl_torch_calls = keep_torch_blk;
    diag_.capture_requests_sent = keep_cap_req;
    diag_.frames_delivered_ok = keep_frames_ok;
    diag_.frame_wait_timeouts = keep_wait_to;
    diag_.transact_timeouts = keep_tx_to;
    diag_.still_captures_ok = keep_still_ok;
    diag_.raw16_captures_ok = keep_raw16_ok;
    diag_.callback_results_received = keep_cb_res;
    diag_.callback_shutter_events = keep_cb_sh;
    diag_.callback_error_events = keep_cb_err;
    diag_.callback_fds_reclaimed = keep_cb_fds;
    diag_.callback_meta_queries = keep_cb_meta;
    diag_.provider_status_events = keep_prov_ev;
    diag_.hbm_buffer_requests = keep_hbm_req;
    diag_.hbm_buffer_returns = keep_hbm_ret;
    diag_.fmq_results_observed = keep_fmq_obs;
    diag_.binder_ref_acks = keep_ref_ack;
    diag_.lens_switch_count = keep_lens_sw;
    diag_.bgservice_cb_events = keep_bg_ev;
    diag_.preview_inflight_peak = keep_pipe_peak;
    diag_.hbm_mmap_cache_hits = keep_map_hits;
    diag_.hbm_mmap_cache_misses = keep_map_misses;
    diag_.still_blob_captures_ok = keep_still_blob_ok;
    diag_.still_blob_integrity_rejects = keep_still_blob_rej;
    diag_.still_yuv_stride_rejects = keep_still_yuv_rej;
    diag_.dead_transport_fast_fails = keep_dead_fast_fails;
    diag_.still_sof_dim_mismatches = keep_still_sof_mis;
    diag_.death_notifications_registered = keep_death_reg;
    diag_.hfr_fallback_60fps_count = keep_hfr_fb60;
    diag_.macro_physical_tele_routes = keep_macro_tele;
    diag_.high_res_physical_wide_routes = keep_highres_wide;
    diag_.video_sat_sessions_configured = keep_vid_sat;
    diag_.rear_blob_exif_tz_patched = keep_tz_patch;
    diag_.rear_blob_exif_tz_skipped = keep_tz_skip;
    diag_.video_cap_dims_sanitized_count = keep_vid_cap_san;
    diag_.super_hd_runtime_fallback_normal_count = keep_shd_rt_fb;
    diag_.hfr_batches_submitted = keep_hfr_batch;
    diag_.hfr_frames_batched = keep_hfr_frames;
    diag_.hfr_cap_rejects = keep_hfr_rej;
    diag_.ultraraw_captures_ok = keep_ur_ok;
    diag_.dps_bg_completed = keep_dps_ok;
    diag_.dps_bg_failed = keep_dps_fail;
    diag_.dps_timeouts_reaped = keep_dps_reap;
    diag_.vendor_tag_type_mismatches = keep_vt_mis;
    diag_.gralloc_copy_truncation_errors = keep_trunc_err;
    diag_.highres_blob_sessions_configured = keep_highres_blob;
    diag_.video_cinema_sat_bypass_count = keep_cinema_no_sat;
    diag_.highres_dual_out_requests = keep_highres_dual;
    diag_.highres_normal_reconnect_retry_count = keep_hr_norm_retry;
    diag_.highres_gpm_preflight_guarded = keep_hr_gpm_guard;
    diag_.night_still_timeout_fallback_count = keep_night_fb;
    diag_.night_still_flush_count = keep_night_flush;
    diag_.night_still_force_reclaim_count = keep_night_reclaim;
    diag_.hfr_overlap_batches_submitted = keep_hfr_ovlp;
    initialized_ = false;
    SetTransportDeadLocked(false);
    session_invalidated_ = false;
    super_hd_0x9004_runtime_latched_off_ = keep_shd_latched;
    normal_highres_8192_gpm_latched_off_ = keep_norm_hr_latched;
    diag_.normal_highres_8192_gpm_latched_off = keep_norm_hr_latched;
    night_supernight_latched_off_ = keep_night_sn_latched;
    diag_.night_supernight_latched_off = keep_night_sn_latched;
    hfr_0x0001_runtime_latched_off_ = false;
    hfr_overlap_latched_off_ = false;
    hfr_consec_error_frames_ = 0u;
    hfr_batch_index_ = 0u;
    reconnect_not_before_us_ = 0ULL;
    active_camera_hbm_ = false;
    const uint32_t init_orig_tx_to = cfg_.transact_timeout_ms ? cfg_.transact_timeout_ms : 3000u;
    const uint32_t init_orig_lease_to = cfg_.lease_timeout_ms ? cfg_.lease_timeout_ms : 13000u;
    memset(configured_streams_, 0, sizeof(configured_streams_));
    ClearPreviewPipelineLocked();
    ClearInflightFramesLocked();
    session_next_hal_fn_ = 1u;
    pthread_mutex_unlock(&mu_);

    auto restore_standby_on_cancel = [&](bool close_binder, bool release_lease) {
        if (close_binder) CloseBinderTransportIo();
        if (release_lease) {
            ReleaseProviderLeaseIo();
            ReclaimProviderStackIo(/*force=*/true, 60u);
        }
        if (keep_standby_ready) {
            pthread_mutex_lock(&mu_);
            PopulateBaselineStandbyCamerasLocked();
            diag_.state = DIJUN_AIDL_STATE_STANDBY_IDLE;
            diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
            diag_.last_errno = 0;
            copy_str(diag_.reason, sizeof(diag_.reason), "aidl_standby_0_resident_warmup_canceled");
            pthread_mutex_unlock(&mu_);
        }
    };
    auto abort_if_canceled = [&](bool close_binder, bool release_lease) -> bool {
        if (!IsAcquireCanceled()) return false;
        restore_standby_on_cancel(close_binder, release_lease);
        return true;
    };

    if (abort_if_canceled(false, false)) return -ECANCELED;

    uint32_t step_to = 0u;
    if (!sample_step_budget(init_orig_lease_to, false, false, &step_to)) return -ETIMEDOUT;
    int rc = AcquireProviderLeaseIo(has_budget ? step_to : 0u);
    if (rc == -ECANCELED || IsAcquireCanceled()) {
        restore_standby_on_cancel(false, rc == 0);
        return -ECANCELED;
    }
    if (rc != 0) return rc;
    if (!sample_step_budget(0u, false, true, nullptr)) return -ETIMEDOUT;

    rc = OpenBinderTransportIo();
    if (rc != 0) {
        ReleaseProviderLeaseIo();
        return rc;
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        rc = CheckProviderServiceIo();
    }
    if (rc != 0) {
        CloseBinderTransportIo();
        ReleaseProviderLeaseIo();
        return rc;
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    /* Best-effort lookup of stock OS4 IAllocator/default on the same isolated binderfs;
     * when present (real silicon + allocator-enabled tests), AllocateGrallocSlotIo allocates
     * genuine XRING DMA-BUF private_handles accepted by mapper.xring.so::import_buffer. */
    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        const int opt_rc = CheckAllocatorServiceIo();
        if (has_budget && opt_rc == -ETIMEDOUT) {
            fail_budget_expired_now(true, true);
            return -ETIMEDOUT;
        }
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    /* Best-effort registration of lightweight IEventCallback with in-process IBGService/default
     * to eliminate BGService.cpp:278 2000ms synchronous wait during still captures. */
    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        const int opt_rc = RegisterBgServiceCallbackIo();
        if (has_budget && opt_rc == -ETIMEDOUT) {
            fail_budget_expired_now(true, true);
            return -ETIMEDOUT;
        }
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    /* Best-effort probe of IPostProcService/default for Wave C1 two-stage DPS (independently
     * sampled from RegisterBgServiceCallbackIo so neither can overrun the monotonic deadline). */
    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        const int opt_rc = ProbePostProcServiceIo();
        if (has_budget && opt_rc == -ETIMEDOUT) {
            fail_budget_expired_now(true, true);
            return -ETIMEDOUT;
        }
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        rc = RegisterProviderCallbackIo();
    }
    if (rc != 0) {
        CloseBinderTransportIo();
        ReleaseProviderLeaseIo();
        return rc;
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        rc = FetchVendorTagsIo();
    }
    if (rc != 0) {
        CloseBinderTransportIo();
        ReleaseProviderLeaseIo();
        return rc;
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    if (!sample_step_budget(init_orig_tx_to, true, true, &step_to)) return -ETIMEDOUT;
    {
        ScopedTransactTimeoutOverride init_step_to(
            &mu_, &active_transact_timeout_override_ms_, step_to);
        rc = DiscoverCamerasIo();
    }
    if (rc != 0) {
        CloseBinderTransportIo();
        ReleaseProviderLeaseIo();
        return rc;
    }
    if (abort_if_canceled(true, true)) return -ECANCELED;

    pthread_mutex_lock(&mu_);
    (void)ParseTruthDictFileLocked(cfg_.truth_dict_override_path);
    if (truth_binding_count_ == 0u) {
        (void)ParseTruthDictFileLocked(cfg_.truth_dict_path);
    }
    ReconcileTruthDictLocked();

    initialized_ = true;
    SetTransportDeadLocked(false);
    diag_.state = DIJUN_AIDL_STATE_READY;
    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
    diag_.last_errno = 0;
    copy_str(diag_.reason, sizeof(diag_.reason), "aidl_v2_provider_ready");
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::Init(const struct dijun_aidl_backend_cfg *cfg)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = InitCoreIo(cfg);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::ReconnectCoreIo(bool restore_streams, uint32_t budget_ms_override)
{
    const uint64_t reconn_t0_us = NowUs();
    pthread_mutex_lock(&mu_);
    if (!has_cfg_) {
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }
    const bool was_broken = (diag_.state != DIJUN_AIDL_STATE_STANDBY_IDLE &&
                             diag_.state != DIJUN_AIDL_STATE_UNINIT);
    const LastStreamConfig saved_scfg = last_stream_cfg_;
    const bool saved_0x9004_latched_off = super_hd_0x9004_runtime_latched_off_;
    const bool saved_normal_hr_latched_off = normal_highres_8192_gpm_latched_off_;
    const bool saved_night_sn_latched_off = night_supernight_latched_off_;
    const uint64_t outer_dl_us = active_transact_deadline_us_;
    if (was_broken) {
        ++diag_.reconnect_attempts;
    }
    struct dijun_aidl_backend_cfg saved_cfg = cfg_;
    pthread_mutex_unlock(&mu_);

    uint64_t reconn_deadline_us =
        (budget_ms_override > 0u)
            ? (reconn_t0_us + static_cast<uint64_t>(budget_ms_override) * 1000ULL)
            : 0ULL;
    if (outer_dl_us > 0ULL && (reconn_deadline_us == 0ULL || outer_dl_us < reconn_deadline_us)) {
        reconn_deadline_us = outer_dl_us;
    }
    uint32_t eff_init_budget_ms = 0u;
    if (reconn_deadline_us > 0ULL) {
        eff_init_budget_ms = remaining_deadline_ms(NowUs(), reconn_deadline_us);
        if (eff_init_budget_ms == 0u) {
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_PROVIDER_LEASE, -ETIMEDOUT, "reconnect_budget_exceeded");
            pthread_mutex_unlock(&mu_);
            return -ETIMEDOUT;
        }
    }

    ScopedTransactDeadline reconn_dl_guard(&mu_, &active_transact_deadline_us_, reconn_deadline_us);

    int rc = InitCoreIo(&saved_cfg, eff_init_budget_ms, /*preserve_runtime_latches=*/true);

    if (saved_0x9004_latched_off || saved_normal_hr_latched_off || saved_night_sn_latched_off) {
        pthread_mutex_lock(&mu_);
        if (saved_0x9004_latched_off) super_hd_0x9004_runtime_latched_off_ = true;
        if (saved_normal_hr_latched_off) {
            normal_highres_8192_gpm_latched_off_ = true;
            diag_.normal_highres_8192_gpm_latched_off = true;
        }
        if (saved_night_sn_latched_off) {
            night_supernight_latched_off_ = true;
            diag_.night_supernight_latched_off = true;
        }
        pthread_mutex_unlock(&mu_);
    }
    if (rc != 0) return rc;

    if (restore_streams && saved_scfg.valid) {
        uint32_t cfg_budget = 0u;
        if (reconn_deadline_us > 0ULL) {
            const uint32_t rem = remaining_deadline_ms(NowUs(), reconn_deadline_us);
            if (rem == 0u) return -ETIMEDOUT;
            const uint32_t orig_cfg_to = saved_cfg.transact_timeout_ms ? saved_cfg.transact_timeout_ms : 5000u;
            cfg_budget = (rem < orig_cfg_to) ? rem : orig_cfg_to;
        }
        ScopedTransactTimeoutOverride cfg_to(&mu_, &active_transact_timeout_override_ms_, cfg_budget);
        int crc = ConfigureStreamsCoreIo(
            saved_scfg.ohos_sensor_id,
            saved_scfg.preview_w,
            saved_scfg.preview_h,
            saved_scfg.preview_ohos_fmt,
            saved_scfg.video_w,
            saved_scfg.video_h,
            saved_scfg.video_ohos_fmt,
            saved_scfg.capture_w,
            saved_scfg.capture_h,
            saved_scfg.ohos_op_mode,
            saved_scfg.hdr_vivid_p010,
            saved_scfg.include_raw16,
            nullptr, 0u, nullptr,
            saved_scfg.fps_min,
            saved_scfg.fps_max,
            saved_scfg.ultraraw_mode);
        if (crc != 0) return crc;
    }

    if (was_broken) {
        pthread_mutex_lock(&mu_);
        ++diag_.reconnect_successes;
        pthread_mutex_unlock(&mu_);
    }
    return 0;
}

int Os4AidlHalBackend::EnsureReady(uint32_t budget_ms_override, uint64_t abs_deadline_us)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);

    pthread_mutex_lock(&mu_);
    const bool healthy = !IsTransportBrokenLocked() &&
                         (diag_.state == DIJUN_AIDL_STATE_READY || diag_.state == DIJUN_AIDL_STATE_STREAMING);
    pthread_mutex_unlock(&mu_);
    if (healthy) {
        active_transact_deferred_ = nullptr;
        pthread_mutex_unlock(&io_mu_);
        return 0;
    }

    int rc = 0;
    {
        ScopedTransactDeadline ready_dl(&mu_, &active_transact_deadline_us_, abs_deadline_us);
        rc = ReconnectCoreIo(/*restore_streams=*/false, budget_ms_override);
    }
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::ReleaseIdleLease()
{
    /* Wave C4 R1 P0-1: Reap expired DPS jobs under io_mu_ and gate Layer-4 lease release so
     * in-flight two-stage MIVI DPS jobs are NEVER killed by foreground camera Close(). */
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    const uint32_t active_dps = ActiveDpsJobCount();

    if (active_dps > 0u) {
        pthread_mutex_lock(&mu_);
        ClearPreviewPipelineLocked();
        ClearInflightFramesLocked();
        __atomic_store_n(&deferred_idle_reclaim_pending_, 1, __ATOMIC_RELEASE);
        copy_str(diag_.reason, sizeof(diag_.reason), "aidl_idle_reclaim_deferred_active_dps");
        pthread_cond_broadcast(&frame_cv_);
        pthread_mutex_unlock(&mu_);
        active_transact_deferred_ = nullptr;
        pthread_mutex_unlock(&io_mu_);
        DispatchDeferredCallbacks(&deferred);
        return -EBUSY;
    }

    const bool was_cancel_dirty =
        (__atomic_exchange_n(&acquire_canceled_dirty_atomic_, 0, __ATOMIC_ACQ_REL) != 0);
    CloseBinderTransportIo();
    ReleaseProviderLeaseIo();
    ReclaimProviderStackIo(/*force=*/was_cancel_dirty, 80u);

    pthread_mutex_lock(&mu_);
    ClearPreviewPipelineLocked();
    FreeOwnedHbmSlotsLocked();
    initialized_ = false;
    __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
    SetTransportDeadLocked(false);
    session_invalidated_ = false;
    /* b000046-r4 P0-2: Preserve process-lifetime hardware crash latches
     * (`super_hd_0x9004_runtime_latched_off_` and `normal_highres_8192_gpm_latched_off_`)
     * across A10 0-resident ReleaseIdleLease so re-opening the camera never re-triggers
     * XrCamProvider SIGABRT. Only Shutdown() resets them at process teardown. */
    diag_.normal_highres_8192_gpm_latched_off = normal_highres_8192_gpm_latched_off_;
    night_supernight_latched_off_ = false;
    diag_.night_supernight_latched_off = false;
    hfr_0x0001_runtime_latched_off_ = false;
    hfr_overlap_latched_off_ = false;
    hfr_consec_error_frames_ = 0u;
    hfr_batch_index_ = 0u;
    reconnect_not_before_us_ = 0ULL;
    active_camera_hbm_ = false;
    diag_.active_hbm_enabled = false;
    memset(configured_streams_, 0, sizeof(configured_streams_));
    memset(&last_stream_cfg_, 0, sizeof(last_stream_cfg_));
    last_settings_fps_min_ = 0;
    last_settings_fps_max_ = 0;
    ClearInflightFramesLocked();
    session_next_hal_fn_ = 1u;
    memset(hbm_pool_, 0, sizeof(hbm_pool_));
    ++diag_.idle_lease_releases;
    diag_.state = DIJUN_AIDL_STATE_STANDBY_IDLE;
    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
    diag_.last_errno = 0;
    diag_.configured_stream_count = 0u;
    copy_str(diag_.reason, sizeof(diag_.reason), "aidl_idle_lease_released_0_resident");
    pthread_cond_broadcast(&frame_cv_);
    pthread_mutex_unlock(&mu_);

    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return 0;
}

void Os4AidlHalBackend::CloseActiveSessionIo()
{
    pthread_mutex_lock(&mu_);
    const uint32_t sh = diag_.active_session_handle;
    const bool dead = transport_dead_;
    const bool stale = session_invalidated_;
    const bool bopen = binder_open_;
    const uint32_t cfg_to = cfg_.transact_timeout_ms;
    const uint64_t close_dl_us = active_transact_deadline_us_;
    diag_.active_session_handle = 0u;
    diag_.active_device_handle = 0u;
    diag_.configured_stream_count = 0u;
    active_camera_hbm_ = false;
    diag_.active_hbm_enabled = false;
    if (sh != 0u) {
        last_settings_fps_min_ = 0;
        last_settings_fps_max_ = 0;
    }
    ClearPreviewPipelineLocked();
    FreeOwnedHbmSlotsLocked();
    memset(configured_streams_, 0, sizeof(configured_streams_));
    ClearInflightFramesLocked();
    session_next_hal_fn_ = 1u;
    pthread_cond_broadcast(&frame_cv_);
    pthread_mutex_unlock(&mu_);

    if (sh == 0u) return;

    /* b000039 Track-A2 (Bug A3a):
     * Skip RPCs ONLY when Binder transport itself is dead (dead == true).
     * Even if a prior live-transport PROC_REQ timed out (stale == true, dead == false)
     * OR DIJUN_AIDL_TX_SESS_FLUSH returns -ETIMEDOUT / non-fatal error, we MUST still
     * execute bounded-timeout DIJUN_AIDL_TX_SESS_CLOSE BEFORE releasing the session handle
     * or closing /dev/cam_binderfs! Otherwise XrCamProvider receives BR_DEAD_BINDER on the
     * still-registered callback death recipient and calls AidlCameraDeviceSession.cpp:601
     * serviceDied() -> abort() (SIGABRT). */
    const uint32_t close_flush_to_ms = (cfg_to > 0u && cfg_to < 1200u) ? cfg_to : 1200u;
    const uint32_t close_sess_to_ms  = (cfg_to > 0u && cfg_to < 1500u) ? cfg_to : 1500u;
    bool peer_dead_now = dead;
    if (!dead && tx_buf_ && rx_buf_ && binder_ops_.transact && bopen) {
        struct dijun_aidl_parcel_buf req{}, rep{};
        int frc = 0;
        if (!stale) {
            uint32_t eff_flush_to = close_flush_to_ms;
            if (close_dl_us > 0ULL) {
                const uint32_t rem = remaining_deadline_ms(NowUs(), close_dl_us);
                if (rem == 0u) {
                    eff_flush_to = 0u;
                } else if (rem < eff_flush_to) {
                    eff_flush_to = rem;
                }
            }
            if (eff_flush_to > 0u) {
                dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
                dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
                if (dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR)) {
                    ScopedTransactTimeoutOverride flush_to(&mu_, &active_transact_timeout_override_ms_, eff_flush_to);
                    frc = binder_ops_.transact(sh, DIJUN_AIDL_TX_SESS_FLUSH, 0u, &req, &rep, binder_ctx_);
                }
                if (is_transport_dead_err(frc)) {
                    pthread_mutex_lock(&mu_);
                    SetTransportDeadLocked(true);
                    pthread_mutex_unlock(&mu_);
                    peer_dead_now = true;
                }
            }
        }
        if (!peer_dead_now && !IsTransportDeadFast()) {
            uint32_t eff_close_to = close_sess_to_ms;
            if (close_dl_us > 0ULL) {
                const uint32_t rem = remaining_deadline_ms(NowUs(), close_dl_us);
                if (rem == 0u) {
                    eff_close_to = 0u;
                } else if (rem < eff_close_to) {
                    eff_close_to = rem;
                }
            }
            if (eff_close_to > 0u) {
                dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
                dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
                int crc = 0;
                if (dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR)) {
                    ScopedTransactTimeoutOverride close_to(&mu_, &active_transact_timeout_override_ms_, eff_close_to);
                    crc = binder_ops_.transact(sh, DIJUN_AIDL_TX_SESS_CLOSE, 0u, &req, &rep, binder_ctx_);
                }
                if (is_transport_dead_err(crc)) {
                    pthread_mutex_lock(&mu_);
                    SetTransportDeadLocked(true);
                    pthread_mutex_unlock(&mu_);
                    peer_dead_now = true;
                }
            }
        }
    }
    if (!peer_dead_now && !IsTransportDeadFast()) {
        (void)ClearDeathNotificationIo(sh, kDeathCookieSession);
    }
    if (!peer_dead_now && !IsTransportDeadFast() && binder_ops_.release_handle) {
        (void)binder_ops_.release_handle(sh, binder_ctx_);
    }
}

void Os4AidlHalBackend::CloseAllDeviceHandlesIo()
{
    uint32_t handles[DIJUN_AIDL_MAX_CAMERAS];
    size_t hcnt = 0u;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < camera_count_; ++i) {
        if (cameras_[i].device_handle != 0u) {
            handles[hcnt++] = cameras_[i].device_handle;
            cameras_[i].device_handle = 0u;
        }
    }
    pthread_mutex_unlock(&mu_);

    for (size_t i = 0u; i < hcnt; ++i) {
        if (binder_ops_.release_handle) {
            (void)binder_ops_.release_handle(handles[i], binder_ctx_);
        }
    }
}

void Os4AidlHalBackend::Shutdown()
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    pthread_mutex_lock(&mu_);
    DijunDpsSessionManager *dps_mgr = dps_mgr_;
    __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&mu_);
    if (dps_mgr) {
        (void)dps_mgr->CancelAllPending(-ECANCELED, 0ULL);
    }
    CloseBinderTransportIo();
    ReleaseProviderLeaseIo();
    ClearVideoSnapshotCache(true);
    pthread_mutex_lock(&mu_);
    ClearPreviewPipelineLocked();
    FreeOwnedHbmSlotsLocked();
    initialized_ = false;
    SetTransportDeadLocked(false);
    session_invalidated_ = false;
    /* Shutdown() terminates the backend / xring_cam_host lifecycle and resets all latches. */
    super_hd_0x9004_runtime_latched_off_ = false;
    normal_highres_8192_gpm_latched_off_ = false;
    diag_.normal_highres_8192_gpm_latched_off = false;
    night_supernight_latched_off_ = false;
    diag_.night_supernight_latched_off = false;
    hfr_0x0001_runtime_latched_off_ = false;
    hfr_overlap_latched_off_ = false;
    hfr_consec_error_frames_ = 0u;
    hfr_batch_index_ = 0u;
    reconnect_not_before_us_ = 0ULL;
    memset(&last_stream_cfg_, 0, sizeof(last_stream_cfg_));
    last_settings_fps_min_ = 0;
    last_settings_fps_max_ = 0;
    memset(hbm_pool_, 0, sizeof(hbm_pool_));
    diag_.state = DIJUN_AIDL_STATE_UNINIT;
    pthread_cond_broadcast(&frame_cv_);
    pthread_mutex_unlock(&mu_);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
}

uint32_t Os4AidlHalBackend::PopulateSensorDescs(struct dijun_cam_sensor_desc *out_descs, uint32_t max_descs) const
{
    if (!out_descs || max_descs == 0u) return 0u;
    pthread_mutex_lock(&mu_);
    uint32_t written = 0u;
    /* Emit at most ONE canonical descriptor per unique ohos_sensor_id (0..DIJUN_CAM_MAX_SENSORS-1)
     * so Xiaomi multi-logical topologies (totalnum=11) never emit duplicate device/0 or evict device/1! */
    for (uint32_t sid = 0u; sid < DIJUN_CAM_MAX_SENSORS && written < max_descs; ++sid) {
        const size_t idx = SelectBestCameraIndexLocked(sid);
        if (idx >= camera_count_) continue;
        const struct dijun_aidl_camera_entry &c = cameras_[idx];
        struct dijun_cam_sensor_desc &d = out_descs[written++];
        memset(&d, 0, sizeof(d));
        d.sensor_id = c.ohos_sensor_id;
        d.facing = c.facing;
        d.orientation = c.orientation;
        d.active_width = c.active_w;
        d.active_height = c.active_h;
        d.preview_width = (c.facing == DIJUN_CAM_FACING_FRONT) ? 1440u : 1920u;
        d.preview_height = 1080u;
        d.flash_available = c.flash_available ? 1u : 0u;
        d.hal_backend = (diag_.state == DIJUN_AIDL_STATE_FAILED)
                            ? DIJUN_CAM_BACKEND_DEGRADED_SW
                            : DIJUN_CAM_BACKEND_OS4_HW;
        d.online = 1u;
        snprintf(d.camera_id, sizeof(d.camera_id), "device/%u", c.ohos_sensor_id);
        if (c.ohos_sensor_id == 0u) copy_str(d.sensor_name, sizeof(d.sensor_name), "ovx9100_sat");
        else if (c.ohos_sensor_id == 1u) copy_str(d.sensor_name, sizeof(d.sensor_name), "ov32b");
        else if (c.ohos_sensor_id == 2u) copy_str(d.sensor_name, sizeof(d.sensor_name), "s5kjn1_uw");
        else if (c.ohos_sensor_id == 3u) copy_str(d.sensor_name, sizeof(d.sensor_name), "imx858_tele");
        else copy_str(d.sensor_name, sizeof(d.sensor_name), "ovx9100_wide");
    }
    pthread_mutex_unlock(&mu_);
    return written;
}

bool Os4AidlHalBackend::GetCameraEntryByOhosSensor(uint32_t ohos_sensor_id, struct dijun_aidl_camera_entry *out) const
{
    if (!out) return false;
    pthread_mutex_lock(&mu_);
    const uint32_t lookup = (ohos_sensor_id == 5u) ? 1u : ohos_sensor_id;
    const size_t idx = SelectBestCameraIndexLocked(lookup);
    if (idx < camera_count_) {
        *out = cameras_[idx];
        pthread_mutex_unlock(&mu_);
        return true;
    }
    pthread_mutex_unlock(&mu_);
    return false;
}

int Os4AidlHalBackend::OpenDeviceHandleIo(size_t cam_idx)
{
    pthread_mutex_lock(&mu_);
    if (cam_idx >= camera_count_ || !cameras_[cam_idx].valid) {
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }
    if (cameras_[cam_idx].device_handle != 0u) {
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    const uint32_t ph = diag_.provider_handle;
    char aidl_id[64];
    copy_str(aidl_id, sizeof(aidl_id), cameras_[cam_idx].aidl_id);
    pthread_mutex_unlock(&mu_);

    struct dijun_aidl_parcel_buf req{}, rep{};
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_PROVIDER_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_string16(&req, aidl_id)) {
        return -ENOSPC;
    }
    int rc = TransactBoundedIo(ph, DIJUN_AIDL_TX_PROV_GET_CAM_DEV, kBinderFlagAcceptFds, &req, &rep, 3000u);
    if (rc != 0) {
        if (is_transport_dead_err(rc)) {
            pthread_mutex_lock(&mu_);
            SetTransportDeadLocked(true);
            pthread_mutex_unlock(&mu_);
        }
        return rc;
    }
    int32_t exc = 0, serr = 0;
    uint32_t dh = 0u;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
        !dijun_aidl_parcel_read_strong_binder_handle(&rep, &dh) || dh == 0u) {
        return -EIO;
    }
    pthread_mutex_lock(&mu_);
    if (cam_idx < camera_count_) {
        cameras_[cam_idx].device_handle = dh;
    }
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::OpenCameraSessionCoreIo(uint32_t ohos_sensor_id)
{
    pthread_mutex_lock(&mu_);
    const bool need_init = IsTransportBrokenLocked();
    pthread_mutex_unlock(&mu_);
    if (need_init) {
        int rrc = ReconnectCoreIo(/*restore_streams=*/false);
        if (rrc != 0) return rrc;
    }

    const uint32_t lookup = (ohos_sensor_id == 5u) ? 1u : ohos_sensor_id;

    pthread_mutex_lock(&mu_);
    size_t idx = SelectBestCameraIndexLocked(lookup);
    if (idx >= camera_count_ && (lookup == 4u || lookup == 2u || lookup == 3u)) {
        idx = SelectBestCameraIndexLocked(0u);
    }
    if (idx >= camera_count_) {
        LatchFailLocked(DIJUN_AIDL_STAGE_OPEN_DEVICE, -ENODEV, "requested_ohos_sensor_not_discovered");
        pthread_mutex_unlock(&mu_);
        return -ENODEV;
    }
    if (diag_.active_session_handle != 0u && diag_.active_ohos_sensor_id == lookup) {
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    pthread_mutex_unlock(&mu_);

    CloseActiveSessionIo();

    size_t open_idx = idx;
    const int odrc = OpenDeviceHandleIo(open_idx);
    if (odrc == -ETIMEDOUT) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_OPEN_DEVICE, -ETIMEDOUT, "open_device_handle_deadline_exceeded");
        pthread_mutex_unlock(&mu_);
        return -ETIMEDOUT;
    }
    if (odrc != 0 && lookup != 1u) {
        pthread_mutex_lock(&mu_);
        const size_t fallback_idx = SelectBestCameraIndexLocked(0u);
        if (fallback_idx < camera_count_ && cameras_[fallback_idx].device_handle != 0u) {
            open_idx = fallback_idx;
        }
        pthread_mutex_unlock(&mu_);
    }

    pthread_mutex_lock(&mu_);
    const uint32_t dev_h = (open_idx < camera_count_) ? cameras_[open_idx].device_handle : 0u;
    char aidl_id[64];
    copy_str(aidl_id, sizeof(aidl_id), (open_idx < camera_count_) ? cameras_[open_idx].aidl_id : "");
    if (dev_h == 0u) {
        LatchFailLocked(DIJUN_AIDL_STAGE_OPEN_DEVICE, -ENODEV, "device_handle_unavailable");
        pthread_mutex_unlock(&mu_);
        return -ENODEV;
    }
    pthread_mutex_unlock(&mu_);

    struct dijun_aidl_parcel_buf req{}, rep{};
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    if (!dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_DEVICE_DESCRIPTOR) ||
        !dijun_aidl_parcel_write_strong_binder_local(&req, kLocalDevCbPtr, reinterpret_cast<uintptr_t>(this), kVintfStability)) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_OPEN_DEVICE, -ENOSPC, "open_device_marshal_failed");
        pthread_mutex_unlock(&mu_);
        return -ENOSPC;
    }
    int rc = TransactBoundedIo(dev_h, DIJUN_AIDL_TX_DEV_OPEN, kBinderFlagAcceptFds, &req, &rep, 5000u);
    if (rc != 0) {
        pthread_mutex_lock(&mu_);
        if (is_transport_dead_err(rc)) SetTransportDeadLocked(true);
        LatchFailLocked(DIJUN_AIDL_STAGE_OPEN_DEVICE, rc, "camera_device_open_transact_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }
    int32_t exc = 0, serr = 0;
    uint32_t shandle = 0u;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
        !dijun_aidl_parcel_read_strong_binder_handle(&rep, &shandle) || shandle == 0u) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_OPEN_DEVICE, -EIO, "camera_device_open_returned_null_session");
        pthread_mutex_unlock(&mu_);
        return -EIO;
    }

    pthread_mutex_lock(&mu_);
    diag_.active_device_handle = dev_h;
    diag_.active_session_handle = shandle;
    diag_.active_ohos_sensor_id = lookup;
    diag_.active_physical_sensor_id = (lookup == 0u) ? 4u : lookup;
    active_camera_hbm_ = (open_idx < camera_count_) ? cameras_[open_idx].hbm_supported : false;
    active_camera_w_ = (open_idx < camera_count_ && cameras_[open_idx].active_w > 0u) ? cameras_[open_idx].active_w : 4096u;
    active_camera_h_ = (open_idx < camera_count_ && cameras_[open_idx].active_h > 0u) ? cameras_[open_idx].active_h : 3072u;
    active_camera_max_jpeg_size_ = (open_idx < camera_count_ && cameras_[open_idx].max_jpeg_size >= 4u * 1024u * 1024u)
                                       ? cameras_[open_idx].max_jpeg_size
                                       : DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES;
    diag_.active_hbm_enabled = active_camera_hbm_;
    copy_str(diag_.active_aidl_id, sizeof(diag_.active_aidl_id), aidl_id);
    diag_.state = DIJUN_AIDL_STATE_READY;
    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
    diag_.last_errno = 0;
    session_next_hal_fn_ = 1u;
    pthread_mutex_unlock(&mu_);
    (void)RegisterDeathNotificationIo(shandle, kDeathCookieSession);
    return 0;
}

int Os4AidlHalBackend::OpenCameraSession(uint32_t ohos_sensor_id)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = OpenCameraSessionCoreIo(ohos_sensor_id);
    if (is_transport_dead_err(rc)) {
        if (ReconnectCoreIo(/*restore_streams=*/false) == 0) {
            rc = OpenCameraSessionCoreIo(ohos_sensor_id);
        }
    }
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

void Os4AidlHalBackend::ResolveVideoColorFormat(
    int32_t ohos_video_fmt,
    bool hdr_vivid_p010,
    bool is_front,
    int32_t *out_hal_fmt,
    int32_t *out_hal_dataspace,
    uint32_t *out_chroma_order) noexcept
{
    const bool want_p010 = (!is_front) &&
        (hdr_vivid_p010 || ohos_video_fmt == 6 || ohos_video_fmt == 35 ||
         ohos_video_fmt == 54 || ohos_video_fmt == 2001);
    if (want_p010) {
        if (out_hal_fmt) *out_hal_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_P010;
        if (out_hal_dataspace) *out_hal_dataspace = DIJUN_HAL_DATASPACE_BT2020_HLG;
        if (out_chroma_order) *out_chroma_order = DIJUN_AIDL_CHROMA_UV_YCBCR;
    } else {
        if (out_hal_fmt) *out_hal_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
        if (out_hal_dataspace) *out_hal_dataspace = DIJUN_HAL_DATASPACE_BT709;
        if (out_chroma_order) *out_chroma_order = DIJUN_AIDL_CHROMA_UV_YCBCR;
    }
}

uint32_t Os4AidlHalBackend::ResolveHalOpMode(
    bool is_front,
    uint32_t ohos_sensor_id,
    uint32_t ohos_op_mode,
    bool sat_enabled,
    uint32_t capture_w,
    uint32_t capture_h,
    bool include_raw16,
    bool allow_super_hd_0x9004,
    uint8_t ultraraw_mode) noexcept
{
    if (ohos_op_mode == 6u || ohos_op_mode == 13u) {
        return DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
    }
    if (ohos_op_mode == 2u || ohos_op_mode == 9u || ohos_op_mode == 12u ||
        ohos_op_mode == 20u || ohos_op_mode == 24u) {
        return DIJUN_OS4_OPMODE_VIDEO_STD;
    }
    /* Wave C1 Pillar 4 (P0-3): Route 14-bit UltraRAW captures to stock OS4 OpModes
     * 0x900B (AlgoUltraRaw, 12MP) or 0x900C (AlgoManualHdUltraRaw, 50MP). */
    if (!is_front && (include_raw16 || ultraraw_mode != 0u)) {
        const bool want_hd_ur =
            (ultraraw_mode == DIJUN_ULTRARAW_MODE_14BIT_50MP) ||
            (capture_w >= 8000u && capture_h >= 6000u);
        return want_hd_ur ? DIJUN_OS4_OPMODE_HD_ULTRARAW : DIJUN_OS4_OPMODE_ULTRARAW;
    }
    const bool is_high_res_50mp =
        !include_raw16 && (ohos_op_mode == 14u || (capture_w >= 8000u && capture_h >= 6000u));
    if (!is_front && ohos_sensor_id == 4u && is_high_res_50mp) {
        /* b000044 B44-2 (P0-3): Stock OS4.0.5.0 mivivendorstreamconfig.json:546-578 &
         * librcam.suite.realtime.so::OnInitialize @ 0x2041c..0x204cc bind 0x9004 (AlgoQCFAMFNR)
         * to dual internal CIRAW (format=9001) + SuperHDPip/QuadRaw + AttachPreview, which
         * crashes vendor AIDL HAL (-EPIPE/-32) on first preview frame under 2-stream bridge.
         * Default sensor=4 50MP HIGH-RES to 0x0000 NORMAL (matching silicon-proven sensor=2/3 and
         * mivivendorstreamconfig.json:1039-1070 RoleIds=[64,0,20,21]); keep opt-in 0x9004 guarded
         * by runtime -32 downgrade state machine. */
        return allow_super_hd_0x9004 ? DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC : DIJUN_OS4_OPMODE_NORMAL;
    }
    if (!is_front && sat_enabled && ohos_sensor_id == 0u) {
        return DIJUN_OS4_OPMODE_SAT_MULTI_CAM;
    }
    return DIJUN_OS4_OPMODE_NORMAL;
}

bool Os4AidlHalBackend::IsRearSatStillBlobOpMode(
    bool is_front,
    uint32_t ohos_sensor_id,
    uint32_t ohos_op_mode,
    bool sat_enabled,
    uint32_t capture_w,
    uint32_t capture_h,
    bool include_raw16,
    bool allow_super_hd_0x9004,
    uint8_t ultraraw_mode) noexcept
{
    if (is_front || include_raw16 || ultraraw_mode != 0u) return false;
    const uint32_t op = ResolveHalOpMode(
        is_front, ohos_sensor_id, ohos_op_mode, sat_enabled,
        capture_w, capture_h, include_raw16, allow_super_hd_0x9004, ultraraw_mode);
    if (op == DIJUN_OS4_OPMODE_SAT_MULTI_CAM || op == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
        return true;
    }
    /* b000044 R6-1 (P0-3): Rear 50MP high-res (>=8000x6000) still capture on physical wide
     * sensor=4 (and physical UW/tele sensor=2/3) over 0x0000 NORMAL bypasses MIVI
     * (libmicamera_hal_core.so::VendorCameraSession::createSession @ 0x47e52c -> PlatformUtilsImpl
     * vtable[0,1] @ 0x29d5f8 return false) and selects RCam RciGetThirdPartySuiteTopology ->
     * SingleCameraJpegTopo (librcam.node.jpeg.so HW JPEG). Routing 50MP stills over
     * HAL_PIXEL_FORMAT_BLOB (0x21, ~16-32 MiB compressed JPEG) avoids the 64.000 MiB (0x04000000)
     * uncompressed 72 MiB NV12 cliff and reuses silicon-verified blob_tz_patch (+08:00). */
    if (op == DIJUN_OS4_OPMODE_NORMAL &&
        capture_w >= 8000u && capture_h >= 6000u &&
        (ohos_sensor_id == 4u || ohos_sensor_id == 2u || ohos_sensor_id == 3u)) {
        return true;
    }
    return false;
}

uint32_t Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(
    uint32_t camera_max_jpeg_size,
    uint32_t capture_w,
    uint32_t capture_h) noexcept
{
    uint32_t max_jpg = camera_max_jpeg_size;
    if (max_jpg < 4u * 1024u * 1024u) max_jpg = DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES;
    /* b000044 R7-1 (P0-3): Binary-verified OS4 libjpeg_x_sdk.so::ImageSdk::calcBufferSize (@ 0x2fe68)
     * + JpegEncSdk::initJpegEncParams (@ 0x20328) + ImageEncSdk::encodeCommon (@ 0x4c958) and
     * librcam_buffermanager.so::ImageBufferUtils::GetJpegBlobPlaneSize (@ 0x3ea24..0x3ea64):
     *   - HW JPEG encoder enforces output buffer >= w * h * 1.5 (75,497,472 B = 72.00 MiB at 8192x6144)
     *     and OS4 GetJpegBlobPlaneSize adds 8 + 65536 + 102400 B (75,665,416 B -> 75,669,504 B 4K-aligned).
     *   - Verified android.hardware.graphics.allocator-V2-xring.so::allocator_allocate (@ 0x20a78..0x20aac)
     *     routes non-protected HAL_PIXEL_FORMAT_BLOB (usage=0x20003) onto "system" dmabuf heap (no 64 MiB
     *     xring_cpa cap). R6's 32..48 MiB clamp caused ImageEncSdk::encodeCommon rejection -> RCamJPEGEncNode
     *     skipping OutputPortProcessDone -> 3.4s EDR timeout -> do_xrisp_ramlog + SIGABRT. */
    if (capture_w >= 8000u && capture_h >= 6000u) {
        const uint64_t raw_yuv_bytes =
            (static_cast<uint64_t>(capture_w) * static_cast<uint64_t>(capture_h) * 3ULL) / 2ULL;
        const uint64_t os4_jpeg_floor = raw_yuv_bytes + 8ULL + 65536ULL + 102400ULL;
        constexpr uint32_t kMaxHighResBlobBytes = 80u * 1024u * 1024u;
        const uint32_t min_highres_blob = static_cast<uint32_t>((os4_jpeg_floor + 4095ULL) & ~4095ULL);
        if (max_jpg < min_highres_blob) max_jpg = min_highres_blob;
        if (max_jpg > kMaxHighResBlobBytes) max_jpg = kMaxHighResBlobBytes;
    } else if (max_jpg > 64u * 1024u * 1024u) {
        max_jpg = 64u * 1024u * 1024u;
    }
    return (max_jpg + 4095u) & ~4095u;
}

int32_t Os4AidlHalBackend::ResolveXiaomiAppModule(
    uint32_t ohos_op_mode,
    uint32_t hal_op_mode) noexcept
{
    /* b000046 R1 (P1-1): Active HAL opMode takes precedence over caller OHOS opMode.
     * When SlowMo (mode=6/13) downgrades from 0x0001 to 0x8004@60fps (VIDEO_STD),
     * sessionParams and every subsequent CaptureRequest MUST send VIDEO (0xA2),
     * never stale SLOWMO (0xAC). */
    if (hal_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
        return DIJUN_XIAOMI_APP_MODULE_SLOWMO;
    }
    if (hal_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD) {
        return DIJUN_XIAOMI_APP_MODULE_VIDEO;
    }
    if (ohos_op_mode == 6u || ohos_op_mode == 13u) {
        return DIJUN_XIAOMI_APP_MODULE_SLOWMO;
    }
    if (ohos_op_mode == 2u || ohos_op_mode == 9u || ohos_op_mode == 12u ||
        ohos_op_mode == 20u || ohos_op_mode == 24u) {
        return DIJUN_XIAOMI_APP_MODULE_VIDEO;
    }
    if (ohos_op_mode == 4u) return DIJUN_XIAOMI_APP_MODULE_NIGHT;
    if (ohos_op_mode == 3u) return DIJUN_XIAOMI_APP_MODULE_PORTRAIT;
    if (ohos_op_mode == 11u) return DIJUN_XIAOMI_APP_MODULE_PRO;
    /* b000044 R7-1 (P0-3): Reserve xiaomi.app.module=SUPER_HD (0xAF / 175) strictly for
     * 0x9004 AlgoQCFAMFNR sessions; on 0x0000 NORMAL third-party SingleCameraJpegTopo,
     * injecting SUPER_HD (175) mismatches the non-MIVI pipeline -> use PHOTO (0xA3 / 163). */
    if (hal_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
        return DIJUN_XIAOMI_APP_MODULE_SUPER_HD;
    }
    return DIJUN_XIAOMI_APP_MODULE_PHOTO;
}

uint32_t Os4AidlHalBackend::ResolveEffectiveOhosSensorId(
    uint32_t req_ohos_sensor_id,
    uint32_t ohos_op_mode,
    uint32_t capture_w,
    uint32_t capture_h,
    bool include_raw16,
    bool has_wide_phys,
    bool has_tele_phys) noexcept
{
    if (req_ohos_sensor_id != 0u) {
        return req_ohos_sensor_id;
    }
    /* B43-3 (1b): OS4 RciCameraInfoUtils::GetUserTransitionType rejects HFR on logical
     * 3-cam (logicalCameraId=4); bind rear SlowMo/HFR directly to physical main wide camId=0 (sid=4). */
    if ((ohos_op_mode == 6u || ohos_op_mode == 13u) && has_wide_phys) {
        return 4u;
    }
    /* B43-3 (1d): Lock rear Macro photo/video to physical 5x periscope tele camId=3 (sid=3)
     * so RciMcPolicy::CheckFallback T->W can never pull macro back onto wide main. */
    if ((ohos_op_mode == 8u || ohos_op_mode == 9u) && has_tele_phys) {
        return 3u;
    }
    /* B43-3 (1c): Route rear 50MP HIGH-RES (8192x6144 / mode=14) directly to physical 50MP
     * Remosaic wide main sensor camId=0 (sid=4). */
    if (!include_raw16 && has_wide_phys &&
        (ohos_op_mode == 14u || (capture_w >= 8000u && capture_h >= 6000u))) {
        return 4u;
    }
    return req_ohos_sensor_id;
}

uint8_t Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
    bool is_front,
    uint32_t eff_ohos_sensor_id,
    uint32_t hal_op_mode,
    uint32_t video_w,
    uint32_t video_h,
    int32_t fps_max,
    uint32_t ohos_op_mode,
    bool video_dims_sanitized) noexcept
{
    /* Binary-verified OS4 librcam_rci_module.so::DetermineStabilizationMode (@ 0x28b34)
     * + librcam.suite.realtime.so::GetVideoMode (@ 0x23b34):
     *   - stabMode=0 bypasses roleId==60 SAT check -> SingleVideoNoEIS (RciVideoMode=2);
     *   - PREVIEW_STABILIZATION(2) sets m_stabMode=1 (EIS2) -> roleId==60 enters
     *     RciVideoMode=4 (MultiCameraVideoTopo / SatVideoRealtimePipeline with RCamSatNode);
     *   - b000044 R6-1 (P0-2): ALL >=60fps video (both 1080p60 & 4K60) MUST use stabMode=0
     *     (SingleVideoNoEIS) to avoid RciVideoMode=4 SAT+EIS2 -32 crash under 3-stream bridge;
     *   - b000044 R7-1 (P0-2): OHOS_OP_MODE_CINEMA_VIDEO (mode=24), sanitized non-standard
     *     video streams, or any video dim outside stock MIVI SAT table {1280x720, 1920x1080,
     *     3840x2160} (e.g. R6 2400x1352) MUST stay on stabMode=0 (SingleVideoNoEIS) to avoid
     *     AuxThreadPool_6 null-deref SIGSEGV in RCamSatNode/RCamMISV2Node;
     *   - Standard <=30fps rear logical 0x8004 (mode=2 1080p30 / 4K30 / 1080p24) retains
     *     PREVIEW_STABILIZATION(2) + eisMode=1 so b000043-verified 5x tele SAT stays active;
     *   - 0x0001 HFR strictly remains at 0 (requires stabMode=0 for RciVideoMode=5). */
    if (is_front || eff_ohos_sensor_id != 0u || hal_op_mode != DIJUN_OS4_OPMODE_VIDEO_STD) {
        return 0u;
    }
    if (fps_max >= 60 || ohos_op_mode == 24u || video_dims_sanitized) {
        return 0u;
    }
    if (video_w > 0u && video_h > 0u) {
        const bool is_std_sat_video_dim =
            (video_w == 1920u && video_h == 1080u) ||
            (video_w == 3840u && video_h == 2160u) ||
            (video_w == 1280u && video_h == 720u);
        if (!is_std_sat_video_dim) {
            return 0u;
        }
    }
    return 2u; /* ANDROID_CONTROL_VIDEO_STABILIZATION_MODE_PREVIEW_STABILIZATION */
}

bool Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
    uint32_t hal_op_mode,
    int32_t stream_id,
    bool is_blob_req,
    bool has_preview_stream) noexcept
{
    /* b000044 R7-1 (P0-3): Under 0x0000 NORMAL + Preview(0x23) + Still(0x21 BLOB), OS4
     * RciGetThirdPartySuiteTopology selects SingleCameraJpegTopo (RciRealtimeSuite port 2 ->
     * RciYuv2JpegSuite port 0). Binary-verified RciRealtimeSuite::OnSelfCheckOutput (@ 0x32978..0x32c20)
     * checks m_isNormalOpMode && m_hasJpegSnapStream and scans bufReqList for port 0 (PREVIEW);
     * when CaptureRequest omits Stream 1 (PREVIEW), bufReqListSize==0 skips SetBufferOutput(idx, 2),
     * starving RciYuv2JpegSuite -> 3.4s EDR timeout -> do_xrisp_ramlog + SIGABRT. */
    return (hal_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
            stream_id == DIJUN_AIDL_STREAM_STILL &&
            is_blob_req &&
            has_preview_stream);
}

uint64_t Os4AidlHalBackend::ResolveStreamUsage(
    int32_t stream_id,
    bool allow_afbc_zero_copy) noexcept
{
    if (stream_id == DIJUN_AIDL_STREAM_STILL || stream_id == DIJUN_AIDL_STREAM_RAW16) {
        /* Still/JPEG/thumbnail/RAW16 buffers always require CPU readback */
        return 0x03ULL /* CPU_READ_OFTEN */ | 0x20000ULL /* HW_CAMERA_WRITE */;
    }
    if (stream_id == DIJUN_AIDL_STREAM_VIDEO) {
        return allow_afbc_zero_copy
                   ? (0x10000ULL /* HW_VIDEO_ENCODER */ | 0x20000ULL /* HW_CAMERA_WRITE */)
                   : (0x03ULL | 0x10000ULL | 0x20000ULL);
    }
    /* DIJUN_AIDL_STREAM_PREVIEW */
    return allow_afbc_zero_copy
               ? (0x100ULL /* GPU_TEXTURE */ | 0x20000ULL /* HW_CAMERA_WRITE */)
               : (0x03ULL | 0x100ULL | 0x20000ULL);
}

void Os4AidlHalBackend::ResolveSessionFpsRange(
    uint32_t hal_op_mode,
    int32_t req_fps_min,
    int32_t req_fps_max,
    int32_t out_fps[2]) noexcept
{
    if (!out_fps) return;
    if (hal_op_mode == DIJUN_OS4_OPMODE_HFR_SLOWMO) {
        /* Wave C1 Pillar 3 (P0-3): Unblock true 240fps on ConstrainedHighSpeed while
         * preserving 120fps default when caller requests <=120fps or leaves range unset. */
        if (req_fps_max >= 240 && (req_fps_min <= 0 || req_fps_min <= 240)) {
            out_fps[0] = 240;
            out_fps[1] = 240;
        } else {
            out_fps[0] = 120;
            out_fps[1] = 120;
        }
        return;
    }
    if (req_fps_min > 0 && req_fps_max >= req_fps_min && req_fps_max <= 240) {
        out_fps[0] = req_fps_min;
        out_fps[1] = req_fps_max;
        return;
    }
    out_fps[0] = 15;
    out_fps[1] = 30;
}

bool Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(
    uint32_t w,
    uint32_t h,
    uint32_t *out_w,
    uint32_t *out_h) noexcept
{
    uint32_t rw = w;
    uint32_t rh = h;
    bool sanitized = false;
    /* b000040 Q5-2 & b000044 R7-1 (P0-2):
     *   1) Ultrawide non-16:9 video streams (w * 9 > h * 17, e.g. 2336x1080 / 2400x1080) hit
     *      XRING ISP FW node_pe_stripe.c:582 pe_strps_calc_crop() -> align to 16:9.
     *   2) Non-standard / non-64-aligned or non-16-aligned video streams outside the standard
     *      OS4/OHOS video whitelist (e.g. mode=24 prev=2400x1352 where 2400%64==32, 1352%16==8)
     *      bypassed the aspect-ratio check and crashed XrCamProvider AuxThreadPool_6 (SIGSEGV).
     *   Preserve all standard video sizes (8K/4K/2720x1536/1080p/720p/4:3) untouched. */
    const bool is_std_video_dim =
        (w == 7680u && h == 4320u) ||
        (w == 3840u && h == 2160u) ||
        (w == 2720u && h == 1536u) ||
        (w == 1920u && h == 1080u) ||
        (w == 1280u && h == 720u) ||
        (w == 1920u && h == 1440u) ||
        (w == 1440u && h == 1080u) ||
        (w == 1280u && h == 960u) ||
        (w == 960u && h == 720u) ||
        (w == 720u && h == 480u) ||
        (w == 640u && h == 480u);
    if (w > 0u && h > 0u && !is_std_video_dim) {
        if (static_cast<uint64_t>(w) * 9ULL > static_cast<uint64_t>(h) * 17ULL) {
            if (h == 1080u) {
                rw = 1920u;
            } else {
                uint32_t target_w = static_cast<uint32_t>((static_cast<uint64_t>(h) * 16ULL) / 9ULL);
                target_w = (target_w + 32u) & ~63u;
                if (target_w < 640u) target_w = 640u;
                if ((target_w & 1u) != 0u) target_w &= ~1u;
                rw = target_w;
            }
            sanitized = (rw != w || rh != h);
        } else if (w >= 1280u && h >= 720u && ((w % 64u) != 0u || (h % 16u) != 0u)) {
            if (w > 1920u && w < 3840u &&
                static_cast<uint64_t>(w) * 9ULL >= static_cast<uint64_t>(h) * 15ULL) {
                rw = 1920u;
                rh = 1080u;
            } else {
                uint32_t tw = w & ~63u;
                if (tw < 640u) tw = 640u;
                uint32_t th = h & ~15u;
                if (tw == 1920u && h >= 1080u && h <= 1120u) {
                    th = 1080u;
                } else if (th < 360u) {
                    th = 360u;
                }
                rw = tw;
                rh = th;
            }
            sanitized = (rw != w || rh != h);
        }
    }
    if (out_w) *out_w = rw;
    if (out_h) *out_h = rh;
    return sanitized;
}

bool Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(
    uint32_t cap_w,
    uint32_t cap_h,
    bool video_dims_sanitized,
    uint32_t *out_w,
    uint32_t *out_h) noexcept
{
    uint32_t rw = cap_w;
    uint32_t rh = cap_h;
    bool sanitized = false;
    /* b000044 B44-2 & R7-1 (P0-2):
     *   1) Unconditionally sanitize ultrawide video companion capture dims (cap_w * 9 > cap_h * 17,
     *      e.g. 4096x1888 @ 1080p60) to 64-aligned 16:9 (4096x2304).
     *   2) When preview/video dims were sanitized onto 16:9 (e.g. mode=24 prev=2400x1352 -> 1920x1080),
     *      also sanitize mismatched 4:3 companion still capture (cap_w * 9 < cap_h * 15, e.g. 4096x3072)
     *      to 64-aligned 16:9 (4096x2304) so video/still aspect & stripe geometry match XRING ISP. */
    const bool is_ultrawide_cap =
        (cap_w > 0u && cap_h > 0u &&
         (static_cast<uint64_t>(cap_w) * 9ULL > static_cast<uint64_t>(cap_h) * 17ULL));
    const bool is_mismatched_narrow_cap =
        (video_dims_sanitized && cap_w > 0u && cap_h > 0u &&
         (static_cast<uint64_t>(cap_w) * 9ULL < static_cast<uint64_t>(cap_h) * 15ULL));
    if (is_ultrawide_cap || is_mismatched_narrow_cap) {
        if (cap_w >= 4096u) {
            rw = 4096u;
            rh = 2304u;
        } else {
            uint32_t tw = cap_w & ~63u;
            if (tw < 640u) tw = 640u;
            uint32_t th = static_cast<uint32_t>((static_cast<uint64_t>(tw) * 9ULL + 8ULL) / 16ULL);
            th = (th + 63u) & ~63u;
            if (th < 384u) th = 384u;
            rw = tw;
            rh = th;
        }
        sanitized = (rw != cap_w || rh != cap_h);
    }
    if (out_w) *out_w = rw;
    if (out_h) *out_h = rh;
    return sanitized;
}

int Os4AidlHalBackend::ConfigureStreamsCoreIo(
    uint32_t ohos_sensor_id,
    uint32_t preview_w,
    uint32_t preview_h,
    int32_t preview_ohos_fmt,
    uint32_t video_w,
    uint32_t video_h,
    int32_t video_ohos_fmt,
    uint32_t capture_w,
    uint32_t capture_h,
    uint32_t ohos_op_mode,
    bool hdr_vivid_p010,
    bool include_raw16_stream,
    struct dijun_aidl_hal_stream_info *out_hal_streams,
    size_t max_hal_streams,
    size_t *out_hal_stream_count,
    int32_t fps_min,
    int32_t fps_max,
    uint8_t ultraraw_mode)
{
    if (out_hal_stream_count) *out_hal_stream_count = 0u;
    const bool eff_include_raw16 = include_raw16_stream || (ultraraw_mode != 0u);

    pthread_mutex_lock(&mu_);
    const uint64_t cfg_dl_us = active_transact_deadline_us_;
    pthread_mutex_unlock(&mu_);
    if (cfg_dl_us > 0ULL) {
        const uint32_t drain_rem = remaining_deadline_ms(NowUs(), cfg_dl_us);
        if (drain_rem == 0u) {
            DrainPreviewPipelineCoreIo(0u, false);
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -ETIMEDOUT, "configure_streams_drain_deadline_exceeded");
            pthread_mutex_unlock(&mu_);
            return -ETIMEDOUT;
        }
        DrainPreviewPipelineCoreIo((drain_rem < 150u) ? drain_rem : 150u, true);
    } else {
        DrainPreviewPipelineCoreIo(150u, true);
    }

    pthread_mutex_lock(&mu_);
    const bool has_phys_wide = (SelectBestCameraIndexLocked(4u) < camera_count_);
    const bool has_phys_tele = (SelectBestCameraIndexLocked(3u) < camera_count_);
    const bool allow_afbc_zc = cfg_.allow_afbc_zero_copy;
    const bool allow_shd_pre = cfg_.allow_super_hd_0x9004 && !super_hd_0x9004_runtime_latched_off_;
    const bool gpm_upscale_ok = cfg_.highres_gpm_upscale_supported;
    const bool normal_hr_latched = normal_highres_8192_gpm_latched_off_;
    const bool night_sn_latched = night_supernight_latched_off_;
    pthread_mutex_unlock(&mu_);
    const uint32_t eff_sess_op_mode = (ohos_op_mode == 4u && night_sn_latched) ? 1u : ohos_op_mode;

    /* b000046-r3 P0-A: Byte-verified OS4 librcam.node.gpm.so::RCamVEUWrapper (@ 0x46910)
     * rejects outputHeight > 4096 (8192x6144), falling back to RCamGPUWrapper::OnInitialize
     * -> dlopen("/vendor/lib64/libOpenCL.so") + libGLES_mali.so. When sidecar preflight proves
     * OpenCL absent OR a prior 0x0000 8192x6144 shot hit -EPIPE/SIGABRT, route cleanly onto
     * 4096x3072 HW JPEG (0x9002 SAT on sid=0 or 0x0000 in==out on sid=4, GPMUpscale=Disable)
     * so XrCamProvider NEVER hits 3.4s EDR SIGABRT. */
    const bool pre_is_front = (ohos_sensor_id == 1u || ohos_sensor_id == 5u);
    const bool highres_gpm_safe_fb = ShouldUseHighResGpmSafeFallback(
        pre_is_front, ohos_op_mode, capture_w, capture_h,
        eff_include_raw16, allow_shd_pre, gpm_upscale_ok, normal_hr_latched);
    const uint32_t cfg_cap_w = highres_gpm_safe_fb ? 4096u : capture_w;
    const uint32_t cfg_cap_h = highres_gpm_safe_fb ? 3072u : capture_h;
    const uint32_t route_op_mode = (highres_gpm_safe_fb && ohos_op_mode == 14u) ? 1u : ohos_op_mode;

    const uint32_t routed_sensor_id = ResolveEffectiveOhosSensorId(
        ohos_sensor_id, route_op_mode, cfg_cap_w, cfg_cap_h,
        eff_include_raw16, has_phys_wide, has_phys_tele);
    int orc = OpenCameraSessionCoreIo(routed_sensor_id);
    if (orc != 0) return orc;

    pthread_mutex_lock(&mu_);
    const uint32_t sh = diag_.active_session_handle;
    const bool sat_enabled = diag_.sat_0x9002_enabled;
    const bool allow_shd_0x9004 = cfg_.allow_super_hd_0x9004 && !super_hd_0x9004_runtime_latched_off_;
    const uint32_t cfg_counter = diag_.configured_stream_count + 1u;
    const int32_t cached_fmin = last_settings_fps_min_;
    const int32_t cached_fmax = last_settings_fps_max_;
    if (highres_gpm_safe_fb) {
        ++diag_.highres_gpm_preflight_guarded;
    }
    if (ohos_sensor_id == 0u && routed_sensor_id == 3u && (ohos_op_mode == 8u || ohos_op_mode == 9u)) {
        ++diag_.macro_physical_tele_routes;
    } else if (ohos_sensor_id == 0u && routed_sensor_id == 4u &&
               (ohos_op_mode == 14u || (cfg_cap_w >= 8000u && cfg_cap_h >= 6000u))) {
        ++diag_.high_res_physical_wide_routes;
    }
    pthread_mutex_unlock(&mu_);
    if (sh == 0u) return -EAGAIN;
    if (highres_gpm_safe_fb) {
        dijun_cam_write_diag_line(
            "highres_50mp_gpm_safe_fallback: sid=%u->%u cap=%ux%u->%ux%u opencl=%u latched=%u",
            ohos_sensor_id, routed_sensor_id, capture_w, capture_h, cfg_cap_w, cfg_cap_h,
            gpm_upscale_ok ? 1u : 0u, normal_hr_latched ? 1u : 0u);
    }

    const bool is_front = (routed_sensor_id == 1u || routed_sensor_id == 5u);
    int32_t vid_hal_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    int32_t vid_hal_ds = DIJUN_HAL_DATASPACE_BT709;
    uint32_t vid_chroma = DIJUN_AIDL_CHROMA_UV_YCBCR;
    ResolveVideoColorFormat(
        video_ohos_fmt ? video_ohos_fmt : preview_ohos_fmt,
        hdr_vivid_p010,
        is_front,
        &vid_hal_fmt,
        &vid_hal_ds,
        &vid_chroma);

    /* Resolve stock OS4 HAL OpMode using routed physical/logical sensor ID and capture size. */
    uint32_t hal_op_mode =
        ResolveHalOpMode(is_front, routed_sensor_id, route_op_mode, sat_enabled,
                         cfg_cap_w, cfg_cap_h, eff_include_raw16, allow_shd_0x9004, ultraraw_mode);

    /* P010 (0x36) invariant gate: never emit 0x36 on non-video opModes (0x9002 / 0x0000 / 0x0001). */
    const bool hal_op_allows_p010 =
        (!is_front && hal_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD);
    if (!hal_op_allows_p010 && vid_hal_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) {
        vid_hal_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
        vid_hal_ds = DIJUN_HAL_DATASPACE_BT709;
        vid_chroma = DIJUN_AIDL_CHROMA_UV_YCBCR;
    }

    const bool is_video_cfg =
        (hal_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD ||
         hal_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED ||
         (video_w > 0u && video_h > 0u));
    uint32_t eff_preview_w = preview_w ? preview_w : 1920u;
    uint32_t eff_preview_h = preview_h ? preview_h : 1080u;
    uint32_t eff_video_w = video_w;
    uint32_t eff_video_h = video_h;
    uint32_t eff_capture_w = cfg_cap_w;
    uint32_t eff_capture_h = cfg_cap_h;
    bool any_video_dims_sanitized = false;
    if (is_video_cfg) {
        const bool prev_san = SanitizeVideoStreamDimsForXringIsp(
            eff_preview_w, eff_preview_h, &eff_preview_w, &eff_preview_h);
        const bool vid_san = (eff_video_w > 0u && eff_video_h > 0u) &&
                             SanitizeVideoStreamDimsForXringIsp(
                                 eff_video_w, eff_video_h, &eff_video_w, &eff_video_h);
        any_video_dims_sanitized = (prev_san || vid_san);
        if (eff_capture_w > 0u && eff_capture_h > 0u) {
            if (SanitizeVideoCaptureDimsForXringIsp(
                    eff_capture_w, eff_capture_h, any_video_dims_sanitized || (ohos_op_mode == 24u),
                    &eff_capture_w, &eff_capture_h)) {
                pthread_mutex_lock(&mu_);
                ++diag_.video_cap_dims_sanitized_count;
                pthread_mutex_unlock(&mu_);
            }
        }
    }

    int32_t eff_req_fmin = (fps_min > 0 && fps_max >= fps_min && fps_max <= 240)
                               ? fps_min
                               : cached_fmin;
    int32_t eff_req_fmax = (fps_min > 0 && fps_max >= fps_min && fps_max <= 240)
                               ? fps_max
                               : cached_fmax;

    /* b000046 P1-NEW-3: Clear HFR latch when leaving Slow-Mo; when latched off after
     * >=5 consecutive runtime -EIO errors on 0x0001, downgrade directly to 0x8004@60fps.
     * When staying on 0x0001 and caller omitted video stream dims, synthesize matching VIDEO
     * stream (usage & HW_VIDEO_ENCODER 0x10000) so OS4 RciGetConfigSuiteTopology selects
     * SingleHFRVideoMode (RciVideoMode=5). */
    if (ohos_op_mode != 6u && ohos_op_mode != 13u) {
        pthread_mutex_lock(&mu_);
        hfr_0x0001_runtime_latched_off_ = false;
        hfr_overlap_latched_off_ = false;
        hfr_consec_error_frames_ = 0u;
        hfr_batch_index_ = 0u;
        pthread_mutex_unlock(&mu_);
    } else if (hal_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
        pthread_mutex_lock(&mu_);
        const bool hfr_latched = hfr_0x0001_runtime_latched_off_;
        pthread_mutex_unlock(&mu_);
        if (hfr_latched) {
            hal_op_mode = DIJUN_OS4_OPMODE_VIDEO_STD;
            eff_req_fmin = 60;
            eff_req_fmax = 60;
        }
    }
    if (hal_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
        (eff_video_w == 0u || eff_video_h == 0u)) {
        eff_video_w = eff_preview_w;
        eff_video_h = eff_preview_h;
    }

    struct dijun_aidl_stream_spec specs[DIJUN_AIDL_MAX_STREAMS];
    size_t scnt = 0u;
    bool injected_sdk_sync = false;
    bool used_normal_highres_blob = false;
    bool cinema_sat_bypassed = false;
    uint8_t sess_stab_used = 0u;
    struct dijun_aidl_parcel_buf req{}, rep{};
    int rc = -EIO;
    int32_t exc = 0, serr = 0;

    for (int cfg_try = 0; cfg_try < 2; ++cfg_try) {
        memset(specs, 0, sizeof(specs));
        scnt = 0u;
        injected_sdk_sync = false;
        used_normal_highres_blob = false;

        const bool prune_still_streams = ShouldPruneStillStreamsForOpMode(hal_op_mode);
        const bool rear_mivi_blob_op =
            !is_front &&
            (hal_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM ||
             hal_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC);
        const bool rear_normal_highres_blob =
            !is_front && !eff_include_raw16 &&
            hal_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
            ((eff_capture_w >= 8000u && eff_capture_h >= 6000u) ||
             (highres_gpm_safe_fb && eff_capture_w >= 4000u && eff_capture_h >= 3000u)) &&
            (routed_sensor_id == 4u || routed_sensor_id == 2u || routed_sensor_id == 3u);
        const bool rear_sat_blob_still =
            !prune_still_streams && (rear_mivi_blob_op || rear_normal_highres_blob);
        used_normal_highres_blob = (!prune_still_streams && rear_normal_highres_blob);

        /* b000046 P0-NEW-2: Byte-verified OS4 librcam_rci_core.so::StreamBufferUtils::GetStreamIntent
         * (@ 0x7a624) requires format==IMPLEMENTATION_DEFINED (0x22) + GPU_TEXTURE (0x100) to
         * classify specs[0] as RciStreamIntentPreview (0); 0x23 falls through to Unknown (7),
         * breaking SingleCameraJpegTopo 50MP preview recognition and causing 3.4s EDR SIGABRT. */
        const bool try_allows_p010 = (!is_front && hal_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD);
        const bool prev_is_p010 = (hdr_vivid_p010 && try_allows_p010);
        specs[scnt].stream_id = DIJUN_AIDL_STREAM_PREVIEW;
        specs[scnt].stream_type = 0; /* OUTPUT */
        specs[scnt].width = static_cast<int32_t>(eff_preview_w);
        specs[scnt].height = static_cast<int32_t>(eff_preview_h);
        specs[scnt].format = prev_is_p010
                                 ? DIJUN_HAL_PIXEL_FMT_YCBCR_P010
                                 : ((hal_op_mode != DIJUN_OS4_OPMODE_NORMAL || rear_normal_highres_blob)
                                        ? DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED
                                        : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888);
        specs[scnt].usage = ResolveStreamUsage(DIJUN_AIDL_STREAM_PREVIEW, allow_afbc_zc);
        specs[scnt].dataspace = prev_is_p010 ? DIJUN_HAL_DATASPACE_BT2020_HLG : DIJUN_HAL_DATASPACE_BT709;
        specs[scnt].group_id = -1;
        specs[scnt].dynamic_range_profile = prev_is_p010 ? 2LL : 1LL;
        specs[scnt].stream_use_case = 1LL; /* PREVIEW */
        ++scnt;

        if (eff_video_w > 0u && eff_video_h > 0u && scnt < DIJUN_AIDL_MAX_STREAMS) {
            specs[scnt].stream_id = DIJUN_AIDL_STREAM_VIDEO;
            specs[scnt].stream_type = 0;
            specs[scnt].width = static_cast<int32_t>(eff_video_w);
            specs[scnt].height = static_cast<int32_t>(eff_video_h);
            /* b000046-r3 P0-B: Byte-verified OS4 librcam_rci_core.so::StreamBufferUtils::GetStreamIntent
             * (@ 0x7a624) checks format==IMPLEMENTATION_DEFINED (0x22) + usage&HW_VIDEO_ENCODER (0x10000)
             * to classify stream 2 as RciStreamIntentVideo (1); 0x23 falls through to Unknown (7),
             * breaking 0x0001 CONSTRAINED_HIGH_SPEED topology selection. */
            specs[scnt].format = ResolveVideoStreamFormat(hal_op_mode, try_allows_p010, vid_hal_fmt);
            specs[scnt].usage = ResolveStreamUsage(DIJUN_AIDL_STREAM_VIDEO, allow_afbc_zc);
            specs[scnt].dataspace = try_allows_p010 ? vid_hal_ds : DIJUN_HAL_DATASPACE_BT709;
            specs[scnt].group_id = -1;
            specs[scnt].dynamic_range_profile =
                (specs[scnt].format == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) ? 2LL : 1LL;
            specs[scnt].stream_use_case = 3LL; /* VIDEO_RECORD */
            ++scnt;
        }

        if (hal_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM) {
            for (size_t i = 0u; i < scnt; ++i) {
                if (specs[i].format == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) {
                    pthread_mutex_lock(&mu_);
                    LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -EINVAL, "forbid_0x9002_p010_combo");
                    pthread_mutex_unlock(&mu_);
                    return -EINVAL;
                }
            }
        }

        if (!prune_still_streams && eff_capture_w > 0u && eff_capture_h > 0u && scnt < DIJUN_AIDL_MAX_STREAMS) {
            specs[scnt].stream_id = DIJUN_AIDL_STREAM_STILL;
            specs[scnt].stream_type = 0;
            specs[scnt].width = static_cast<int32_t>(eff_capture_w);
            specs[scnt].height = static_cast<int32_t>(eff_capture_h);
            if (rear_sat_blob_still) {
                pthread_mutex_lock(&mu_);
                const uint32_t cam_max_jpg = active_camera_max_jpeg_size_;
                pthread_mutex_unlock(&mu_);
                const uint32_t max_jpg = ResolveBlobStillBufferSizeBytes(
                    cam_max_jpg, eff_capture_w, eff_capture_h);
                specs[scnt].format = DIJUN_HAL_PIXEL_FMT_BLOB;
                specs[scnt].usage = ResolveStreamUsage(DIJUN_AIDL_STREAM_STILL, false);
                specs[scnt].dataspace = DIJUN_HAL_DATASPACE_JFIF;
                specs[scnt].rotation = 0;
                specs[scnt].buffer_size = static_cast<int32_t>(max_jpg);
            } else {
                specs[scnt].format = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
                specs[scnt].usage = ResolveStreamUsage(DIJUN_AIDL_STREAM_STILL, false);
                specs[scnt].dataspace = DIJUN_HAL_DATASPACE_BT709;
                specs[scnt].rotation = 0;
                specs[scnt].buffer_size = 0;
            }
            specs[scnt].group_id = -1;
            specs[scnt].dynamic_range_profile = 1LL;
            specs[scnt].stream_use_case = 2LL; /* STILL_CAPTURE */
            ++scnt;
        }

        if (!prune_still_streams && eff_include_raw16 && !is_front && scnt < DIJUN_AIDL_MAX_STREAMS) {
            const uint32_t rw = capture_w ? capture_w : 4096u;
            const uint32_t rh = capture_h ? capture_h : 3072u;
            specs[scnt].stream_id = DIJUN_AIDL_STREAM_RAW16;
            specs[scnt].stream_type = 0;
            specs[scnt].width = static_cast<int32_t>(rw);
            specs[scnt].height = static_cast<int32_t>(rh);
            specs[scnt].format = DIJUN_HAL_PIXEL_FMT_RAW16;
            specs[scnt].usage = ResolveStreamUsage(DIJUN_AIDL_STREAM_RAW16, false);
            specs[scnt].dataspace = 0;
            specs[scnt].group_id = -1;
            specs[scnt].dynamic_range_profile = 1LL;
            specs[scnt].stream_use_case = 2LL;
            ++scnt;
        }

        dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
        dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);

        bool ok = dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR) &&
                  dijun_aidl_parcel_write_i32(&req, 1); /* non-null StreamConfiguration */
        size_t cfg_sp = 0u;
        ok = ok && dijun_aidl_parcel_begin_parcelable(&req, &cfg_sp) &&
             dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(scnt));
        for (size_t i = 0u; ok && i < scnt; ++i) {
            ok = dijun_aidl_parcel_write_i32(&req, 1) && write_stream_parcelable(&req, specs[i]);
        }

        uint8_t sess_meta_blob[1024];
        int32_t sess_fps[2] = {15, 30};
        ResolveSessionFpsRange(hal_op_mode, eff_req_fmin, eff_req_fmax, sess_fps);
        const uint32_t stab_check_w = eff_video_w ? eff_video_w : eff_preview_w;
        const uint32_t stab_check_h = eff_video_h ? eff_video_h : eff_preview_h;
        const uint8_t sess_stab = ResolveVideoStabilizationSessionMode(
            is_front, routed_sensor_id, hal_op_mode, stab_check_w, stab_check_h,
            sess_fps[1], ohos_op_mode, any_video_dims_sanitized);
        sess_stab_used = sess_stab;
        cinema_sat_bypassed =
            (!is_front && routed_sensor_id == 0u &&
             hal_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD &&
             sess_fps[1] < 60 && sess_stab == 0u);
        constexpr size_t kMaxSessTags = 24u;
        uint32_t sess_tags[kMaxSessTags] = {
            DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE,
            DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE,
        };
        uint8_t sess_types[kMaxSessTags] = {1u, 0u};
        uint32_t sess_counts[kMaxSessTags] = {2u, 1u};
        int32_t sess_proc_id = 0;
        const uint8_t sess_sdk_en = 1u;
        const uint8_t sess_heic_en = 0u;
        const int32_t sess_app_mod = ResolveXiaomiAppModule(eff_sess_op_mode, hal_op_mode);
        const int32_t sess_hal_op_i32 = static_cast<int32_t>(hal_op_mode);
        const int32_t sess_eis_mode = 1;
        const uint8_t sess_u8_one = 1u;
        const void *sess_datas[kMaxSessTags] = {sess_fps, &sess_stab};
        size_t sess_entry_cnt = 2u;

        auto append_sess_tag = [&](uint32_t tid, uint8_t ty, uint32_t cnt, const void *dptr) {
            if (sess_entry_cnt >= kMaxSessTags || tid == 0u || !dptr || cnt == 0u) return;
            for (size_t k = 0u; k < sess_entry_cnt; ++k) {
                if (sess_tags[k] == tid) return;
            }
            sess_tags[sess_entry_cnt] = tid;
            sess_types[sess_entry_cnt] = ty;
            sess_counts[sess_entry_cnt] = cnt;
            sess_datas[sess_entry_cnt] = dptr;
            ++sess_entry_cnt;
        };

        uint32_t vt_id = 0u;
        int32_t vt_type = -1;
        pthread_mutex_lock(&mu_);
        const bool has_bg_reg = diag_.bgservice_registered;
        const int32_t bg_cid = diag_.bgservice_client_id;
        pthread_mutex_unlock(&mu_);
        if (has_bg_reg && bg_cid > 0 &&
            ResolveVendorTag("session_process_id", "com.xiaomi.sessionparams.processId", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 1 /* TYPE_INT32 */) {
            sess_proc_id = bg_cid;
            append_sess_tag(vt_id, 1u, 1u, &sess_proc_id);
        }

        /* B43-3: Inject dynamically verified Xiaomi appModule / operation / video SAT / macro / remosaic sessionParams */
        if (ResolveVendorTag("app_module", "xiaomi.app.module", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 1 /* TYPE_INT32 */) {
            append_sess_tag(vt_id, 1u, 1u, &sess_app_mod);
        }
        if (hal_op_mode != DIJUN_OS4_OPMODE_NORMAL &&
            ResolveVendorTag("session_operation", "com.xiaomi.sessionparams.operation", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 1 /* TYPE_INT32 */) {
            append_sess_tag(vt_id, 1u, 1u, &sess_hal_op_i32);
        }
        if (sess_stab == 2u &&
            ResolveVendorTag("session_eis_mode", "com.xiaomi.sessionparams.eisMode", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 1 /* TYPE_INT32 */) {
            append_sess_tag(vt_id, 1u, 1u, &sess_eis_mode);
        }
        if (ohos_op_mode == 8u || ohos_op_mode == 9u) {
            if (ResolveVendorTag("macro_mode_enabled", "xiaomi.MacroMode.enabled", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                append_sess_tag(vt_id, 0u, 1u, &sess_u8_one);
            }
            if (ResolveVendorTag("sat_disable_fallback", "xiaomi.smoothTransition.disablefallback", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                append_sess_tag(vt_id, 0u, 1u, &sess_u8_one);
            }
            if (ResolveVendorTag("tele_fallback_disable", "com.xiaomi.teleFallback.isDisable", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                append_sess_tag(vt_id, 0u, 1u, &sess_u8_one);
            }
        }
        if (hal_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC &&
            ResolveVendorTag("remosaic_enabled", "xiaomi.remosaic.enabled", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
            append_sess_tag(vt_id, 0u, 1u, &sess_u8_one);
        }
        if (hal_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
            ResolveVendorTag("hdr_checker_enabled", "xiaomi.hdr.hdrChecker.enabled", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
            append_sess_tag(vt_id, 0u, 1u, &sess_u8_one);
        }

        if (rear_sat_blob_still) {
            /* b000046-r3 P0-A: OS4 ecovendorstreamconfig.json (CameraUser=1 SDK) defines 0x9002
             * only; 0x9004 SuperHD exists exclusively in mivivendorstreamconfig.json (CameraUser=0).
             * Restrict com.xiaomi.camera.sdk.enabled=1 strictly to 0x9002 SAT. */
            if (hal_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                ResolveVendorTag("camera_sdk_enabled", "com.xiaomi.camera.sdk.enabled", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                append_sess_tag(vt_id, 0u, 1u, &sess_sdk_en);
                injected_sdk_sync = true;
            }
            if (ResolveVendorTag("heic_snapshot_enabled", "xiaomi.HeicSnapshot.enabled", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                append_sess_tag(vt_id, 0u, 1u, &sess_heic_en);
            }
        }

        /* Keep entries strictly ascending by tag ID */
        for (size_t i = 1u; i < sess_entry_cnt; ++i) {
            uint32_t kt = sess_tags[i];
            uint8_t  ky = sess_types[i];
            uint32_t kc = sess_counts[i];
            const void *kd = sess_datas[i];
            size_t j = i;
            while (j > 0u && sess_tags[j - 1u] > kt) {
                sess_tags[j] = sess_tags[j - 1u];
                sess_types[j] = sess_types[j - 1u];
                sess_counts[j] = sess_counts[j - 1u];
                sess_datas[j] = sess_datas[j - 1u];
                --j;
            }
            sess_tags[j] = kt;
            sess_types[j] = ky;
            sess_counts[j] = kc;
            sess_datas[j] = kd;
        }
        const size_t sess_meta_len = dijun_android_meta_build_simple(
            sess_meta_blob, sizeof(sess_meta_blob),
            sess_tags, sess_types, sess_counts, sess_datas, sess_entry_cnt);

        ok = ok &&
             dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(hal_op_mode)) &&
             dijun_aidl_parcel_write_i32(&req, 1) && /* non-null sessionParams CameraMetadata */
             write_camera_metadata_parcelable(&req, sess_meta_len ? sess_meta_blob : nullptr, sess_meta_len) &&
             dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(cfg_counter + static_cast<uint32_t>(cfg_try))) &&
             dijun_aidl_parcel_write_bool(&req, false) &&
             dijun_aidl_parcel_write_i64(&req, 0LL) &&
             dijun_aidl_parcel_end_parcelable(&req, cfg_sp);
        if (!ok) {
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -ENOSPC, "configure_streams_marshal_failed");
            pthread_mutex_unlock(&mu_);
            return -ENOSPC;
        }

        rc = TransactBoundedIo(sh, DIJUN_AIDL_TX_SESS_CONFIGURE, 0u, &req, &rep, 5000u);
        exc = 0;
        serr = 0;
        const bool tx_ok = (rc == 0) && dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) && (exc == 0);
        if (tx_ok) {
            break;
        }
        if (rc == -ETIMEDOUT && cfg_dl_us > 0ULL && remaining_deadline_ms(NowUs(), cfg_dl_us) == 0u) {
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -ETIMEDOUT, "configure_streams_deadline_exceeded");
            pthread_mutex_unlock(&mu_);
            return -ETIMEDOUT;
        }
        if (rc != 0 && is_transport_dead_err(rc)) {
            pthread_mutex_lock(&mu_);
            if (hal_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                super_hd_0x9004_runtime_latched_off_ = true;
                ++diag_.super_hd_runtime_fallback_normal_count;
            }
            SetTransportDeadLocked(true);
            LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, rc, "configure_streams_transact_failed");
            pthread_mutex_unlock(&mu_);
            return rc;
        }
        /* B43-3 Fail-Closed Fallbacks:
         *  - SlowMo/HFR (0x0001) failure -> retry once on physical sensor + 0x8004@60fps (ZERO 0-byte mp4!)
         *  - SuperHD Remosaic (0x9004) failure -> retry once on physical wide + 0x0000 Normal */
        if (cfg_try == 0 && hal_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
            hal_op_mode = DIJUN_OS4_OPMODE_VIDEO_STD;
            eff_req_fmin = 60;
            eff_req_fmax = 60;
            pthread_mutex_lock(&mu_);
            ++diag_.hfr_fallback_60fps_count;
            pthread_mutex_unlock(&mu_);
            continue;
        }
        if (cfg_try == 0 && hal_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
            hal_op_mode = DIJUN_OS4_OPMODE_NORMAL;
            continue;
        }
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS,
                        (rc != 0) ? rc : -EIO,
                        (rc != 0) ? "configure_streams_transact_failed" : "configure_streams_rejected");
        pthread_mutex_unlock(&mu_);
        return (rc != 0) ? rc : -EIO;
    }

    int32_t hcnt = 0;
    if (!dijun_aidl_parcel_read_i32(&rep, &hcnt) || hcnt < 0 || hcnt > 16) {
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -EPROTO, "hal_stream_count_invalid");
        pthread_mutex_unlock(&mu_);
        return -EPROTO;
    }
    size_t parsed = 0u;
    struct dijun_aidl_hal_stream_info parsed_hal_streams[DIJUN_AIDL_MAX_STREAMS];
    memset(parsed_hal_streams, 0, sizeof(parsed_hal_streams));
    for (int32_t i = 0; i < hcnt; ++i) {
        int32_t present = 0;
        if (!dijun_aidl_parcel_read_i32(&rep, &present)) {
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -EPROTO, "hal_stream_array_truncated");
            pthread_mutex_unlock(&mu_);
            return -EPROTO;
        }
        if (present == 0) continue;
        struct dijun_aidl_hal_stream_info hs{};
        if (!read_hal_stream_parcelable(&rep, &hs)) {
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CONFIGURE_STREAMS, -EPROTO, "hal_stream_parse_failed");
            pthread_mutex_unlock(&mu_);
            return -EPROTO;
        }
        if (parsed < DIJUN_AIDL_MAX_STREAMS) {
            parsed_hal_streams[parsed] = hs;
        }
        if (out_hal_streams && parsed < max_hal_streams) {
            out_hal_streams[parsed] = hs;
        }
        ++parsed;
    }
    if (out_hal_stream_count) *out_hal_stream_count = parsed;

    pthread_mutex_lock(&mu_);
    /* b000046 R1 (P1-2): Clear all residual preview-pipe & inflight slots (including
     * any undelivered companion preview slots from prior sessions) across reconfigure. */
    ClearPreviewPipelineLocked();
    ClearInflightFramesLocked();
    FreeOwnedHbmSlotsLocked();
    memset(configured_streams_, 0, sizeof(configured_streams_));
    for (size_t i = 0u; i < scnt && i < DIJUN_AIDL_MAX_STREAMS; ++i) {
        configured_streams_[i].valid = true;
        configured_streams_[i].stream_id = specs[i].stream_id;
        configured_streams_[i].width = static_cast<uint32_t>(specs[i].width);
        configured_streams_[i].height = static_cast<uint32_t>(specs[i].height);
        configured_streams_[i].format = specs[i].format;
        configured_streams_[i].usage = specs[i].usage;
        configured_streams_[i].override_format = specs[i].format;
        configured_streams_[i].producer_usage = specs[i].usage;
        configured_streams_[i].max_buffers = 4;
        configured_streams_[i].override_dataspace = specs[i].dataspace;
        configured_streams_[i].buffer_size = specs[i].buffer_size;
        if (specs[i].stream_id == DIJUN_AIDL_STREAM_STILL) {
            diag_.last_still_stream_format = specs[i].format;
            diag_.last_still_buffer_size = static_cast<uint32_t>(specs[i].buffer_size > 0 ? specs[i].buffer_size : 0);
        }
        for (size_t hi = 0u; hi < parsed && hi < DIJUN_AIDL_MAX_STREAMS; ++hi) {
            if (parsed_hal_streams[hi].id == specs[i].stream_id) {
                if (parsed_hal_streams[hi].override_format > 0) {
                    configured_streams_[i].override_format = parsed_hal_streams[hi].override_format;
                }
                configured_streams_[i].producer_usage = parsed_hal_streams[hi].producer_usage;
                if (parsed_hal_streams[hi].max_buffers > 0) {
                    configured_streams_[i].max_buffers = parsed_hal_streams[hi].max_buffers;
                }
                if (parsed_hal_streams[hi].override_dataspace != 0) {
                    configured_streams_[i].override_dataspace = parsed_hal_streams[hi].override_dataspace;
                }
                break;
            }
        }
    }
    last_stream_cfg_.valid = true;
    last_stream_cfg_.ohos_sensor_id = ohos_sensor_id;
    last_stream_cfg_.preview_w = preview_w;
    last_stream_cfg_.preview_h = preview_h;
    last_stream_cfg_.preview_ohos_fmt = preview_ohos_fmt;
    last_stream_cfg_.video_w = video_w;
    last_stream_cfg_.video_h = video_h;
    last_stream_cfg_.video_ohos_fmt = video_ohos_fmt;
    last_stream_cfg_.capture_w = capture_w;
    last_stream_cfg_.capture_h = capture_h;
    last_stream_cfg_.ohos_op_mode = eff_sess_op_mode;
    last_stream_cfg_.hdr_vivid_p010 = hdr_vivid_p010;
    last_stream_cfg_.include_raw16 = eff_include_raw16;
    last_stream_cfg_.ultraraw_mode = ultraraw_mode;
    last_stream_cfg_.fps_min = eff_req_fmin;
    last_stream_cfg_.fps_max = eff_req_fmax;

    diag_.configured_stream_count = static_cast<uint32_t>(parsed);
    diag_.active_op_mode = hal_op_mode;
    hfr_overlap_latched_off_ = false;
    hfr_consec_error_frames_ = 0u;
    hfr_batch_index_ = 0u;
    if (sess_stab_used == 2u && hal_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD && routed_sensor_id == 0u) {
        ++diag_.video_sat_sessions_configured;
    } else if (cinema_sat_bypassed) {
        ++diag_.video_cinema_sat_bypass_count;
    }
    if (used_normal_highres_blob) {
        ++diag_.highres_blob_sessions_configured;
    }
    diag_.sdk_sync_snapshot_enabled = injected_sdk_sync;
    diag_.video_pixel_format = vid_hal_fmt;
    diag_.video_dataspace = vid_hal_ds;
    diag_.video_chroma_order = vid_chroma;
    diag_.state = DIJUN_AIDL_STATE_STREAMING;
    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
    diag_.last_errno = 0;
    copy_str(diag_.reason, sizeof(diag_.reason), "aidl_streams_configured");
    pthread_mutex_unlock(&mu_);

    /* Invalidate cached 0x8004 video snapshot frame across any stream reconfiguration */
    ClearVideoSnapshotCache(hal_op_mode != DIJUN_OS4_OPMODE_VIDEO_STD || video_w == 0u || video_h == 0u);
    /* Pre-allocate genuine XRING DMA-BUF gralloc slots via IAllocator/default (when available)
     * and auto-register them into hbm_pool_ for both direct capture and HBM requestStreamBuffers. */
    PopulateStreamAllocPoolIo();
    return 0;
}

int Os4AidlHalBackend::ConfigureStreamsWithDeadline(
    uint32_t ohos_sensor_id,
    uint32_t preview_w,
    uint32_t preview_h,
    int32_t preview_ohos_fmt,
    uint32_t video_w,
    uint32_t video_h,
    int32_t video_ohos_fmt,
    uint32_t capture_w,
    uint32_t capture_h,
    uint32_t ohos_op_mode,
    bool hdr_vivid_p010,
    struct dijun_aidl_hal_stream_info *out_hal_streams,
    size_t max_hal_streams,
    size_t *out_hal_stream_count,
    bool include_raw16_stream,
    int32_t fps_min,
    int32_t fps_max,
    uint8_t ultraraw_mode,
    uint64_t abs_deadline_us)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = 0;
    {
        ScopedTransactDeadline cfg_dl(&mu_, &active_transact_deadline_us_, abs_deadline_us);
        rc = ConfigureStreamsCoreIo(
            ohos_sensor_id, preview_w, preview_h, preview_ohos_fmt,
            video_w, video_h, video_ohos_fmt, capture_w, capture_h,
            ohos_op_mode, hdr_vivid_p010, include_raw16_stream,
            out_hal_streams, max_hal_streams, out_hal_stream_count,
            fps_min, fps_max, ultraraw_mode);
        if (is_transport_dead_err(rc)) {
            if (ReconnectCoreIo(/*restore_streams=*/false) == 0) {
                rc = ConfigureStreamsCoreIo(
                    ohos_sensor_id, preview_w, preview_h, preview_ohos_fmt,
                    video_w, video_h, video_ohos_fmt, capture_w, capture_h,
                    ohos_op_mode, hdr_vivid_p010, include_raw16_stream,
                    out_hal_streams, max_hal_streams, out_hal_stream_count,
                    fps_min, fps_max, ultraraw_mode);
            }
        }
    }
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::ConfigureStreams(
    uint32_t ohos_sensor_id,
    uint32_t preview_w,
    uint32_t preview_h,
    int32_t preview_ohos_fmt,
    uint32_t video_w,
    uint32_t video_h,
    int32_t video_ohos_fmt,
    uint32_t capture_w,
    uint32_t capture_h,
    uint32_t ohos_op_mode,
    bool hdr_vivid_p010,
    struct dijun_aidl_hal_stream_info *out_hal_streams,
    size_t max_hal_streams,
    size_t *out_hal_stream_count,
    bool include_raw16_stream,
    int32_t fps_min,
    int32_t fps_max,
    uint8_t ultraraw_mode)
{
    return ConfigureStreamsWithDeadline(
        ohos_sensor_id, preview_w, preview_h, preview_ohos_fmt,
        video_w, video_h, video_ohos_fmt, capture_w, capture_h,
        ohos_op_mode, hdr_vivid_p010, out_hal_streams, max_hal_streams, out_hal_stream_count,
        include_raw16_stream, fps_min, fps_max, ultraraw_mode, /*abs_deadline_us=*/0ULL);
}

int Os4AidlHalBackend::RouteZoomForSensor(
    uint32_t base_ohos_sensor_id,
    uint32_t logical_zoom_x100,
    uint32_t ohos_op_mode,
    uint32_t *out_physical_sensor_id,
    uint32_t *out_rel_zoom_x100)
{
    pthread_mutex_lock(&mu_);
    if (transport_dead_ || IsLeasePeerBrokenLocked()) {
        SetTransportDeadLocked(true);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    if ((!initialized_ && diag_.state != DIJUN_AIDL_STATE_STANDBY_IDLE) ||
        diag_.state == DIJUN_AIDL_STATE_FAILED) {
        pthread_mutex_unlock(&mu_);
        return -EAGAIN;
    }
    uint32_t z100 = logical_zoom_x100;
    if (z100 == 0u) z100 = 100u;
    if (z100 < 50u) z100 = 50u;
    if (z100 > 12000u) z100 = 12000u;

    uint32_t target_phys = diag_.active_physical_sensor_id;
    uint32_t rel_zoom = 100u;

    if (base_ohos_sensor_id == 1u || base_ohos_sensor_id == 5u) {
        target_phys = 1u;
        rel_zoom = (z100 > 200u) ? 200u : ((z100 < 100u) ? 100u : z100);
    } else if (base_ohos_sensor_id == 2u) {
        target_phys = 2u;
        rel_zoom = (z100 > 200u) ? 200u : ((z100 < 100u) ? 100u : z100);
    } else if (base_ohos_sensor_id == 3u) {
        target_phys = 3u;
        rel_zoom = (z100 > 2400u) ? 2400u : ((z100 < 100u) ? 100u : z100);
    } else if (base_ohos_sensor_id == 4u) {
        target_phys = 4u;
        rel_zoom = (z100 > 1000u) ? 1000u : ((z100 < 100u) ? 100u : z100);
    } else {
        const bool is_macro = (ohos_op_mode == 8u || ohos_op_mode == 9u);
        const uint32_t uw_exit = (diag_.active_physical_sensor_id == 2u) ? 98u : 95u;
        const uint32_t tele_enter = (diag_.active_physical_sensor_id == 3u) ? 460u : 480u;
        const uint32_t macro_uw_exit = uw_exit;
        if (is_macro && z100 < macro_uw_exit && diag_.uw_06x_ready) {
            target_phys = 2u;
            rel_zoom = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (is_macro && diag_.tele_5x_ready) {
            /* B43-3 (1d): Gap-free 5x periscope tele lock across >=1.0x (closes 1.81x..2.49x dead zone) */
            target_phys = 3u;
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 2400u) rel_zoom = 2400u;
        } else if (is_macro && diag_.uw_06x_ready) {
            target_phys = 2u;
            rel_zoom = (z100 * 166u + 50u) / 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (z100 < uw_exit && diag_.uw_06x_ready) {
            target_phys = 2u;
            rel_zoom = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (z100 >= tele_enter && diag_.tele_5x_ready) {
            target_phys = 3u;
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 2400u) rel_zoom = 2400u;
        } else {
            target_phys = 4u;
            rel_zoom = (z100 < 100u) ? 100u : z100;
        }
    }

    if (diag_.active_physical_sensor_id != 0u && target_phys != diag_.active_physical_sensor_id) {
        ++diag_.lens_switch_count;
    }
    diag_.active_physical_sensor_id = target_phys;
    diag_.route_zoom_x100 = z100;
    diag_.active_rel_zoom_x100 = rel_zoom;

    if (out_physical_sensor_id) *out_physical_sensor_id = target_phys;
    if (out_rel_zoom_x100) *out_rel_zoom_x100 = rel_zoom;
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::RouteZoom(
    uint32_t logical_zoom_x100,
    uint32_t ohos_op_mode,
    uint32_t *out_physical_sensor_id,
    uint32_t *out_rel_zoom_x100)
{
    pthread_mutex_lock(&mu_);
    const uint32_t base_sid = diag_.active_ohos_sensor_id;
    pthread_mutex_unlock(&mu_);
    return RouteZoomForSensor(base_sid, logical_zoom_x100, ohos_op_mode, out_physical_sensor_id, out_rel_zoom_x100);
}

bool Os4AidlHalBackend::IsTransportDeadFast() const noexcept
{
    if (__atomic_load_n(&transport_dead_atomic_, __ATOMIC_ACQUIRE) != 0) {
        return true;
    }
    pthread_mutex_lock(&mu_);
    const bool dead = transport_dead_ || IsLeasePeerBrokenLocked();
    pthread_mutex_unlock(&mu_);
    return dead;
}

int Os4AidlHalBackend::UpdateSettings(const struct dijun_cam_settings *settings)
{
    /* Lock-free fast-fail path first: NEVER contend on io_mu_ if a dead provider is unwinding! */
    if (__atomic_load_n(&transport_dead_atomic_, __ATOMIC_ACQUIRE) != 0) {
        pthread_mutex_lock(&mu_);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    pthread_mutex_lock(&mu_);
    if (transport_dead_ || IsLeasePeerBrokenLocked()) {
        SetTransportDeadLocked(true);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    if (settings && settings->fps_min > 0 &&
        settings->fps_max >= settings->fps_min && settings->fps_max <= 240) {
        last_settings_fps_min_ = settings->fps_min;
        last_settings_fps_max_ = settings->fps_max;
    }
    pthread_mutex_unlock(&mu_);
    (void)ReapExpiredDpsJobs(0ULL);
    return 0;
}

int Os4AidlHalBackend::RegisterHbmBuffer(
    int32_t stream_id,
    int64_t buffer_id,
    int dmabuf_fd,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    uint32_t byte_size)
{
    const bool is_blob_fmt = (hal_format == DIJUN_HAL_PIXEL_FMT_BLOB);
    if (stream_id <= 0 || dmabuf_fd < 0 || width < 2u || height < (is_blob_fmt ? 1u : 2u)) return -EINVAL;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (!hbm_pool_[i].in_use) {
            memset(&hbm_pool_[i], 0, sizeof(hbm_pool_[i]));
            hbm_pool_[i].in_use = true;
            hbm_pool_[i].checked_out = false;
            hbm_pool_[i].owns_fds = false;
            hbm_pool_[i].has_raw_ints = false;
            hbm_pool_[i].is_alloc_slot = false;
            hbm_pool_[i].stream_id = stream_id;
            hbm_pool_[i].buffer_id = buffer_id ? buffer_id : static_cast<int64_t>(next_buffer_id_++);
            hbm_pool_[i].dmabuf_fd = dmabuf_fd;
            hbm_pool_[i].attr_fd = -1;
            hbm_pool_[i].width = width;
            hbm_pool_[i].height = height;
            hbm_pool_[i].stride = stride ? stride : width;
            hbm_pool_[i].hal_format = hal_format;
            hbm_pool_[i].byte_size = byte_size;
            pthread_mutex_unlock(&mu_);
            return 0;
        }
    }
    pthread_mutex_unlock(&mu_);
    return -ENOSPC;
}

uint32_t Os4AidlHalBackend::AllocMonotonicHalFrameNumberLocked(uint32_t requested_fn) noexcept
{
    uint32_t fn = (requested_fn >= session_next_hal_fn_) ? requested_fn : session_next_hal_fn_;
    if (fn == 0u) fn = 1u;
    session_next_hal_fn_ = (fn == 0xFFFFFFFFu) ? 1u : (fn + 1u);
    return fn;
}

int Os4AidlHalBackend::WaitForFrameCompletion(
    uint32_t frame_number,
    int32_t stream_id,
    uint32_t timeout_ms,
    int64_t *out_delivered_buffer_id,
    int *out_release_fence_fd,
    bool record_timeout_as_fault,
    uint64_t abs_deadline_us)
{
    if (out_delivered_buffer_id) *out_delivered_buffer_id = 0LL;
    if (out_release_fence_fd) *out_release_fence_fd = -1;
    const uint64_t t_start = NowUs();
    const uint64_t budget_us = static_cast<uint64_t>(timeout_ms ? timeout_ms : DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS) * 1000ULL;
    const uint64_t deadline_us = (abs_deadline_us > 0ULL) ? abs_deadline_us : (t_start + budget_us);

    for (;;) {
        pthread_mutex_lock(&mu_);
        int slot_idx = -1;
        for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
            if (inflight_frames_[i].active &&
                inflight_frames_[i].frame_number == frame_number &&
                inflight_frames_[i].stream_id == stream_id) {
                slot_idx = static_cast<int>(i);
                break;
            }
        }
        if (slot_idx < 0) {
            pthread_mutex_unlock(&mu_);
            return -ECANCELED;
        }
        InFlightFrameSlot &sl = inflight_frames_[slot_idx];
        if (sl.buffer_delivered) {
            const int32_t st = sl.buffer_status;
            const int64_t deliv_id = sl.delivered_buffer_id ? sl.delivered_buffer_id : sl.buffer_id;
            const int rf_fd = sl.release_fence_fd;
            sl.release_fence_fd = -1;
            sl.active = false;
            pthread_mutex_unlock(&mu_);
            if (out_delivered_buffer_id) *out_delivered_buffer_id = deliv_id;
            if (out_release_fence_fd) {
                *out_release_fence_fd = rf_fd;
            } else if (rf_fd >= 0) {
                close(rf_fd);
            }
            return (st == 0) ? 0 : -EIO;
        }
        if (sl.error_code != 0) {
            if (sl.release_fence_fd >= 0) {
                close(sl.release_fence_fd);
                sl.release_fence_fd = -1;
            }
            sl.active = false;
            pthread_mutex_unlock(&mu_);
            return -EIO;
        }
        if (transport_dead_ || IsLeasePeerBrokenLocked()) {
            SetTransportDeadLocked(true);
            if (sl.release_fence_fd >= 0) {
                close(sl.release_fence_fd);
                sl.release_fence_fd = -1;
            }
            sl.active = false;
            pthread_mutex_unlock(&mu_);
            return -EPIPE;
        }

        const uint64_t now = NowUs();
        if (now >= deadline_us) {
            if (sl.release_fence_fd >= 0) {
                close(sl.release_fence_fd);
                sl.release_fence_fd = -1;
            }
            sl.active = false;
            if (record_timeout_as_fault) {
                ++diag_.frame_wait_timeouts;
                LatchFailLocked(DIJUN_AIDL_STAGE_FRAME_WAIT_TIMEOUT, -ETIMEDOUT, "aidl_frame_callback_timeout");
            }
            pthread_mutex_unlock(&mu_);
            return -ETIMEDOUT;
        }

        const uint64_t rem_us = deadline_us - now;
        const bool looper_running = (__atomic_load_n(&cb_looper_active_atomic_, __ATOMIC_ACQUIRE) != 0);
        auto pump_fn = binder_ops_.pump_callbacks;
        void *bctx = binder_ctx_;

        if (looper_running) {
            /* Dedicated resident Binder Callback Looper thread is actively servicing callbacks
             * (and polling lease_sock_fd_ + BR_DEAD_BINDER, broadcasting frame_cv_ immediately
             * on sidecar death); cap timedwait slice at 20ms as secondary belt-and-suspenders. */
            uint32_t wait_slice_ms = static_cast<uint32_t>((rem_us + 999ULL) / 1000ULL);
            if (wait_slice_ms > 20u) wait_slice_ms = 20u;
            if (wait_slice_ms == 0u) wait_slice_ms = 1u;
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t add_ns = static_cast<uint64_t>(wait_slice_ms) * 1000000ULL;
            ts.tv_sec += static_cast<time_t>(add_ns / 1000000000ULL);
            ts.tv_nsec += static_cast<long>(add_ns % 1000000000ULL);
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            (void)pthread_cond_timedwait(&frame_cv_, &mu_, &ts);
            pthread_mutex_unlock(&mu_);
        } else if (pump_fn) {
            uint32_t slice_ms = static_cast<uint32_t>((rem_us + 999ULL) / 1000ULL);
            if (slice_ms > 20u) slice_ms = 20u;
            if (slice_ms == 0u) slice_ms = 1u;
            /* Unlock mu_ BEFORE pumping Binder callbacks so HandleCallbackTransaction NEVER deadlocks! */
            pthread_mutex_unlock(&mu_);
            int prc = pump_fn(slice_ms, bctx);
            if (is_transport_dead_err(prc)) {
                pthread_mutex_lock(&mu_);
                SetTransportDeadLocked(true);
                for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
                    if (inflight_frames_[i].active &&
                        inflight_frames_[i].frame_number == frame_number &&
                        inflight_frames_[i].stream_id == stream_id) {
                        if (inflight_frames_[i].release_fence_fd >= 0) {
                            close(inflight_frames_[i].release_fence_fd);
                            inflight_frames_[i].release_fence_fd = -1;
                        }
                        inflight_frames_[i].active = false;
                    }
                }
                pthread_mutex_unlock(&mu_);
                return prc;
            }
        } else {
            uint32_t slice_ms = static_cast<uint32_t>((rem_us + 999ULL) / 1000ULL);
            if (slice_ms > 20u) slice_ms = 20u;
            if (slice_ms == 0u) slice_ms = 1u;
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t add_ns = static_cast<uint64_t>(slice_ms) * 1000000ULL;
            ts.tv_sec += static_cast<time_t>(add_ns / 1000000000ULL);
            ts.tv_nsec += static_cast<long>(add_ns % 1000000000ULL);
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            (void)pthread_cond_timedwait(&frame_cv_, &mu_, &ts);
            pthread_mutex_unlock(&mu_);
        }
    }
}

namespace {

struct AidlDmaBufSync {
    uint64_t flags;
};
constexpr unsigned long kIoctlDmaBufSync = _IOW('b', 0, AidlDmaBufSync);
constexpr uint64_t kDmaBufSyncRead  = 1ULL << 0;
constexpr uint64_t kDmaBufSyncStart = 0ULL << 2;
constexpr uint64_t kDmaBufSyncEnd   = 1ULL << 2;

int wait_release_fence_fd(int fence_fd, uint32_t timeout_ms)
{
    if (fence_fd < 0) return 0;
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t start_ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
    const uint64_t deadline_ms = start_ms + (timeout_ms ? timeout_ms : 500u);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        const uint64_t now_ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
        if (now_ms >= deadline_ms) return -ETIMEDOUT;
        const int rem_ms = static_cast<int>(deadline_ms - now_ms);
        struct pollfd pfd{};
        pfd.fd = fence_fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) return -ETIMEDOUT;
        if ((pfd.revents & POLLNVAL) != 0) return -EBADF;
        return 0;
    }
}

int copy_gralloc_slot_to_caller_fd(
    int src_fd,
    const void *pre_mapped_src,
    size_t pre_mapped_size,
    uint32_t src_bytes,
    uint32_t src_p0_off,
    uint32_t src_p0_stride,
    uint32_t src_p1_off,
    uint32_t src_p1_stride,
    int32_t src_fmt,
    int dst_fd,
    uint32_t dst_w,
    uint32_t dst_h,
    uint32_t dst_stride,
    uint32_t dst_bytes,
    int32_t dst_fmt,
    size_t *out_blob_jpeg_len,
    bool fail_on_short_dst = true,
    uint32_t src_w = 0u,
    uint32_t src_h = 0u)
{
    if (out_blob_jpeg_len) *out_blob_jpeg_len = 0u;
    if (src_fd < 0 || dst_fd < 0 || src_fd == dst_fd) return 0;
    const bool is_blob_xfer = (dst_fmt == DIJUN_HAL_PIXEL_FMT_BLOB || src_fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
    if (!is_blob_xfer && (dst_w < 2u || dst_h < 2u || dst_stride == 0u || dst_bytes == 0u)) return -EINVAL;
    if (is_blob_xfer && dst_bytes == 0u) return -EINVAL;

    struct stat sst{}, dst_st{};
    size_t src_fd_bytes = 0u;
    if (fstat(src_fd, &sst) == 0 && sst.st_size > 0) {
        src_fd_bytes = static_cast<size_t>(sst.st_size);
    }
    size_t src_map_sz = pre_mapped_src ? pre_mapped_size : src_bytes;
    if (!pre_mapped_src && src_fd_bytes > 0u) {
        src_map_sz = src_fd_bytes;
    }
    size_t dst_fd_bytes = 0u;
    if (fstat(dst_fd, &dst_st) == 0 && dst_st.st_size > 0) {
        dst_fd_bytes = static_cast<size_t>(dst_st.st_size);
    }
    size_t dst_map_sz = dst_bytes;
    if (dst_fd_bytes > 0u) {
        if (is_blob_xfer || dst_fd_bytes < dst_map_sz) {
            dst_map_sz = dst_fd_bytes;
        }
    }
    if (src_map_sz == 0u || dst_map_sz == 0u) return -EINVAL;

    AidlDmaBufSync sync_start{kDmaBufSyncStart | kDmaBufSyncRead};
    (void)ioctl(src_fd, kIoctlDmaBufSync, &sync_start);

    const void *smap = pre_mapped_src;
    void *owned_smap = nullptr;
    if (!smap) {
        owned_smap = mmap(nullptr, src_map_sz, PROT_READ, MAP_SHARED, src_fd, 0);
        if (owned_smap == MAP_FAILED) {
            AidlDmaBufSync sync_end{kDmaBufSyncEnd | kDmaBufSyncRead};
            (void)ioctl(src_fd, kIoctlDmaBufSync, &sync_end);
            return -errno;
        }
        smap = owned_smap;
    }
    void *dmap = mmap(nullptr, dst_map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, dst_fd, 0);
    if (dmap == MAP_FAILED) {
        int e = -errno;
        if (owned_smap) munmap(owned_smap, src_map_sz);
        AidlDmaBufSync sync_end{kDmaBufSyncEnd | kDmaBufSyncRead};
        (void)ioctl(src_fd, kIoctlDmaBufSync, &sync_end);
        return e;
    }

    const auto *sp = static_cast<const uint8_t *>(smap);
    auto *dp = static_cast<uint8_t *>(dmap);
    int copy_rc = 0;

    if (is_blob_xfer) {
        /* 0x21 HAL_PIXEL_FORMAT_BLOB: verify camera3_jpeg_blob_t trailer (0x00FF) AND SOI/EOI/SOF */
        size_t blob_scan_sz = src_map_sz;
        if (src_bytes > 0u && static_cast<size_t>(src_bytes) < blob_scan_sz) {
            /* Prefer exact allocated bufferSize where camera3_jpeg_blob_t trailer lives */
            const uint16_t id_at_alloc =
                (src_bytes >= 8u)
                    ? static_cast<uint16_t>(sp[src_bytes - 8u] | (static_cast<uint16_t>(sp[src_bytes - 7u]) << 8))
                    : 0u;
            if (id_at_alloc == DIJUN_CAMERA3_JPEG_BLOB_ID) {
                blob_scan_sz = static_cast<size_t>(src_bytes);
            }
        }
        size_t jpg_off = 0u, jpg_len = 0u;
        uint32_t sof_w = 0u, sof_h = 0u;
        int ex_rc = dijun_jpeg_extract_blob_payload(sp, blob_scan_sz, &jpg_off, &jpg_len, &sof_w, &sof_h);
        if (ex_rc != 0 && blob_scan_sz != src_map_sz) {
            ex_rc = dijun_jpeg_extract_blob_payload(sp, src_map_sz, &jpg_off, &jpg_len, &sof_w, &sof_h);
        }
        if (ex_rc != 0 || jpg_len == 0u || jpg_len > dst_map_sz) {
            copy_rc = (ex_rc != 0) ? ex_rc : -ENOSPC;
        } else {
            memcpy(dp, sp + jpg_off, jpg_len);
            if (out_blob_jpeg_len) *out_blob_jpeg_len = jpg_len;
        }
    } else {
        const bool is_16b = (dst_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 || dst_fmt == DIJUN_HAL_PIXEL_FMT_RAW16);
        const uint32_t eff_s_w = (src_w >= 2u) ? src_w : dst_w;
        const uint32_t eff_s_h = (src_h >= 2u) ? src_h : dst_h;
        const bool same_dims = (eff_s_w == dst_w && eff_s_h == dst_h);
        const uint32_t src_row_bytes = is_16b ? (eff_s_w * 2u) : eff_s_w;
        const uint32_t dst_row_bytes = is_16b ? (dst_w * 2u) : dst_w;
        const uint32_t eff_s_p0 = (src_p0_stride > 0u) ? src_p0_stride : src_row_bytes;
        const uint32_t eff_d_p0 = (dst_stride >= dst_row_bytes) ? dst_stride : dst_row_bytes;
        const size_t eff_s_p0_off = (static_cast<size_t>(src_p0_off) + static_cast<size_t>(eff_s_p0) * eff_s_h <= src_map_sz)
                                        ? static_cast<size_t>(src_p0_off)
                                        : 0u;

        const size_t y_src_need = eff_s_p0_off + static_cast<size_t>(eff_s_p0) * static_cast<size_t>(eff_s_h - 1u) +
                                  static_cast<size_t>(src_row_bytes);
        const size_t y_dst_need = static_cast<size_t>(eff_d_p0) * static_cast<size_t>(dst_h - 1u) +
                                  static_cast<size_t>(dst_row_bytes);
        const uint32_t src_uv_h = (dst_fmt != DIJUN_HAL_PIXEL_FMT_RAW16) ? (eff_s_h / 2u) : 0u;
        const uint32_t dst_uv_h = (dst_fmt != DIJUN_HAL_PIXEL_FMT_RAW16) ? (dst_h / 2u) : 0u;
        /* P0-3: ALWAYS derive fallback UV plane offset from true source slot height eff_s_h
         * (NEVER dst_h!), preventing source Y rows [dst_h..eff_s_h) from overwriting dst UV. */
        const size_t min_uv_off = eff_s_p0_off + static_cast<size_t>(eff_s_p0) * static_cast<size_t>(eff_s_h);
        const size_t eff_s_uv_off = (static_cast<size_t>(src_p1_off) >= min_uv_off &&
                                     static_cast<size_t>(src_p1_off) < src_map_sz)
                                        ? static_cast<size_t>(src_p1_off)
                                        : min_uv_off;
        const uint32_t eff_s_uv_stride = (src_p1_stride > 0u) ? src_p1_stride : eff_s_p0;
        const size_t eff_d_uv_off = static_cast<size_t>(eff_d_p0) * static_cast<size_t>(dst_h);
        const size_t uv_src_need = (src_uv_h > 0u)
                                       ? (eff_s_uv_off + static_cast<size_t>(eff_s_uv_stride) * static_cast<size_t>(src_uv_h - 1u) +
                                          static_cast<size_t>(src_row_bytes))
                                       : 0u;
        const size_t uv_dst_need = (dst_uv_h > 0u)
                                       ? (eff_d_uv_off + static_cast<size_t>(eff_d_p0) * static_cast<size_t>(dst_uv_h - 1u) +
                                          static_cast<size_t>(dst_row_bytes))
                                       : 0u;

        /* b000044 R6-1 (P0-3): NEVER silently drop trailing Y or UV rows when src_map_sz is short
         * (e.g. 64.000 MiB vs 72.000 MiB 50MP NV12 -> fluorescent green U=0,V=0 tail), or when
         * dst_map_sz is short under strict bounds (all STILL/RAW16 and explicit-dim callers). */
        const bool bad_raw_scale = (!same_dims && dst_fmt == DIJUN_HAL_PIXEL_FMT_RAW16);
        const bool src_trunc = (eff_s_p0 < src_row_bytes) ||
                               (y_src_need > src_map_sz) ||
                               ((src_uv_h > 0u) && ((eff_s_uv_stride < src_row_bytes) || (uv_src_need > src_map_sz)));
        const bool dst_trunc = (y_dst_need > dst_map_sz) ||
                               ((dst_uv_h > 0u) && (uv_dst_need > dst_map_sz));
        if (bad_raw_scale || src_trunc || (fail_on_short_dst && dst_trunc)) {
            dijun_cam_write_diag_line(
                "copy_gralloc_slot_truncated: src_map_sz=%zu dst_map_sz=%zu src_fd_bytes=%zu "
                "dst_fd_bytes=%zu src_bytes=%u dst_bytes=%u fmt=0x%x->0x%x %ux%u->%ux%u "
                "p0_off=%zu p0_st=%u p1_off=%zu p1_st=%u y_need=%zu/%zu uv_need=%zu/%zu",
                src_map_sz, dst_map_sz, src_fd_bytes, dst_fd_bytes,
                src_bytes, dst_bytes,
                static_cast<unsigned>(src_fmt), static_cast<unsigned>(dst_fmt),
                eff_s_w, eff_s_h, dst_w, dst_h, eff_s_p0_off, eff_s_p0, eff_s_uv_off, eff_s_uv_stride,
                y_src_need, y_dst_need, uv_src_need, uv_dst_need);
            copy_rc = -EMSGSIZE;
        } else if (same_dims) {
            const size_t y_plane_bytes = static_cast<size_t>(eff_d_p0) * static_cast<size_t>(dst_h);
            if (eff_s_p0 == eff_d_p0 && src_row_bytes == eff_d_p0 &&
                eff_s_p0_off + y_plane_bytes <= src_map_sz && y_plane_bytes <= dst_map_sz) {
                memcpy(dp, sp + eff_s_p0_off, y_plane_bytes);
            } else {
                for (uint32_t y = 0u; y < dst_h; ++y) {
                    const size_t soff = eff_s_p0_off + static_cast<size_t>(y) * eff_s_p0;
                    const size_t doff = static_cast<size_t>(y) * eff_d_p0;
                    if (soff + src_row_bytes <= src_map_sz && doff + dst_row_bytes <= dst_map_sz) {
                        memcpy(dp + doff, sp + soff, dst_row_bytes);
                    }
                }
            }

            if (dst_uv_h > 0u) {
                const bool swap_vu_to_uv = (!is_16b && src_fmt == DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP &&
                                            (dst_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 ||
                                             dst_fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED));
                const size_t uv_plane_bytes = static_cast<size_t>(eff_d_p0) * static_cast<size_t>(dst_uv_h);

                if (!swap_vu_to_uv && eff_s_uv_stride == eff_d_p0 && src_row_bytes == eff_d_p0 &&
                    eff_s_uv_off + uv_plane_bytes <= src_map_sz && eff_d_uv_off + uv_plane_bytes <= dst_map_sz) {
                    memcpy(dp + eff_d_uv_off, sp + eff_s_uv_off, uv_plane_bytes);
                } else {
                    for (uint32_t y = 0u; y < dst_uv_h; ++y) {
                        const size_t soff = eff_s_uv_off + static_cast<size_t>(y) * eff_s_uv_stride;
                        const size_t doff = eff_d_uv_off + static_cast<size_t>(y) * eff_d_p0;
                        if (soff + src_row_bytes <= src_map_sz && doff + dst_row_bytes <= dst_map_sz) {
                            if (swap_vu_to_uv) {
                                dijun_swap_vu_to_uv(dp + doff, sp + soff, dst_row_bytes);
                            } else {
                                memcpy(dp + doff, sp + soff, dst_row_bytes);
                            }
                        }
                    }
                }
            }
        } else {
            /* P0-3 Cross-dimension copy: aspect-preserving centered ROI scale (no top-left crop,
             * strictly reading Y from eff_s_p0_off and UV from eff_s_uv_off; zero std::vector for -nostdlib++). */
            const uint32_t sw = eff_s_w & ~1u;
            const uint32_t sh = eff_s_h & ~1u;
            const uint32_t dw = dst_w & ~1u;
            const uint32_t dh = dst_h & ~1u;
            if (sw < 2u || sh < 2u || dw < 2u || dh < 2u) {
                copy_rc = -EINVAL;
            } else {
                uint32_t roi_w = sw;
                uint32_t roi_h = sh;
                const uint64_t lhs = static_cast<uint64_t>(sw) * static_cast<uint64_t>(dh);
                const uint64_t rhs = static_cast<uint64_t>(sh) * static_cast<uint64_t>(dw);
                if (lhs > rhs) {
                    roi_w = static_cast<uint32_t>(rhs / dh) & ~1u;
                } else if (rhs > lhs) {
                    roi_h = static_cast<uint32_t>(lhs / dw) & ~1u;
                }
                if (roi_w < 2u) roi_w = 2u;
                if (roi_h < 2u) roi_h = 2u;
                const uint32_t roi_x = ((sw - roi_w) >> 1) & ~1u;
                const uint32_t roi_y = ((sh - roi_h) >> 1) & ~1u;

                uint32_t stack_xmap[2048];
                uint32_t *xmap = (dw <= 2048u)
                                     ? stack_xmap
                                     : static_cast<uint32_t *>(malloc(static_cast<size_t>(dw) * sizeof(uint32_t)));
                if (!xmap) {
                    copy_rc = -ENOMEM;
                } else {
                    const bool swap_vu_to_uv = (!is_16b && src_fmt == DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP &&
                                                (dst_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 ||
                                                 dst_fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED));
                    for (uint32_t x = 0u; x < dw; ++x) {
                        uint32_t sx = roi_x + static_cast<uint32_t>((static_cast<uint64_t>(x) * roi_w) / dw);
                        if (sx >= sw) sx = sw - 1u;
                        xmap[x] = sx;
                    }
                    for (uint32_t y = 0u; y < dh; ++y) {
                        uint32_t sy = roi_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_h) / dh);
                        if (sy >= sh) sy = sh - 1u;
                        const size_t soff = eff_s_p0_off + static_cast<size_t>(sy) * eff_s_p0;
                        const size_t doff = static_cast<size_t>(y) * eff_d_p0;
                        if (soff + src_row_bytes <= src_map_sz && doff + dst_row_bytes <= dst_map_sz) {
                            if (is_16b) {
                                const auto *s16 = reinterpret_cast<const uint16_t *>(sp + soff);
                                auto *d16 = reinterpret_cast<uint16_t *>(dp + doff);
                                for (uint32_t x = 0u; x < dw; ++x) {
                                    d16[x] = s16[xmap[x]];
                                }
                            } else {
                                const uint8_t *srow = sp + soff;
                                uint8_t *drow = dp + doff;
                                for (uint32_t x = 0u; x < dw; ++x) {
                                    drow[x] = srow[xmap[x]];
                                }
                            }
                        }
                    }
                    if (dst_uv_h > 0u) {
                        const uint32_t suv_h = sh >> 1;
                        const uint32_t duv_h = dh >> 1;
                        const uint32_t roi_uv_y = roi_y >> 1;
                        const uint32_t roi_uv_h = roi_h >> 1;
                        const uint32_t roi_uv_xp = roi_x >> 1;
                        const uint32_t roi_uv_pairs = roi_w >> 1;
                        const uint32_t duv_pairs = dw >> 1;
                        for (uint32_t px = 0u; px < duv_pairs; ++px) {
                            uint32_t sxp = roi_uv_xp +
                                           static_cast<uint32_t>((static_cast<uint64_t>(px) * roi_uv_pairs) / duv_pairs);
                            if (sxp >= (sw >> 1)) sxp = (sw >> 1) - 1u;
                            xmap[px] = sxp * 2u;
                        }
                        for (uint32_t y = 0u; y < duv_h; ++y) {
                            uint32_t sy = roi_uv_y +
                                          static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_uv_h) / duv_h);
                            if (sy >= suv_h) sy = suv_h - 1u;
                            const size_t soff = eff_s_uv_off + static_cast<size_t>(sy) * eff_s_uv_stride;
                            const size_t doff = eff_d_uv_off + static_cast<size_t>(y) * eff_d_p0;
                            if (soff + src_row_bytes <= src_map_sz && doff + dst_row_bytes <= dst_map_sz) {
                                if (is_16b) {
                                    const auto *s16 = reinterpret_cast<const uint16_t *>(sp + soff);
                                    auto *d16 = reinterpret_cast<uint16_t *>(dp + doff);
                                    for (uint32_t px = 0u; px < duv_pairs; ++px) {
                                        const uint32_t sx = xmap[px];
                                        d16[px * 2u] = s16[sx];
                                        d16[px * 2u + 1u] = s16[sx + 1u];
                                    }
                                } else {
                                    const uint8_t *srow = sp + soff;
                                    uint8_t *drow = dp + doff;
                                    if (swap_vu_to_uv) {
                                        for (uint32_t px = 0u; px < duv_pairs; ++px) {
                                            const uint32_t sx = xmap[px];
                                            drow[px * 2u] = srow[sx + 1u];
                                            drow[px * 2u + 1u] = srow[sx];
                                        }
                                    } else {
                                        for (uint32_t px = 0u; px < duv_pairs; ++px) {
                                            const uint32_t sx = xmap[px];
                                            drow[px * 2u] = srow[sx];
                                            drow[px * 2u + 1u] = srow[sx + 1u];
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (xmap != stack_xmap) free(xmap);
                }
            }
        }
    }

    munmap(dmap, dst_map_sz);
    if (owned_smap) munmap(owned_smap, src_map_sz);
    AidlDmaBufSync sync_end{kDmaBufSyncEnd | kDmaBufSyncRead};
    (void)ioctl(src_fd, kIoctlDmaBufSync, &sync_end);
    return copy_rc;
}

} // namespace

uint32_t Os4AidlHalBackend::ComputePreviewPipelineTargetLocked(int32_t stream_id) const
{
    if (stream_id != DIJUN_AIDL_STREAM_PREVIEW && stream_id != DIJUN_AIDL_STREAM_VIDEO) return 1u;

    uint32_t req_depth = cfg_.preview_pipeline_depth;
    if (req_depth == 0u) {
        const char *env_d = getenv("DIJUN_CAM_PREVIEW_PIPELINE_DEPTH");
        if (env_d && env_d[0]) {
            int v = atoi(env_d);
            if (v >= 1 && v <= static_cast<int>(DIJUN_AIDL_MAX_PREVIEW_PIPE_DEPTH)) {
                req_depth = static_cast<uint32_t>(v);
            }
        }
    }
    if (req_depth == 1u) return 1u;
    if (req_depth > DIJUN_AIDL_MAX_PREVIEW_PIPE_DEPTH) req_depth = DIJUN_AIDL_MAX_PREVIEW_PIPE_DEPTH;

    uint32_t pool_cnt = 0u;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (hbm_pool_[i].in_use && hbm_pool_[i].stream_id == stream_id &&
            (hbm_pool_[i].is_alloc_slot || active_camera_hbm_)) {
            ++pool_cnt;
        }
    }
    if (pool_cnt < 4u) return 1u;

    uint32_t max_safe = (pool_cnt >= 6u) ? DIJUN_AIDL_MAX_PREVIEW_PIPE_DEPTH : DIJUN_AIDL_DEFAULT_PREVIEW_PIPE_DEPTH;
    if (req_depth > 0u && req_depth < max_safe) {
        return req_depth;
    }
    return max_safe;
}

int Os4AidlHalBackend::CopyDeliveredSlotToCallerFd(
    int64_t target_bid,
    int dst_fd,
    uint32_t eff_w,
    uint32_t eff_h,
    uint32_t eff_stride,
    uint32_t eff_bytes,
    int32_t eff_fmt,
    bool require_pool_slot,
    size_t *out_blob_jpeg_len,
    bool fail_on_short_dst)
{
    if (out_blob_jpeg_len) *out_blob_jpeg_len = 0u;
    ScopedAidlFd copy_fd_guard(-1);
    HbmCachedMap *cm = nullptr;
    uint32_t copy_bytes = 0u;
    uint32_t copy_src_w = 0u;
    uint32_t copy_src_h = 0u;
    uint32_t copy_p0_off = 0u;
    uint32_t copy_p0 = 0u;
    uint32_t copy_p1_off = 0u;
    uint32_t copy_p1_st = 0u;
    int32_t copy_fmt = eff_fmt;
    bool found_slot = false;
    bool same_as_caller = false;
    int dup_err = 0;

    pthread_mutex_lock(&mu_);
    for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
        if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == target_bid &&
            hbm_pool_[pi].dmabuf_fd >= 0) {
            found_slot = true;
            if (hbm_pool_[pi].dmabuf_fd == dst_fd) {
                same_as_caller = true;
            } else {
                copy_bytes = hbm_pool_[pi].byte_size;
                copy_src_w = hbm_pool_[pi].width;
                copy_src_h = hbm_pool_[pi].height;
                copy_p0_off = hbm_pool_[pi].p0_off;
                copy_p0 = hbm_pool_[pi].p0_stride ? hbm_pool_[pi].p0_stride : hbm_pool_[pi].stride;
                copy_p1_off = hbm_pool_[pi].p1_off;
                copy_p1_st = hbm_pool_[pi].p1_stride ? hbm_pool_[pi].p1_stride : copy_p0;
                copy_fmt = hbm_pool_[pi].hal_format;
                if (hbm_pool_[pi].cached_map) {
                    cm = hbm_pool_[pi].cached_map;
                    ++cm->refs;
                } else {
                    int dup_fd = fcntl(hbm_pool_[pi].dmabuf_fd, F_DUPFD_CLOEXEC, 0);
                    if (dup_fd < 0) {
                        dup_err = -errno;
                    } else {
                        copy_fd_guard.Reset(dup_fd);
                    }
                }
            }
            break;
        }
    }
    pthread_mutex_unlock(&mu_);

    if (dup_err != 0) return dup_err;
    if (!found_slot) return require_pool_slot ? -ECANCELED : 0;
    if (same_as_caller) {
        if (eff_fmt == DIJUN_HAL_PIXEL_FMT_BLOB || copy_fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
            struct stat dst_st{};
            size_t map_sz = eff_bytes;
            if (fstat(dst_fd, &dst_st) == 0 && dst_st.st_size > 0) {
                map_sz = static_cast<size_t>(dst_st.st_size);
            }
            if (map_sz >= 64u) {
                void *mp = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, dst_fd, 0);
                if (mp != MAP_FAILED) {
                    size_t jpg_off = 0u, jpg_len = 0u;
                    int ex_rc = dijun_jpeg_extract_blob_payload(
                        static_cast<const uint8_t *>(mp), map_sz, &jpg_off, &jpg_len, nullptr, nullptr);
                    if (ex_rc == 0 && jpg_len > 0u) {
                        if (jpg_off > 0u) memmove(mp, static_cast<uint8_t *>(mp) + jpg_off, jpg_len);
                        if (out_blob_jpeg_len) *out_blob_jpeg_len = jpg_len;
                    }
                    munmap(mp, map_sz);
                    if (ex_rc != 0) {
                        pthread_mutex_lock(&mu_);
                        ++diag_.still_blob_integrity_rejects;
                        pthread_mutex_unlock(&mu_);
                        return ex_rc;
                    }
                }
            }
        }
        return 0;
    }

    if (cm) {
        const void *pre_ptr = nullptr;
        size_t pre_sz = 0u;
        bool was_miss = false;
        pthread_mutex_lock(&map_mu_);
        if (!cm->mapped_ptr && cm->dmabuf_fd >= 0) {
            struct stat sst{};
            size_t map_sz = copy_bytes;
            if (fstat(cm->dmabuf_fd, &sst) == 0 && sst.st_size > 0) {
                map_sz = static_cast<size_t>(sst.st_size);
            }
            if (map_sz > 0u) {
                void *mp = mmap(nullptr, map_sz, PROT_READ, MAP_SHARED, cm->dmabuf_fd, 0);
                if (mp != MAP_FAILED) {
                    cm->mapped_ptr = mp;
                    cm->mapped_size = map_sz;
                    was_miss = true;
                }
            }
        }
        pre_ptr = cm->mapped_ptr;
        pre_sz = cm->mapped_size;
        pthread_mutex_unlock(&map_mu_);

        if (pre_ptr) {
            pthread_mutex_lock(&mu_);
            if (was_miss) ++diag_.hbm_mmap_cache_misses;
            else ++diag_.hbm_mmap_cache_hits;
            pthread_mutex_unlock(&mu_);
        }
        int copy_rc = copy_gralloc_slot_to_caller_fd(
            cm->dmabuf_fd, pre_ptr, pre_sz,
            copy_bytes, copy_p0_off, copy_p0, copy_p1_off, copy_p1_st, copy_fmt,
            dst_fd, eff_w, eff_h, eff_stride, eff_bytes, eff_fmt, out_blob_jpeg_len,
            fail_on_short_dst, copy_src_w, copy_src_h);
        ReleaseHbmCachedMap(cm);
        if (copy_rc == -EMSGSIZE) {
            pthread_mutex_lock(&mu_);
            ++diag_.gralloc_copy_truncation_errors;
            LatchFailLocked(DIJUN_AIDL_STAGE_STILL_CAPTURE, -EMSGSIZE, "gralloc_slot_truncated");
            pthread_mutex_unlock(&mu_);
        } else if (copy_rc == -EBADMSG && (eff_fmt == DIJUN_HAL_PIXEL_FMT_BLOB || copy_fmt == DIJUN_HAL_PIXEL_FMT_BLOB)) {
            pthread_mutex_lock(&mu_);
            ++diag_.still_blob_integrity_rejects;
            pthread_mutex_unlock(&mu_);
        }
        return copy_rc;
    }

    if (copy_fd_guard.Valid()) {
        int copy_rc = copy_gralloc_slot_to_caller_fd(
            copy_fd_guard.Get(), nullptr, 0u,
            copy_bytes, copy_p0_off, copy_p0, copy_p1_off, copy_p1_st, copy_fmt,
            dst_fd, eff_w, eff_h, eff_stride, eff_bytes, eff_fmt, out_blob_jpeg_len,
            fail_on_short_dst, copy_src_w, copy_src_h);
        if (copy_rc == -EMSGSIZE) {
            pthread_mutex_lock(&mu_);
            ++diag_.gralloc_copy_truncation_errors;
            LatchFailLocked(DIJUN_AIDL_STAGE_STILL_CAPTURE, -EMSGSIZE, "gralloc_slot_truncated");
            pthread_mutex_unlock(&mu_);
        } else if (copy_rc == -EBADMSG && (eff_fmt == DIJUN_HAL_PIXEL_FMT_BLOB || copy_fmt == DIJUN_HAL_PIXEL_FMT_BLOB)) {
            pthread_mutex_lock(&mu_);
            ++diag_.still_blob_integrity_rejects;
            pthread_mutex_unlock(&mu_);
        }
        return copy_rc;
    }
    return 0;
}

bool Os4AidlHalBackend::ShouldPruneStillStreamsForOpMode(uint32_t hal_op_mode) noexcept
{
    return hal_op_mode == DIJUN_OS4_OPMODE_HFR_SLOWMO;
}

bool Os4AidlHalBackend::ShouldCacheVideoSnapNow(
    bool valid,
    uint32_t cached_sh,
    uint32_t cur_sh,
    uint32_t cached_w,
    uint32_t cached_h,
    uint32_t cur_w,
    uint32_t cur_h,
    uint64_t last_cache_us,
    uint64_t now_us) noexcept
{
    if (!valid || cached_sh != cur_sh || cached_w != cur_w || cached_h != cur_h) {
        return true;
    }
    if (now_us < last_cache_us) {
        return true;
    }
    return (now_us - last_cache_us) >= DIJUN_AIDL_VIDEO_SNAP_CACHE_INTERVAL_US;
}

bool Os4AidlHalBackend::ShouldEmitSuperNightVtags(
    bool is_blob_req,
    uint32_t hal_op_mode,
    bool is_night_req,
    uint8_t flash_mode,
    bool supernight_latched_off) noexcept
{
    return !supernight_latched_off &&
           is_blob_req && hal_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
           is_night_req && flash_mode == 0u;
}

bool Os4AidlHalBackend::ShouldEmitRawSrVtag(
    bool is_blob_req,
    uint32_t hal_op_mode,
    bool is_night_req,
    float zoom_ratio) noexcept
{
    return is_blob_req && hal_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
           !is_night_req && zoom_ratio >= 2.0f;
}

bool Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(
    bool is_front,
    uint32_t ohos_op_mode,
    uint32_t capture_w,
    uint32_t capture_h,
    bool include_raw16,
    bool allow_super_hd_0x9004,
    bool gpm_upscale_supported,
    bool normal_highres_latched_off) noexcept
{
    if (is_front || include_raw16 || allow_super_hd_0x9004) {
        return false;
    }
    const bool has_explicit_dims = (capture_w > 0u && capture_h > 0u);
    const bool is_high_res_50mp =
        (capture_w >= 8000u && capture_h >= 6000u) ||
        (ohos_op_mode == 14u && !has_explicit_dims);
    if (!is_high_res_50mp) {
        return false;
    }
    return (!gpm_upscale_supported || normal_highres_latched_off);
}

namespace {

using DijunClInt = int32_t;
using DijunClUInt = uint32_t;
using DijunClDeviceType = uint64_t;
using DijunClContextProps = intptr_t;
using DijunClPlatformId = void *;
using DijunClDeviceId = void *;
using DijunClContext = void *;

constexpr DijunClInt kDijunClSuccess = 0;
constexpr DijunClDeviceType kDijunClDeviceTypeGpu = (1ULL << 2);
constexpr DijunClContextProps kDijunClContextPlatform = 0x1084;

using DijunPfnClGetPlatformIDs = DijunClInt (*)(DijunClUInt, DijunClPlatformId *, DijunClUInt *);
using DijunPfnClGetDeviceIDs =
    DijunClInt (*)(DijunClPlatformId, DijunClDeviceType, DijunClUInt, DijunClDeviceId *, DijunClUInt *);
using DijunPfnClCreateContext = DijunClContext (*)(
    const DijunClContextProps *,
    DijunClUInt,
    const DijunClDeviceId *,
    void (*)(const char *, const void *, size_t, void *),
    void *,
    DijunClInt *);
using DijunPfnClReleaseContext = DijunClInt (*)(DijunClContext);

static uint64_t probe_mono_now_ns() noexcept
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static bool run_opencl_context_probe_in_child(const char *opencl_path) noexcept
{
    /* Reset fatal signals to SIG_DFL and disable core dumps so any driver fault
     * terminates only the isolated probe child without polluting parent logs. */
    struct rlimit rl{};
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
    const int kFatalSigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGSYS, SIGALRM};
    for (size_t i = 0u; i < sizeof(kFatalSigs) / sizeof(kFatalSigs[0]); ++i) {
        (void)signal(kFatalSigs[i], SIG_DFL);
    }

    (void)dlerror();
    void *handle = dlopen(opencl_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        return false;
    }

    auto p_get_platforms = reinterpret_cast<DijunPfnClGetPlatformIDs>(dlsym(handle, "clGetPlatformIDs"));
    auto p_get_devices = reinterpret_cast<DijunPfnClGetDeviceIDs>(dlsym(handle, "clGetDeviceIDs"));
    auto p_create_ctx = reinterpret_cast<DijunPfnClCreateContext>(dlsym(handle, "clCreateContext"));
    auto p_release_ctx = reinterpret_cast<DijunPfnClReleaseContext>(dlsym(handle, "clReleaseContext"));
    if (!p_get_platforms || !p_get_devices || !p_create_ctx) {
        (void)dlclose(handle);
        return false;
    }

    DijunClUInt num_platforms = 0u;
    if (p_get_platforms(0u, nullptr, &num_platforms) != kDijunClSuccess || num_platforms == 0u) {
        (void)dlclose(handle);
        return false;
    }

    constexpr DijunClUInt kMaxProbePlatforms = 8u;
    DijunClPlatformId platforms[kMaxProbePlatforms];
    memset(platforms, 0, sizeof(platforms));
    const DijunClUInt req_platforms =
        (num_platforms < kMaxProbePlatforms) ? num_platforms : kMaxProbePlatforms;
    DijunClUInt got_platforms = 0u;
    if (p_get_platforms(req_platforms, platforms, &got_platforms) != kDijunClSuccess || got_platforms == 0u) {
        (void)dlclose(handle);
        return false;
    }
    if (got_platforms > req_platforms) {
        got_platforms = req_platforms;
    }

    bool ok = false;
    for (DijunClUInt pi = 0u; pi < got_platforms; ++pi) {
        if (!platforms[pi]) continue;
        DijunClDeviceId dev = nullptr;
        DijunClUInt num_devs = 0u;
        if (p_get_devices(platforms[pi], kDijunClDeviceTypeGpu, 1u, &dev, &num_devs) != kDijunClSuccess ||
            num_devs == 0u || !dev) {
            continue;
        }
        const DijunClContextProps props[3] = {
            kDijunClContextPlatform,
            reinterpret_cast<DijunClContextProps>(platforms[pi]),
            0,
        };
        DijunClInt ctx_err = -1;
        DijunClContext ctx = p_create_ctx(props, 1u, &dev, nullptr, nullptr, &ctx_err);
        if (ctx && ctx_err == kDijunClSuccess) {
            if (p_release_ctx) {
                (void)p_release_ctx(ctx);
            }
            ok = true;
            break;
        }
    }

    (void)dlclose(handle);
    return ok;
}

} // namespace

bool Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
    const char *opencl_path,
    const char *mali_egl_path,
    const char *mali_hybris_path,
    const char *mali_dev_path,
    const char *env_override,
    uint32_t timeout_ms) noexcept
{
    /* b000046-r4 P0-2 (NEW-AG): Strictly Fail-Closed unless explicitly opted in with
     * DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE=1. Static access(R_OK) MUST NEVER approve 8192x6144. */
    if (!env_override || env_override[0] != '1' || env_override[1] != '\0') {
        return false;
    }

    /* Fast-reject missing prerequisite files/device before forking an isolated probe child. */
    const bool has_opencl = (opencl_path && opencl_path[0] && access(opencl_path, R_OK) == 0);
    const bool has_mali =
        (mali_egl_path && mali_egl_path[0] && access(mali_egl_path, R_OK) == 0) ||
        (mali_hybris_path && mali_hybris_path[0] && access(mali_hybris_path, R_OK) == 0);
    const bool has_mali_dev =
        (mali_dev_path && mali_dev_path[0] && access(mali_dev_path, R_OK | W_OK) == 0);
    if (!has_opencl || !has_mali || !has_mali_dev) {
        return false;
    }

    const uint64_t t0_ns = probe_mono_now_ns();
    if (t0_ns == 0ULL) {
        return false;
    }

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0) {
        return false;
    }

    const uint32_t eff_timeout_ms =
        (timeout_ms == 0u) ? 2000u : ((timeout_ms > 10000u) ? 10000u : timeout_ms);
    const uint64_t deadline_ns =
        t0_ns + static_cast<uint64_t>(eff_timeout_ms) * 1000000ULL;

    const pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }

    if (pid == 0) {
        close(pfd[0]);
        const bool probe_ok = run_opencl_context_probe_in_child(opencl_path);
        const char res = probe_ok ? '1' : '0';
        for (;;) {
            const ssize_t nw = write(pfd[1], &res, 1u);
            if (nw < 0 && errno == EINTR) continue;
            break;
        }
        close(pfd[1]);
        _exit(probe_ok ? 0 : 1);
    }

    close(pfd[1]);
    char res_byte = '0';
    bool got_byte = false;
    bool timed_out = false;
    bool io_err = false;
    bool pipe_eof = false;

    while (!pipe_eof) {
        const uint64_t now_ns = probe_mono_now_ns();
        if (now_ns == 0ULL || now_ns >= deadline_ns) {
            timed_out = true;
            break;
        }
        const uint64_t rem_ns = deadline_ns - now_ns;
        int wait_ms = static_cast<int>((rem_ns + 999999ULL) / 1000000ULL);
        if (wait_ms < 1) wait_ms = 1;

        struct pollfd pf{};
        pf.fd = pfd[0];
        pf.events = POLLIN;
        const int prc = poll(&pf, 1u, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            io_err = true;
            break;
        }
        if (prc == 0) {
            timed_out = true;
            break;
        }
        if ((pf.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            for (;;) {
                char buf[16];
                const ssize_t nr = read(pfd[0], buf, sizeof(buf));
                if (nr > 0) {
                    if (!got_byte) {
                        res_byte = buf[0];
                        got_byte = true;
                    }
                    continue;
                }
                if (nr == 0) {
                    pipe_eof = true;
                    break;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                io_err = true;
                pipe_eof = true;
                break;
            }
        }
    }
    close(pfd[0]);

    int wstatus = 0;
    bool reaped = false;
    if (timed_out || io_err) {
        (void)kill(pid, SIGKILL);
        for (;;) {
            const pid_t w = waitpid(pid, &wstatus, 0);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0 && errno == EINTR) continue;
            break;
        }
        return false;
    }

    for (;;) {
        const pid_t w = waitpid(pid, &wstatus, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        const uint64_t now_ns = probe_mono_now_ns();
        if (now_ns == 0ULL || now_ns >= deadline_ns) {
            timed_out = true;
            break;
        }
        struct timespec nap{0, 1000000L}; /* 1ms */
        (void)nanosleep(&nap, nullptr);
    }
    if (!reaped && timed_out) {
        (void)kill(pid, SIGKILL);
        for (;;) {
            const pid_t w = waitpid(pid, &wstatus, 0);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0 && errno == EINTR) continue;
            break;
        }
    }

    return (!timed_out &&
            !io_err &&
            reaped &&
            WIFEXITED(wstatus) &&
            WEXITSTATUS(wstatus) == 0 &&
            got_byte &&
            res_byte == '1');
}

int32_t Os4AidlHalBackend::ResolveVideoStreamFormat(
    uint32_t hal_op_mode,
    bool try_allows_p010,
    int32_t vid_hal_fmt) noexcept
{
    if (hal_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
        return DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED;
    }
    return try_allows_p010 ? vid_hal_fmt : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
}

bool Os4AidlHalBackend::ValidateNightTimeoutHierarchy(
    uint32_t stage1_ms,
    uint32_t flush_ms,
    uint32_t stage2_ms,
    uint32_t client_rpc_ms,
    uint32_t reclaim_ms,
    uint32_t reconnect_ms) noexcept
{
    const uint64_t total_recovery_ms =
        static_cast<uint64_t>(stage1_ms) +
        static_cast<uint64_t>(flush_ms) +
        static_cast<uint64_t>(reclaim_ms) +
        static_cast<uint64_t>(reconnect_ms) +
        static_cast<uint64_t>(stage2_ms);
    return (stage1_ms > 0u && flush_ms > 0u && reclaim_ms > 0u &&
            reconnect_ms > 0u && stage2_ms > 0u &&
            total_recovery_ms <= DIJUN_AIDL_DEFAULT_NIGHT_STILL_TIMEOUT_MS &&
            total_recovery_ms < static_cast<uint64_t>(client_rpc_ms));
}

void Os4AidlHalBackend::ClearVideoSnapshotCache(bool free_mem)
{
    pthread_mutex_lock(&video_snap_mu_);
    video_snap_valid_ = false;
    video_snap_w_ = 0u;
    video_snap_h_ = 0u;
    video_snap_session_handle_ = 0u;
    video_snap_last_cache_us_ = 0ULL;
    if (free_mem && video_snap_buf_) {
        free(video_snap_buf_);
        video_snap_buf_ = nullptr;
        video_snap_cap_ = 0u;
    }
    pthread_mutex_unlock(&video_snap_mu_);
}

void Os4AidlHalBackend::CacheLatestVideoFrame(
    int src_fd,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    uint32_t session_handle)
{
    constexpr size_t kMaxVideoSnapBytes = 128u * 1024u * 1024u;
    if (src_fd < 0 || session_handle == 0u ||
        hal_format != DIJUN_HAL_PIXEL_FMT_YCBCR_420_888) {
        return;
    }
    const uint32_t w = width & ~1u;
    const uint32_t h = height & ~1u;
    if (w < 16u || h < 16u || stride < w) {
        return;
    }
    /* b000041 Track T4: Throttle steady-state video-snap cache refreshes to <=2 Hz
     * (500ms interval) while always caching frame 0 immediately on every new session or
     * resolution change, eliminating ~746 MB/s redundant 4K60 mmap+memcpy+munmap stalls. */
    const uint64_t now_us = NowUs();
    pthread_mutex_lock(&video_snap_mu_);
    const bool do_cache = ShouldCacheVideoSnapNow(
        video_snap_valid_, video_snap_session_handle_, session_handle,
        video_snap_w_, video_snap_h_, w, h, video_snap_last_cache_us_, now_us);
    pthread_mutex_unlock(&video_snap_mu_);
    if (!do_cache) {
        return;
    }
    const size_t src_need = static_cast<size_t>(stride) *
                            (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
    const size_t tight_bytes = static_cast<size_t>(w) *
                               (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
    if (src_need == 0u || tight_bytes == 0u || tight_bytes > kMaxVideoSnapBytes) {
        return;
    }
    struct stat st{};
    if (fstat(src_fd, &st) != 0 || st.st_size <= 0 ||
        static_cast<size_t>(st.st_size) < src_need) {
        return;
    }
    void *mp = mmap(nullptr, src_need, PROT_READ, MAP_SHARED, src_fd, 0);
    if (mp == MAP_FAILED) {
        return;
    }
    const uint8_t *src = static_cast<const uint8_t *>(mp);
    pthread_mutex_lock(&video_snap_mu_);
    if (tight_bytes > video_snap_cap_) {
        uint8_t *nbuf = static_cast<uint8_t *>(realloc(video_snap_buf_, tight_bytes));
        if (!nbuf) {
            pthread_mutex_unlock(&video_snap_mu_);
            munmap(mp, src_need);
            return;
        }
        video_snap_buf_ = nbuf;
        video_snap_cap_ = tight_bytes;
    }
    const uint32_t uv_h = h >> 1;
    if (stride == w) {
        memcpy(video_snap_buf_, src, tight_bytes);
    } else {
        for (uint32_t y = 0u; y < h; ++y) {
            memcpy(video_snap_buf_ + static_cast<size_t>(y) * w,
                   src + static_cast<size_t>(y) * stride,
                   w);
        }
        const uint8_t *src_uv = src + static_cast<size_t>(stride) * h;
        uint8_t *dst_uv = video_snap_buf_ + static_cast<size_t>(w) * h;
        for (uint32_t y = 0u; y < uv_h; ++y) {
            memcpy(dst_uv + static_cast<size_t>(y) * w,
                   src_uv + static_cast<size_t>(y) * stride,
                   w);
        }
    }
    video_snap_w_ = w;
    video_snap_h_ = h;
    video_snap_session_handle_ = session_handle;
    video_snap_last_cache_us_ = now_us;
    video_snap_valid_ = true;
    pthread_mutex_unlock(&video_snap_mu_);
    munmap(mp, src_need);
}

int Os4AidlHalBackend::ExtractCachedVideoFrameToNv12(
    uint32_t expect_session_handle,
    uint32_t dst_w,
    uint32_t dst_h,
    uint32_t dst_stride,
    uint8_t *dst_buf,
    size_t dst_bytes)
{
    const uint32_t dw = dst_w & ~1u;
    const uint32_t dh = dst_h & ~1u;
    if (!dst_buf || expect_session_handle == 0u || dw < 16u || dh < 16u || dst_stride < dw) {
        return -EINVAL;
    }
    const size_t dst_need = static_cast<size_t>(dst_stride) *
                            (static_cast<size_t>(dh) + static_cast<size_t>(dh >> 1));
    if (dst_bytes < dst_need) {
        return -ENOSPC;
    }
    pthread_mutex_lock(&video_snap_mu_);
    if (!video_snap_valid_ || !video_snap_buf_ ||
        video_snap_session_handle_ != expect_session_handle ||
        video_snap_w_ < 16u || video_snap_h_ < 16u) {
        pthread_mutex_unlock(&video_snap_mu_);
        return -ENOENT;
    }
    const uint32_t sw = video_snap_w_;
    const uint32_t sh = video_snap_h_;
    const uint8_t *src = video_snap_buf_;
    const uint8_t *src_uv = src + static_cast<size_t>(sw) * sh;
    uint8_t *dst_uv = dst_buf + static_cast<size_t>(dst_stride) * dh;

    if (sw == dw && sh == dh) {
        for (uint32_t y = 0u; y < dh; ++y) {
            memcpy(dst_buf + static_cast<size_t>(y) * dst_stride,
                   src + static_cast<size_t>(y) * sw,
                   dw);
        }
        const uint32_t uv_h = dh >> 1;
        for (uint32_t y = 0u; y < uv_h; ++y) {
            memcpy(dst_uv + static_cast<size_t>(y) * dst_stride,
                   src_uv + static_cast<size_t>(y) * sw,
                   dw);
        }
    } else {
        /* Aspect-preserving center-crop + fixed-point bilinear Y & nearest/aligned NV12 UV scale */
        uint32_t roi_x = 0u, roi_y = 0u, roi_w = sw, roi_h = sh;
        const uint64_t lhs = static_cast<uint64_t>(sw) * static_cast<uint64_t>(dh);
        const uint64_t rhs = static_cast<uint64_t>(dw) * static_cast<uint64_t>(sh);
        if (lhs > rhs + static_cast<uint64_t>(dh) * 2ULL) {
            roi_w = static_cast<uint32_t>(rhs / dh) & ~1u;
            if (roi_w < 2u) roi_w = 2u;
            if (roi_w > sw) roi_w = sw;
            roi_x = ((sw - roi_w) >> 1) & ~1u;
        } else if (rhs > lhs + static_cast<uint64_t>(dw) * 2ULL) {
            roi_h = static_cast<uint32_t>(lhs / dw) & ~1u;
            if (roi_h < 2u) roi_h = 2u;
            if (roi_h > sh) roi_h = sh;
            roi_y = ((sh - roi_h) >> 1) & ~1u;
        }
        const uint32_t max_sx = sw - 1u;
        const uint32_t max_sy = sh - 1u;
        for (uint32_t y = 0u; y < dh; ++y) {
            const uint64_t sy_q8 = (static_cast<uint64_t>(roi_y) << 8) +
                                   ((static_cast<uint64_t>(y) * static_cast<uint64_t>(roi_h - 1u) << 8) /
                                    static_cast<uint64_t>(dh - 1u));
            uint32_t sy0 = static_cast<uint32_t>(sy_q8 >> 8);
            const uint32_t fy = static_cast<uint32_t>(sy_q8 & 0xFFu);
            if (sy0 > max_sy) sy0 = max_sy;
            const uint32_t sy1 = (sy0 < max_sy) ? (sy0 + 1u) : max_sy;
            const uint8_t *r0 = src + static_cast<size_t>(sy0) * sw;
            const uint8_t *r1 = src + static_cast<size_t>(sy1) * sw;
            uint8_t *dr = dst_buf + static_cast<size_t>(y) * dst_stride;
            for (uint32_t x = 0u; x < dw; ++x) {
                const uint64_t sx_q8 = (static_cast<uint64_t>(roi_x) << 8) +
                                       ((static_cast<uint64_t>(x) * static_cast<uint64_t>(roi_w - 1u) << 8) /
                                        static_cast<uint64_t>(dw - 1u));
                uint32_t sx0 = static_cast<uint32_t>(sx_q8 >> 8);
                const uint32_t fx = static_cast<uint32_t>(sx_q8 & 0xFFu);
                if (sx0 > max_sx) sx0 = max_sx;
                const uint32_t sx1 = (sx0 < max_sx) ? (sx0 + 1u) : max_sx;
                const uint32_t w00 = (256u - fx) * (256u - fy);
                const uint32_t w10 = fx * (256u - fy);
                const uint32_t w01 = (256u - fx) * fy;
                const uint32_t w11 = fx * fy;
                const uint32_t v = (w00 * r0[sx0] + w10 * r0[sx1] + w01 * r1[sx0] + w11 * r1[sx1] + 32768u) >> 16;
                dr[x] = static_cast<uint8_t>(v > 255u ? 255u : v);
            }
        }
        const uint32_t suv_h = sh >> 1;
        const uint32_t duv_h = dh >> 1;
        const uint32_t suv_pairs = sw >> 1;
        const uint32_t duv_pairs = dw >> 1;
        const uint32_t roi_uv_y = roi_y >> 1;
        const uint32_t roi_uv_h = (roi_h >> 1) ? (roi_h >> 1) : 1u;
        const uint32_t roi_uv_xp = roi_x >> 1;
        const uint32_t roi_uv_pairs = (roi_w >> 1) ? (roi_w >> 1) : 1u;
        for (uint32_t y = 0u; y < duv_h; ++y) {
            uint32_t sy = roi_uv_y + static_cast<uint32_t>(
                (static_cast<uint64_t>(y) * roi_uv_h) / duv_h);
            if (sy >= suv_h) sy = suv_h - 1u;
            const uint8_t *srow = src_uv + static_cast<size_t>(sy) * sw;
            uint8_t *drow = dst_uv + static_cast<size_t>(y) * dst_stride;
            for (uint32_t px = 0u; px < duv_pairs; ++px) {
                uint32_t sxp = roi_uv_xp + static_cast<uint32_t>(
                    (static_cast<uint64_t>(px) * roi_uv_pairs) / duv_pairs);
                if (sxp >= suv_pairs) sxp = suv_pairs - 1u;
                drow[px * 2u] = srow[sxp * 2u];
                drow[px * 2u + 1u] = srow[sxp * 2u + 1u];
            }
        }
    }
    pthread_mutex_unlock(&video_snap_mu_);
    return 0;
}

int Os4AidlHalBackend::SubmitStreamRequestAsyncCoreIo(
    int32_t stream_id,
    uint32_t frame_number,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed,
    DeferredCbBatch *deferred_target)
{
    if (out_num_processed) *out_num_processed = 0u;
    if (stream_id != DIJUN_AIDL_STREAM_PREVIEW && stream_id != DIJUN_AIDL_STREAM_VIDEO) {
        return -EINVAL;
    }

    pthread_mutex_lock(&mu_);
    const uint32_t sh = diag_.active_session_handle;
    const uint32_t ah = diag_.allocator_handle;
    const uint32_t active_op_mode = diag_.active_op_mode;
    const uint32_t active_ohos_op_mode = last_stream_cfg_.valid ? last_stream_cfg_.ohos_op_mode : 0u;
    const uint32_t active_ohos_sid = diag_.active_ohos_sensor_id;
    const bool night_sn_latched_off = night_supernight_latched_off_;
    const int32_t cfg_fps_min = last_stream_cfg_.fps_min;
    const int32_t cfg_fps_max = last_stream_cfg_.fps_max;
    const float zoom_ratio = static_cast<float>(diag_.route_zoom_x100) / 100.0f;
    uint32_t eff_w = width;
    uint32_t eff_h = height;
    uint32_t cfg_w = 0u;
    uint32_t cfg_h = 0u;
    int32_t eff_fmt = hal_format;
    int32_t hal_ovr_fmt = 0;
    uint64_t eff_usage = 0x20103ULL;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
        if (configured_streams_[i].valid && configured_streams_[i].stream_id == stream_id) {
            cfg_w = configured_streams_[i].width;
            cfg_h = configured_streams_[i].height;
            if (eff_w == 0u) eff_w = cfg_w;
            if (eff_h == 0u) eff_h = cfg_h;
            if (eff_fmt == 0) eff_fmt = configured_streams_[i].format;
            hal_ovr_fmt = configured_streams_[i].override_format;
            eff_usage = configured_streams_[i].producer_usage | configured_streams_[i].usage;
            break;
        }
    }
    if (eff_w == 0u) eff_w = 1920u;
    if (eff_h == 0u) eff_h = 1080u;
    const uint32_t alloc_w = (cfg_w >= 2u) ? cfg_w : eff_w;
    const uint32_t alloc_h = (cfg_h >= 2u) ? cfg_h : eff_h;
    if (eff_fmt == 0 || eff_fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
        eff_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    }
    const uint32_t eff_stride = stride ? stride : ((eff_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) ? (eff_w * 2u) : eff_w);
    const uint32_t eff_bytes = (eff_stride * eff_h * 3u) / 2u;
    const bool use_hbm_mode = active_camera_hbm_;
    const uint32_t cam_crop_w = active_camera_w_ ? active_camera_w_ : 4096u;
    const uint32_t cam_crop_h = active_camera_h_ ? active_camera_h_ : 3072u;

    if (preview_pipe_count_ >= DIJUN_AIDL_MAX_INFLIGHT_FRAMES || sh == 0u) {
        pthread_mutex_unlock(&mu_);
        return (sh == 0u) ? -EAGAIN : -ENOSPC;
    }
    frame_number = AllocMonotonicHalFrameNumberLocked(frame_number);

    bool has_stream_hbm_pool = false;
    size_t alloc_slot_idx = DIJUN_AIDL_MAX_HBM_POOL;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (hbm_pool_[i].in_use && hbm_pool_[i].stream_id == stream_id) {
            has_stream_hbm_pool = true;
            if (!use_hbm_mode && alloc_slot_idx >= DIJUN_AIDL_MAX_HBM_POOL &&
                hbm_pool_[i].is_alloc_slot && !hbm_pool_[i].checked_out &&
                hbm_pool_[i].has_raw_ints &&
                hbm_pool_[i].dmabuf_fd >= 0 && hbm_pool_[i].attr_fd >= 0) {
                hbm_pool_[i].checked_out = true;
                alloc_slot_idx = i;
            }
        }
    }
    pthread_mutex_unlock(&mu_);

    if (use_hbm_mode && !has_stream_hbm_pool && ah != 0u) {
        size_t new_idx = DIJUN_AIDL_MAX_HBM_POOL;
        if (AllocateGrallocSlotIo(stream_id, alloc_w, alloc_h,
                                  hal_ovr_fmt ? hal_ovr_fmt : eff_fmt,
                                  eff_usage, &new_idx) == 0 &&
            new_idx < DIJUN_AIDL_MAX_HBM_POOL) {
            has_stream_hbm_pool = true;
        }
    }
    if (!use_hbm_mode && alloc_slot_idx >= DIJUN_AIDL_MAX_HBM_POOL) {
        return -EAGAIN;
    }
    if (use_hbm_mode && !has_stream_hbm_pool) {
        return -EAGAIN;
    }

    const bool send_hbm_empty_buf = (use_hbm_mode && has_stream_hbm_pool);
    const bool used_owned_alloc_slot = (!send_hbm_empty_buf && alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL);
    int64_t buf_id = 0LL;
    struct dijun_xring_private_handle xph{};
    const struct dijun_xring_private_handle *send_ph = nullptr;

    if (send_hbm_empty_buf) {
        buf_id = 0LL;
        send_ph = nullptr;
    } else {
        pthread_mutex_lock(&mu_);
        const HbmBufferSlot &asl = hbm_pool_[alloc_slot_idx];
        buf_id = asl.buffer_id;
        if (!asl.hal_cached) {
            memset(&xph, 0, sizeof(xph));
            xph.version = DIJUN_XRING_HANDLE_VERSION;
            xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
            xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
            xph.share_fd = asl.dmabuf_fd;
            xph.attr_fd = asl.attr_fd;
            memcpy(&xph.magic, asl.raw_ints, sizeof(asl.raw_ints));
            send_ph = &xph;
        }
        pthread_mutex_unlock(&mu_);
    }

    auto release_slot = [&]() {
        if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
            pthread_mutex_lock(&mu_);
            if (hbm_pool_[alloc_slot_idx].in_use &&
                hbm_pool_[alloc_slot_idx].buffer_id == buf_id) {
                hbm_pool_[alloc_slot_idx].checked_out = false;
            }
            pthread_mutex_unlock(&mu_);
        }
    };

    uint8_t meta_blob[1536];
    const uint8_t ae_antibanding = 3u;
    const int32_t ae_comp = 0;
    const uint8_t ae_lock = 0u;
    const uint8_t ae_mode = (settings && settings->ae_mode <= 5u) ? settings->ae_mode : 1u;
    int32_t fps_range[2] = {15, 30};
    if (settings && settings->fps_min > 0 && settings->fps_max >= settings->fps_min && settings->fps_max <= 240) {
        fps_range[0] = settings->fps_min;
        fps_range[1] = settings->fps_max;
        /* b000046 R1 (P1-1): Clamp per-frame AE_TARGET_FPS_RANGE to configured session bounds
         * (e.g. [60,60] after 0x0001->0x8004@60fps downgrade while caller still passes [120,120]). */
        if (cfg_fps_min > 0 && cfg_fps_max >= cfg_fps_min) {
            if (fps_range[0] < cfg_fps_min) fps_range[0] = cfg_fps_min;
            if (fps_range[0] > cfg_fps_max) fps_range[0] = cfg_fps_max;
            if (fps_range[1] < cfg_fps_min) fps_range[1] = cfg_fps_min;
            if (fps_range[1] > cfg_fps_max) fps_range[1] = cfg_fps_max;
            if (fps_range[0] > fps_range[1]) fps_range[0] = fps_range[1];
        } else if (active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD && fps_range[1] > 60) {
            fps_range[1] = 60;
            if (fps_range[0] > 60) fps_range[0] = 60;
        }
    } else {
        ResolveSessionFpsRange(active_op_mode, cfg_fps_min, cfg_fps_max, fps_range);
    }
    const uint8_t ae_trigger = 0u;
    const uint8_t af_mode = (settings && settings->af_mode <= 4u) ? settings->af_mode : 4u;
    const uint8_t af_trigger = 0u;
    const uint8_t awb_lock = 0u;
    const uint8_t awb_mode = (settings && settings->awb_mode <= 8u) ? settings->awb_mode : 1u;
    const uint8_t intent = (stream_id == DIJUN_AIDL_STREAM_VIDEO) ? 3u : 1u;
    const uint8_t ctrl_mode = 1u;
    const uint8_t scene_mode = 0u;
    const uint8_t flash_mode = 0u;
    const int32_t crop_region[4] = {0, 0, static_cast<int32_t>(cam_crop_w), static_cast<int32_t>(cam_crop_h)};
    const uint32_t raw_req_ohos_op =
        (settings && settings->operation_mode != 0u) ? settings->operation_mode : active_ohos_op_mode;
    const uint32_t req_ohos_op =
        (night_sn_latched_off && raw_req_ohos_op == 4u) ? 1u : raw_req_ohos_op;
    const int32_t req_app_mod = ResolveXiaomiAppModule(req_ohos_op, active_op_mode);
    const float req_target_zoom = (zoom_ratio >= 0.5f) ? zoom_ratio : 1.0f;
    const uint8_t req_u8_one = 1u;
    constexpr size_t kMaxAsyncReqTags = 28u;
    uint32_t tags[kMaxAsyncReqTags] = {
        DIJUN_ANDROID_CONTROL_AE_ANTIBANDING_MODE,
        DIJUN_ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION,
        DIJUN_ANDROID_CONTROL_AE_LOCK,
        DIJUN_ANDROID_CONTROL_AE_MODE,
        DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE,
        DIJUN_ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER,
        DIJUN_ANDROID_CONTROL_AF_MODE,
        DIJUN_ANDROID_CONTROL_AF_TRIGGER,
        DIJUN_ANDROID_CONTROL_AWB_LOCK,
        DIJUN_ANDROID_CONTROL_AWB_MODE,
        DIJUN_ANDROID_CONTROL_CAPTURE_INTENT,
        DIJUN_ANDROID_CONTROL_MODE,
        DIJUN_ANDROID_CONTROL_SCENE_MODE,
        DIJUN_ANDROID_CONTROL_ZOOM_RATIO,
        DIJUN_ANDROID_FLASH_MODE,
        DIJUN_ANDROID_SCALER_CROP_REGION,
    };
    uint8_t types[kMaxAsyncReqTags] = {0u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 2u, 0u, 1u};
    uint32_t counts[kMaxAsyncReqTags] = {1u, 1u, 1u, 1u, 2u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 4u};
    const void *datas[kMaxAsyncReqTags] = {
        &ae_antibanding, &ae_comp, &ae_lock, &ae_mode, fps_range, &ae_trigger,
        &af_mode, &af_trigger, &awb_lock, &awb_mode, &intent, &ctrl_mode,
        &scene_mode, &zoom_ratio, &flash_mode, crop_region,
    };
    size_t tag_cnt = 16u;
    auto append_async_tag = [&](uint32_t tid, uint8_t ty, uint32_t cnt, const void *dptr) {
        if (tag_cnt >= kMaxAsyncReqTags || tid == 0u || !dptr || cnt == 0u) return;
        for (size_t k = 0u; k < tag_cnt; ++k) {
            if (tags[k] == tid) return;
        }
        tags[tag_cnt] = tid;
        types[tag_cnt] = ty;
        counts[tag_cnt] = cnt;
        datas[tag_cnt] = dptr;
        ++tag_cnt;
    };
    uint32_t vt_id = 0u;
    int32_t vt_type = -1;
    if (ResolveVendorTag("app_module", "xiaomi.app.module", &vt_id, &vt_type) &&
        vt_id != 0u && vt_type == 1 /* TYPE_INT32 */) {
        append_async_tag(vt_id, 1u, 1u, &req_app_mod);
    }
    const bool rear_non_front = (active_ohos_sid != 1u && active_ohos_sid != 5u);
    if (rear_non_front &&
        (active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM ||
         active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD ||
         req_ohos_op == 8u || req_ohos_op == 9u) &&
        ResolveVendorTag("sat_target_zoom", "xiaomi.sat.targetzoom", &vt_id, &vt_type) &&
        vt_id != 0u && vt_type == 2 /* TYPE_FLOAT */) {
        append_async_tag(vt_id, 2u, 1u, &req_target_zoom);
    }
    if (req_ohos_op == 8u || req_ohos_op == 9u) {
        if (ResolveVendorTag("macro_mode_enabled", "xiaomi.MacroMode.enabled", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 0) {
            append_async_tag(vt_id, 0u, 1u, &req_u8_one);
        }
        if (ResolveVendorTag("sat_disable_fallback", "xiaomi.smoothTransition.disablefallback", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 0) {
            append_async_tag(vt_id, 0u, 1u, &req_u8_one);
        }
        if (ResolveVendorTag("tele_fallback_disable", "com.xiaomi.teleFallback.isDisable", &vt_id, &vt_type) &&
            vt_id != 0u && vt_type == 0) {
            append_async_tag(vt_id, 0u, 1u, &req_u8_one);
        }
    }
    if (active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
        ResolveVendorTag("hdr_checker_enabled", "xiaomi.hdr.hdrChecker.enabled", &vt_id, &vt_type) &&
        vt_id != 0u && vt_type == 0) {
        append_async_tag(vt_id, 0u, 1u, &req_u8_one);
    }
    for (size_t i = 1u; i < tag_cnt; ++i) {
        const uint32_t kt = tags[i];
        const uint8_t  ky = types[i];
        const uint32_t kc = counts[i];
        const void *kd = datas[i];
        size_t j = i;
        while (j > 0u && tags[j - 1u] > kt) {
            tags[j] = tags[j - 1u];
            types[j] = types[j - 1u];
            counts[j] = counts[j - 1u];
            datas[j] = datas[j - 1u];
            --j;
        }
        tags[j] = kt;
        types[j] = ky;
        counts[j] = kc;
        datas[j] = kd;
    }
    const size_t meta_len = dijun_android_meta_build_simple(meta_blob, sizeof(meta_blob), tags, types, counts, datas, tag_cnt);

    struct dijun_aidl_parcel_buf req{}, rep{};
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);

    bool ok = dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR) &&
              dijun_aidl_parcel_write_i32(&req, 1) &&
              dijun_aidl_parcel_write_i32(&req, 1);
    size_t req_sp = 0u;
    ok = ok &&
         dijun_aidl_parcel_begin_parcelable(&req, &req_sp) &&
         dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(frame_number)) &&
         dijun_aidl_parcel_write_i64(&req, 0LL) &&
         dijun_aidl_parcel_write_i32(&req, 1) &&
         write_camera_metadata_parcelable(&req, meta_blob, meta_len) &&
         dijun_aidl_parcel_write_i32(&req, 1) &&
         write_stream_buffer_parcelable_xring(&req, -1, 0LL, nullptr) &&
         dijun_aidl_parcel_write_i32(&req, 0) &&
         dijun_aidl_parcel_write_i32(&req, 0) &&
         dijun_aidl_parcel_write_i32(&req, 1) &&
         dijun_aidl_parcel_write_i32(&req, 1) &&
         write_stream_buffer_parcelable_xring(&req, stream_id, buf_id, send_ph) &&
         dijun_aidl_parcel_write_i32(&req, 0) &&
         dijun_aidl_parcel_end_parcelable(&req, req_sp) &&
         dijun_aidl_parcel_write_i32(&req, 0);
    if (!ok) {
        release_slot();
        pthread_mutex_lock(&mu_);
        LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, -ENOSPC, "preview_async_marshal_failed");
        pthread_mutex_unlock(&mu_);
        return -ENOSPC;
    }

    pthread_mutex_lock(&mu_);
    int slot_idx = -1;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
        if (!inflight_frames_[i].active) {
            slot_idx = static_cast<int>(i);
            break;
        }
    }
    if (slot_idx < 0) {
        pthread_mutex_unlock(&mu_);
        release_slot();
        return -ENOSPC;
    }
    if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
        close(inflight_frames_[slot_idx].release_fence_fd);
    }
    memset(&inflight_frames_[slot_idx], 0, sizeof(inflight_frames_[slot_idx]));
    inflight_frames_[slot_idx].release_fence_fd = -1;
    inflight_frames_[slot_idx].active = true;
    inflight_frames_[slot_idx].frame_number = frame_number;
    inflight_frames_[slot_idx].stream_id = stream_id;
    inflight_frames_[slot_idx].buffer_id = buf_id;
    inflight_frames_[slot_idx].delivered_buffer_id = buf_id;
    pthread_mutex_unlock(&mu_);

    DeferredCbBatch *prev_def = active_transact_deferred_;
    if (deferred_target) active_transact_deferred_ = deferred_target;
    int rc = TransactBoundedIo(
        sh, DIJUN_AIDL_TX_SESS_PROC_REQ, kBinderFlagAcceptFds, &req, &rep,
        DIJUN_AIDL_DEFAULT_PREVIEW_PROC_REQ_TIMEOUT_MS);
    active_transact_deferred_ = prev_def;

    if (rc != 0) {
        release_slot();
        pthread_mutex_lock(&mu_);
        if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
            close(inflight_frames_[slot_idx].release_fence_fd);
            inflight_frames_[slot_idx].release_fence_fd = -1;
        }
        inflight_frames_[slot_idx].active = false;
        if (is_transport_dead_err(rc)) {
            SetTransportDeadLocked(true);
        } else if (rc == -ETIMEDOUT) {
            session_invalidated_ = true;
            if (binder_ops_.transact != &Os4AidlHalBackend::DefaultTransact) {
                SetTransportDeadLocked(true);
            }
            reconnect_not_before_us_ = NowUs() + 500000ULL;
        }
        LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, rc,
                        (rc == -ETIMEDOUT) ? "process_capture_request_timeout"
                                           : "process_capture_request_transact_failed");
        pthread_mutex_unlock(&mu_);
        return rc;
    }

    int32_t exc = 0, serr = 0, processed = 0;
    if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
        !dijun_aidl_parcel_read_i32(&rep, &processed) || processed <= 0) {
        release_slot();
        pthread_mutex_lock(&mu_);
        if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
            close(inflight_frames_[slot_idx].release_fence_fd);
            inflight_frames_[slot_idx].release_fence_fd = -1;
        }
        inflight_frames_[slot_idx].active = false;
        LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, -EIO, "process_capture_request_rejected");
        pthread_mutex_unlock(&mu_);
        return -EIO;
    }

    pthread_mutex_lock(&mu_);
    if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
        hbm_pool_[alloc_slot_idx].in_use &&
        hbm_pool_[alloc_slot_idx].buffer_id == buf_id) {
        hbm_pool_[alloc_slot_idx].hal_cached = true;
    }
    ++diag_.capture_requests_sent;
    const size_t tail = (preview_pipe_head_ + preview_pipe_count_) % DIJUN_AIDL_MAX_INFLIGHT_FRAMES;
    PreviewPipeEntry &pe = preview_pipe_[tail];
    memset(&pe, 0, sizeof(pe));
    pe.active = true;
    pe.frame_number = frame_number;
    pe.stream_id = stream_id;
    pe.req_buffer_id = buf_id;
    pe.alloc_slot_idx = alloc_slot_idx;
    pe.used_owned_alloc = used_owned_alloc_slot;
    pe.send_hbm_empty = send_hbm_empty_buf;
    pe.eff_w = eff_w;
    pe.eff_h = eff_h;
    pe.eff_stride = eff_stride;
    pe.eff_bytes = eff_bytes;
    pe.eff_fmt = eff_fmt;
    ++preview_pipe_count_;
    if (preview_pipe_count_ > diag_.preview_inflight_peak) {
        diag_.preview_inflight_peak = static_cast<uint32_t>(preview_pipe_count_);
    }
    pthread_mutex_unlock(&mu_);
    if (out_num_processed) *out_num_processed = static_cast<uint32_t>(processed);
    return 0;
}

int Os4AidlHalBackend::SubmitPreviewRequestAsyncCoreIo(
    uint32_t frame_number,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed,
    DeferredCbBatch *deferred_target)
{
    return SubmitStreamRequestAsyncCoreIo(
        DIJUN_AIDL_STREAM_PREVIEW, frame_number, width, height, stride, hal_format,
        settings, out_num_processed, deferred_target);
}

int Os4AidlHalBackend::SubmitPreviewRequestAsync(
    uint32_t frame_number,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = SubmitPreviewRequestAsyncCoreIo(
        frame_number, width, height, stride, hal_format, settings, out_num_processed, &deferred);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::DequeueCompletedFrame(
    int dmabuf_fd,
    uint32_t wait_timeout_ms,
    uint32_t *out_frame_number,
    uint32_t copy_w,
    uint32_t copy_h,
    uint32_t copy_stride,
    uint32_t copy_bytes)
{
    if (out_frame_number) *out_frame_number = 0u;
    if (dmabuf_fd < 0) return -EINVAL;

    PreviewPipeEntry pe{};
    uint32_t default_wait_ms = DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS;
    pthread_mutex_lock(&mu_);
    if (preview_pipe_count_ == 0u || !preview_pipe_[preview_pipe_head_].active) {
        pthread_mutex_unlock(&mu_);
        return -EAGAIN;
    }
    pe = preview_pipe_[preview_pipe_head_];
    if (cfg_.frame_wait_timeout_ms > 0u) default_wait_ms = cfg_.frame_wait_timeout_ms;
    pthread_mutex_unlock(&mu_);

    const uint32_t dst_w = (copy_w > 0u && copy_h > 0u && copy_stride > 0u && copy_bytes > 0u) ? copy_w : pe.eff_w;
    const uint32_t dst_h = (copy_w > 0u && copy_h > 0u && copy_stride > 0u && copy_bytes > 0u) ? copy_h : pe.eff_h;
    const uint32_t dst_stride = (copy_w > 0u && copy_h > 0u && copy_stride > 0u && copy_bytes > 0u) ? copy_stride : pe.eff_stride;
    const uint32_t dst_bytes = (copy_w > 0u && copy_h > 0u && copy_stride > 0u && copy_bytes > 0u) ? copy_bytes : pe.eff_bytes;

    int64_t delivered_buf_id = 0LL;
    int release_fence_fd = -1;
    int wrc = WaitForFrameCompletion(
        pe.frame_number, pe.stream_id, wait_timeout_ms ? wait_timeout_ms : default_wait_ms,
        &delivered_buf_id, &release_fence_fd);

    if (wrc == 0 && release_fence_fd >= 0) {
        int frc = wait_release_fence_fd(release_fence_fd, 500u);
        close(release_fence_fd);
        release_fence_fd = -1;
        if (frc != 0) wrc = frc;
    } else if (release_fence_fd >= 0) {
        close(release_fence_fd);
        release_fence_fd = -1;
    }

    if (wrc == 0) {
        const int64_t target_bid = (delivered_buf_id != 0LL) ? delivered_buf_id : pe.req_buffer_id;
        const bool require_pool = pe.used_owned_alloc || pe.send_hbm_empty ||
                                  (delivered_buf_id != 0LL && delivered_buf_id != pe.req_buffer_id);
        if (require_pool) {
            int copy_rc = CopyDeliveredSlotToCallerFd(
                target_bid, dmabuf_fd,
                dst_w, dst_h, dst_stride, dst_bytes, pe.eff_fmt,
                (pe.used_owned_alloc || pe.send_hbm_empty));
            if (copy_rc != 0) wrc = copy_rc;
        }
    }

    uint32_t snap_op_mode = 0u;
    uint32_t snap_sh = 0u;
    pthread_mutex_lock(&mu_);
    if (wrc == 0) {
        ++diag_.frames_delivered_ok;
        snap_op_mode = diag_.active_op_mode;
        snap_sh = diag_.active_session_handle;
        if (out_frame_number) *out_frame_number = pe.frame_number;
    }
    if (delivered_buf_id != 0LL && delivered_buf_id != pe.req_buffer_id) {
        for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
            if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == delivered_buf_id) {
                hbm_pool_[pi].checked_out = false;
                break;
            }
        }
    }
    if (pe.alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
        hbm_pool_[pe.alloc_slot_idx].in_use &&
        hbm_pool_[pe.alloc_slot_idx].buffer_id == pe.req_buffer_id) {
        hbm_pool_[pe.alloc_slot_idx].checked_out = false;
    }
    /* Reap any companion auto-release preview slot attached to this frame (e.g. HFR req[0]).
     * b000046 R1 (P0): When wrc == 0 && !buffer_delivered (split callback where VIDEO arrived
     * before PREVIEW), NEVER clear active or checked_out here! Leaving the slot active lets
     * HandleCallbackInternal release the HBM/direct buffer strictly upon PREVIEW delivery,
     * preventing HBM MAX_BUFFER_EXCEEDED on batch 7 and non-HBM DMA reuse races. */
    for (size_t k = 0u; k < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++k) {
        if (inflight_frames_[k].active &&
            inflight_frames_[k].auto_release_pool_slot &&
            inflight_frames_[k].frame_number == pe.frame_number) {
            if (wrc == 0 && !inflight_frames_[k].buffer_delivered) {
                continue;
            }
            const int64_t cbid = inflight_frames_[k].delivered_buffer_id
                                     ? inflight_frames_[k].delivered_buffer_id
                                     : inflight_frames_[k].buffer_id;
            if (cbid != 0LL) {
                for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                    if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == cbid) {
                        hbm_pool_[pi].checked_out = false;
                        break;
                    }
                }
            }
            if (inflight_frames_[k].release_fence_fd >= 0) {
                close(inflight_frames_[k].release_fence_fd);
                inflight_frames_[k].release_fence_fd = -1;
            }
            inflight_frames_[k].active = false;
        }
    }
    /* Pop head ONLY if it still matches this frame (guards concurrent ClearPreviewPipelineLocked) */
    if (preview_pipe_count_ > 0u &&
        preview_pipe_[preview_pipe_head_].active &&
        preview_pipe_[preview_pipe_head_].frame_number == pe.frame_number &&
        preview_pipe_[preview_pipe_head_].stream_id == pe.stream_id) {
        preview_pipe_[preview_pipe_head_].active = false;
        preview_pipe_head_ = (preview_pipe_head_ + 1u) % DIJUN_AIDL_MAX_INFLIGHT_FRAMES;
        --preview_pipe_count_;
    }
    pthread_mutex_unlock(&mu_);
    if (wrc == 0 && pe.stream_id == DIJUN_AIDL_STREAM_VIDEO &&
        (snap_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD ||
         snap_op_mode == DIJUN_OS4_OPMODE_HFR_SLOWMO) &&
        pe.eff_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888) {
        CacheLatestVideoFrame(dmabuf_fd, dst_w, dst_h, dst_stride, pe.eff_fmt, snap_sh);
    }
    return wrc;
}

void Os4AidlHalBackend::DrainPreviewPipelineCoreIo(uint32_t max_wait_ms, bool allow_wait)
{
    const uint64_t deadline_us = NowUs() + static_cast<uint64_t>(max_wait_ms) * 1000ULL;
    for (;;) {
        PreviewPipeEntry pe{};
        pthread_mutex_lock(&mu_);
        if (preview_pipe_count_ == 0u || !preview_pipe_[preview_pipe_head_].active) {
            ClearPreviewPipelineLocked();
            pthread_mutex_unlock(&mu_);
            return;
        }
        pe = preview_pipe_[preview_pipe_head_];
        preview_pipe_[preview_pipe_head_].active = false;
        preview_pipe_head_ = (preview_pipe_head_ + 1u) % DIJUN_AIDL_MAX_INFLIGHT_FRAMES;
        --preview_pipe_count_;
        const bool dead = transport_dead_ || session_invalidated_;
        pthread_mutex_unlock(&mu_);

        int64_t delivered_buf_id = 0LL;
        int release_fence_fd = -1;
        if (allow_wait && !dead) {
            const uint64_t now = NowUs();
            if (now < deadline_us) {
                uint32_t rem_ms = static_cast<uint32_t>((deadline_us - now + 999ULL) / 1000ULL);
                if (rem_ms > 120u) rem_ms = 120u;
                (void)WaitForFrameCompletion(
                    pe.frame_number, pe.stream_id, rem_ms, &delivered_buf_id, &release_fence_fd,
                    /*record_timeout_as_fault=*/false);
                if (release_fence_fd >= 0) {
                    close(release_fence_fd);
                    release_fence_fd = -1;
                }
            }
        }
        pthread_mutex_lock(&mu_);
        for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
            if (inflight_frames_[i].active &&
                inflight_frames_[i].frame_number == pe.frame_number &&
                (inflight_frames_[i].stream_id == pe.stream_id ||
                 inflight_frames_[i].auto_release_pool_slot)) {
                /* b000046 R1 (P1-2): Synchronously reap same-frame companion preview slot */
                if (inflight_frames_[i].auto_release_pool_slot) {
                    const int64_t cbid = inflight_frames_[i].delivered_buffer_id
                                             ? inflight_frames_[i].delivered_buffer_id
                                             : inflight_frames_[i].buffer_id;
                    if (cbid != 0LL) {
                        for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                            if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == cbid) {
                                hbm_pool_[pi].checked_out = false;
                                break;
                            }
                        }
                    }
                }
                if (inflight_frames_[i].release_fence_fd >= 0) {
                    close(inflight_frames_[i].release_fence_fd);
                    inflight_frames_[i].release_fence_fd = -1;
                }
                inflight_frames_[i].active = false;
            }
        }
        if (delivered_buf_id != 0LL) {
            for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == delivered_buf_id) {
                    hbm_pool_[pi].checked_out = false;
                    break;
                }
            }
        }
        if (pe.alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
            hbm_pool_[pe.alloc_slot_idx].in_use &&
            hbm_pool_[pe.alloc_slot_idx].buffer_id == pe.req_buffer_id) {
            hbm_pool_[pe.alloc_slot_idx].checked_out = false;
        }
        pthread_mutex_unlock(&mu_);
    }
}

int Os4AidlHalBackend::DrainPreviewPipeline(uint32_t max_wait_ms)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    DrainPreviewPipelineCoreIo(max_wait_ms, true);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return 0;
}

int Os4AidlHalBackend::FlushActiveSessionForRecoveryCoreIo(uint32_t timeout_ms)
{
    pthread_mutex_lock(&mu_);
    const uint32_t sh = diag_.active_session_handle;
    const bool dead = transport_dead_;
    const bool bopen = binder_open_;
    const uint32_t cfg_to = cfg_.transact_timeout_ms;
    const uint64_t flush_dl_us = active_transact_deadline_us_;
    pthread_mutex_unlock(&mu_);

    if (sh == 0u || dead || !bopen || !tx_buf_ || !rx_buf_ || !binder_ops_.transact) {
        return -EPIPE;
    }

    uint32_t eff_to =
        (cfg_to > 0u && cfg_to < timeout_ms)
            ? cfg_to
            : (timeout_ms ? timeout_ms : DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS);
    if (flush_dl_us > 0ULL) {
        const uint32_t dl_rem = remaining_deadline_ms(NowUs(), flush_dl_us);
        if (dl_rem == 0u) {
            return -ETIMEDOUT;
        }
        if (dl_rem < eff_to) {
            eff_to = dl_rem;
        }
    }

    struct dijun_aidl_parcel_buf req{}, rep{};
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    int frc = -ENOSPC;
    if (dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR)) {
        ScopedTransactTimeoutOverride flush_to(&mu_, &active_transact_timeout_override_ms_, eff_to);
        frc = binder_ops_.transact(sh, DIJUN_AIDL_TX_SESS_FLUSH, 0u, &req, &rep, binder_ctx_);
    }

    int32_t exc = 0, serr = 0;
    if (frc == 0 && (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0)) {
        frc = -EIO;
    }

    pthread_mutex_lock(&mu_);
    ++diag_.night_still_flush_count;
    ClearPreviewPipelineLocked();
    ClearInflightFramesLocked();
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (hbm_pool_[i].in_use) {
            hbm_pool_[i].checked_out = false;
        }
    }
    if (is_transport_dead_err(frc)) {
        SetTransportDeadLocked(true);
    } else if (frc == 0) {
        session_invalidated_ = false;
        reconnect_not_before_us_ = 0ULL;
    }
    pthread_cond_broadcast(&frame_cv_);
    pthread_mutex_unlock(&mu_);
    return frc;
}

int Os4AidlHalBackend::SubmitCaptureRequestEx(
    uint32_t frame_number,
    int32_t stream_id,
    int dmabuf_fd,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    const struct dijun_cam_settings *settings,
    uint32_t wait_timeout_ms,
    uint32_t *out_num_processed,
    size_t *out_blob_jpeg_len,
    bool allow_async_pipe,
    bool emit_explicit_supernight_off,
    uint64_t abs_deadline_us)
{
    if (out_num_processed) *out_num_processed = 0u;
    if (out_blob_jpeg_len) *out_blob_jpeg_len = 0u;
    if (dmabuf_fd < 0 || stream_id <= 0) return -EINVAL;
    const uint64_t req_entry_us = NowUs();

    /* b000037 Track A: Fast-fail <=100ms (actual <1ms) on already-dead transport/provider!
     * Never block hot-path callers for 3001ms+ in synchronous lease/reconnect loops when
     * transport_dead_ is already latched; fresh recovery happens on EnsureReady/ConfigureStreams. */
    if (__atomic_load_n(&transport_dead_atomic_, __ATOMIC_ACQUIRE) != 0) {
        pthread_mutex_lock(&mu_);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    pthread_mutex_lock(&mu_);
    const bool already_dead_on_entry = transport_dead_ || IsLeasePeerBrokenLocked();
    if (already_dead_on_entry) {
        SetTransportDeadLocked(true);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    pthread_mutex_unlock(&mu_);

    /* Safely drain any queued N-in-flight frames when switching target stream or entering still/RAW16 */
    {
        pthread_mutex_lock(&mu_);
        const bool need_drain_other =
            (preview_pipe_count_ > 0u) &&
            ((stream_id != DIJUN_AIDL_STREAM_PREVIEW && stream_id != DIJUN_AIDL_STREAM_VIDEO) ||
             (preview_pipe_[preview_pipe_head_].active &&
              preview_pipe_[preview_pipe_head_].stream_id != stream_id));
        pthread_mutex_unlock(&mu_);
        if (need_drain_other) {
            if (abs_deadline_us > 0ULL) {
                const uint32_t rem = remaining_deadline_ms(NowUs(), abs_deadline_us);
                if (rem == 0u) return -ETIMEDOUT;
                (void)DrainPreviewPipeline((rem < 250u) ? rem : 250u);
            } else {
                (void)DrainPreviewPipeline(250u);
            }
        }
    }

    bool attempted_reconnect = false;
    for (int attempt = 0; attempt < 2; ++attempt) {
        DeferredCbBatch deferred;
        ScopedPthreadMutex io_lk(&io_mu_);
        active_transact_deferred_ = &deferred;
        ScopedTransactDeadline outer_req_dl(&mu_, &active_transact_deadline_us_, abs_deadline_us);
        auto unlock_io_and_dispatch = [&]() {
            outer_req_dl.Reset();
            active_transact_deferred_ = nullptr;
            io_lk.Unlock();
            DispatchDeferredCallbacks(&deferred);
        };

        pthread_mutex_lock(&mu_);
        const bool broken = IsTransportBrokenLocked() || diag_.active_session_handle == 0u;
        const bool in_cooldown = (session_invalidated_ && reconnect_not_before_us_ > 0ULL &&
                                  NowUs() < reconnect_not_before_us_);
        pthread_mutex_unlock(&mu_);

        if (broken) {
            if (in_cooldown) {
                /* Do NOT crash-reconnect 9ms after a processCaptureRequest timeout! */
                unlock_io_and_dispatch();
                return -ETIMEDOUT;
            }
            if (!attempted_reconnect) {
                attempted_reconnect = true;
                uint32_t rec_budget = 0u;
                if (abs_deadline_us > 0ULL) {
                    rec_budget = remaining_deadline_ms(NowUs(), abs_deadline_us);
                    if (rec_budget == 0u) {
                        unlock_io_and_dispatch();
                        return -ETIMEDOUT;
                    }
                }
                if (ReconnectCoreIo(/*restore_streams=*/true, rec_budget) != 0) {
                    unlock_io_and_dispatch();
                    return (abs_deadline_us > 0ULL && remaining_deadline_ms(NowUs(), abs_deadline_us) == 0u)
                               ? -ETIMEDOUT
                               : -EPIPE;
                }
            } else {
                unlock_io_and_dispatch();
                return -EPIPE;
            }
        }

        /* b000046 P0-NEW-2: Atomically drain queued preview frames UNDER io_mu_ before
         * issuing STILL/RAW16 capture (closes TOCTOU gap between outer DrainPreviewPipeline
         * and io_mu_ acquisition when preview threads race with 50MP shutter). */
        {
            pthread_mutex_lock(&mu_);
            const bool need_drain_under_io =
                (preview_pipe_count_ > 0u) &&
                ((stream_id != DIJUN_AIDL_STREAM_PREVIEW && stream_id != DIJUN_AIDL_STREAM_VIDEO) ||
                 (preview_pipe_[preview_pipe_head_].active &&
                  preview_pipe_[preview_pipe_head_].stream_id != stream_id));
            pthread_mutex_unlock(&mu_);
            if (need_drain_under_io) {
                if (abs_deadline_us > 0ULL) {
                    const uint32_t rem = remaining_deadline_ms(NowUs(), abs_deadline_us);
                    if (rem == 0u) {
                        DrainPreviewPipelineCoreIo(0u, false);
                        unlock_io_and_dispatch();
                        return -ETIMEDOUT;
                    }
                    DrainPreviewPipelineCoreIo((rem < 250u) ? rem : 250u, true);
                } else {
                    DrainPreviewPipelineCoreIo(250u, true);
                }
            }
        }

        /* P1-3a + b000039 Track B1: N-in-flight (3..4) pipelined preview AND active 0x8004 video
         * (streamId:2) over pre-allocated HBM/gralloc slots (breaks 7.6..9.8 fps serial ceiling). */
        if (allow_async_pipe &&
            (stream_id == DIJUN_AIDL_STREAM_PREVIEW || stream_id == DIJUN_AIDL_STREAM_VIDEO)) {
            pthread_mutex_lock(&mu_);
            const uint32_t pipe_target = ComputePreviewPipelineTargetLocked(stream_id);
            diag_.preview_pipeline_depth = pipe_target;
            uint32_t eff_w = width;
            uint32_t eff_h = height;
            int32_t eff_fmt = hal_format;
            for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
                if (configured_streams_[i].valid && configured_streams_[i].stream_id == stream_id) {
                    if (eff_w == 0u) eff_w = configured_streams_[i].width;
                    if (eff_h == 0u) eff_h = configured_streams_[i].height;
                    if (eff_fmt == 0) eff_fmt = configured_streams_[i].format;
                    break;
                }
            }
            if (eff_w == 0u) eff_w = 1920u;
            if (eff_h == 0u) eff_h = 1080u;
            if (eff_fmt == 0 || eff_fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
                eff_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
            }
            const uint32_t eff_stride = stride ? stride : ((eff_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) ? (eff_w * 2u) : eff_w);
            const uint32_t eff_bytes = (eff_stride * eff_h * 3u) / 2u;
            /* Caller copy-back dimension or sequence changes NEVER invalidate an in-flight
             * preview/video HAL stream: DequeueCompletedFrame copies into caller dims cleanly,
             * avoiding spurious DrainPreviewPipelineCoreIo timeouts and duplicate frameNumbers. */
            const bool need_drain_mismatch =
                (preview_pipe_count_ > 0u &&
                 (!preview_pipe_[preview_pipe_head_].active ||
                  preview_pipe_[preview_pipe_head_].stream_id != stream_id ||
                  preview_pipe_[preview_pipe_head_].eff_fmt != eff_fmt));
            pthread_mutex_unlock(&mu_);

            if (pipe_target >= 2u) {
                if (need_drain_mismatch) {
                    DrainPreviewPipelineCoreIo(100u, true);
                }
                pthread_mutex_lock(&mu_);
                if (preview_pipe_count_ == 0u) {
                    preview_pipe_next_fn_ =
                        (frame_number >= session_next_hal_fn_) ? frame_number : session_next_hal_fn_;
                    if (preview_pipe_next_fn_ == 0u) preview_pipe_next_fn_ = 1u;
                }
                pthread_mutex_unlock(&mu_);

                int first_submit_rc = 0;
                uint32_t first_proc = 0u;
                for (;;) {
                    pthread_mutex_lock(&mu_);
                    const size_t cur_cnt = preview_pipe_count_;
                    const uint32_t next_fn =
                        (preview_pipe_next_fn_ >= session_next_hal_fn_) ? preview_pipe_next_fn_ : session_next_hal_fn_;
                    const bool hbm_on = active_camera_hbm_;
                    size_t pool_total = 0u, pool_free = 0u;
                    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
                        if (hbm_pool_[i].in_use && hbm_pool_[i].stream_id == stream_id) {
                            ++pool_total;
                            if (!hbm_pool_[i].checked_out) ++pool_free;
                        }
                    }
                    pthread_mutex_unlock(&mu_);

                    if (cur_cnt >= pipe_target) break;
                    if (cur_cnt >= 1u) {
                        /* Keep >= 1 spare HBM/alloc slot so HAL never hits MAX_BUFFER_EXCEEDED */
                        if (!hbm_on && pool_free == 0u) break;
                        if (hbm_on && cur_cnt + 1u >= pool_total) break;
                    }
                    uint32_t np = 0u;
                    int src = SubmitStreamRequestAsyncCoreIo(
                        stream_id, next_fn, width, height, stride, hal_format, settings, &np, &deferred);
                    if (src != 0) {
                        if (cur_cnt == 0u) {
                            first_submit_rc = src;
                        }
                        break;
                    }
                    if (cur_cnt == 0u) first_proc = np;
                    pthread_mutex_lock(&mu_);
                    preview_pipe_next_fn_ = session_next_hal_fn_;
                    pthread_mutex_unlock(&mu_);
                }

                unlock_io_and_dispatch();

                if (first_submit_rc != 0) {
                    if (is_transport_dead_err(first_submit_rc) && first_submit_rc != -ETIMEDOUT && attempt == 0) {
                        pthread_mutex_lock(&mu_);
                        if (diag_.active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                            super_hd_0x9004_runtime_latched_off_ = true;
                            ++diag_.super_hd_runtime_fallback_normal_count;
                        }
                        pthread_mutex_unlock(&mu_);
                        continue;
                    }
                    return first_submit_rc;
                }
                if (out_num_processed) *out_num_processed = first_proc ? first_proc : 1u;

                int drc = DequeueCompletedFrame(
                    dmabuf_fd, wait_timeout_ms, nullptr, eff_w, eff_h, eff_stride, eff_bytes);
                {
                    pthread_mutex_lock(&mu_);
                    const bool trigger_hfr_fb = RecordHfrFrameOutcomeLocked(diag_.active_op_mode, drc);
                    pthread_mutex_unlock(&mu_);
                    if (trigger_hfr_fb && TriggerHfrRuntimeFallbackTo60Fps() == 0) {
                        return SubmitCaptureRequestEx(
                            frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
                            settings, wait_timeout_ms, out_num_processed, out_blob_jpeg_len, allow_async_pipe);
                    }
                }
                if (is_transport_dead_err(drc) && attempt == 0) {
                    pthread_mutex_lock(&mu_);
                    if (diag_.active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                        super_hd_0x9004_runtime_latched_off_ = true;
                        ++diag_.super_hd_runtime_fallback_normal_count;
                    }
                    SetTransportDeadLocked(true);
                    pthread_mutex_unlock(&mu_);
                    (void)DrainPreviewPipeline(0u);
                    continue;
                }
                return drc;
            }
        }

        pthread_mutex_lock(&mu_);
        const uint32_t sh = diag_.active_session_handle;
        const uint32_t ah = diag_.allocator_handle;
        const uint32_t active_op_mode = diag_.active_op_mode;
        const uint32_t active_ohos_op_mode = last_stream_cfg_.valid ? last_stream_cfg_.ohos_op_mode : 0u;
        const uint32_t active_ohos_sid = diag_.active_ohos_sensor_id;
        const int32_t cfg_fps_min = last_stream_cfg_.fps_min;
        const int32_t cfg_fps_max = last_stream_cfg_.fps_max;
        const float zoom_ratio = static_cast<float>(diag_.route_zoom_x100) / 100.0f;
        uint32_t eff_w = width;
        uint32_t eff_h = height;
        int32_t eff_fmt = hal_format;
        int32_t hal_ovr_fmt = 0;
        int32_t cfg_buf_size = 0;
        uint64_t eff_usage = 0x20103ULL;
        bool has_preview_stream = false;
        uint32_t prev_cfg_w = 1920u;
        uint32_t prev_cfg_h = 1080u;
        int32_t prev_cfg_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
        int32_t prev_cfg_ovr_fmt = 0;
        uint64_t prev_cfg_usage = 0x20103ULL;
        for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
            if (!configured_streams_[i].valid) continue;
            if (configured_streams_[i].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
                has_preview_stream = true;
                if (configured_streams_[i].width > 0u) prev_cfg_w = configured_streams_[i].width;
                if (configured_streams_[i].height > 0u) prev_cfg_h = configured_streams_[i].height;
                if (configured_streams_[i].format != 0) prev_cfg_fmt = configured_streams_[i].format;
                prev_cfg_ovr_fmt = configured_streams_[i].override_format;
                prev_cfg_usage = configured_streams_[i].producer_usage | configured_streams_[i].usage;
            }
            if (configured_streams_[i].stream_id == stream_id) {
                if (eff_w == 0u) eff_w = configured_streams_[i].width;
                if (eff_h == 0u) eff_h = configured_streams_[i].height;
                if (eff_fmt == 0 || configured_streams_[i].format == DIJUN_HAL_PIXEL_FMT_BLOB) {
                    eff_fmt = configured_streams_[i].format;
                }
                hal_ovr_fmt = configured_streams_[i].override_format;
                cfg_buf_size = configured_streams_[i].buffer_size;
                eff_usage = configured_streams_[i].producer_usage | configured_streams_[i].usage;
            }
        }
        if (eff_w == 0u) eff_w = 1920u;
        if (eff_h == 0u) eff_h = 1080u;
        if (eff_fmt == 0 || eff_fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
            eff_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
        }
        const bool is_blob_req = (eff_fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
        const uint32_t blob_bytes =
            (cfg_buf_size >= 4 * 1024 * 1024)
                ? static_cast<uint32_t>(cfg_buf_size)
                : (active_camera_max_jpeg_size_ >= 4u * 1024u * 1024u
                       ? active_camera_max_jpeg_size_
                       : DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES);
        const uint32_t eff_stride = is_blob_req
                                        ? blob_bytes
                                        : (stride ? stride : ((eff_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 || eff_fmt == DIJUN_HAL_PIXEL_FMT_RAW16) ? (eff_w * 2u) : eff_w));
        const uint32_t eff_bytes = is_blob_req
                                       ? blob_bytes
                                       : ((eff_fmt == DIJUN_HAL_PIXEL_FMT_RAW16)
                                              ? (eff_stride * eff_h)
                                              : ((eff_stride * eff_h * 3u) / 2u));
        const uint32_t default_wait_ms = cfg_.frame_wait_timeout_ms ? cfg_.frame_wait_timeout_ms : DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS;
        const bool is_still_stream = (stream_id == DIJUN_AIDL_STREAM_STILL || stream_id == DIJUN_AIDL_STREAM_RAW16);
        const bool is_night_settings = (settings && (settings->operation_mode == 4u || settings->operation_mode == 7u));
        const bool is_night_vtag_req = (settings && settings->operation_mode == 4u);
        const uint32_t still_min_ms = is_night_settings ? DIJUN_AIDL_DEFAULT_NIGHT_STILL_TIMEOUT_MS
                                                        : DIJUN_AIDL_DEFAULT_STILL_TIMEOUT_MS;
        uint32_t eff_wait_ms = wait_timeout_ms ? wait_timeout_ms : (is_still_stream ? still_min_ms : default_wait_ms);
        if (is_still_stream && wait_timeout_ms == 0u && eff_wait_ms < still_min_ms) {
            eff_wait_ms = still_min_ms;
        }
        const uint32_t cfg_tx_to_snap = cfg_.transact_timeout_ms;
        const bool night_sn_latched_off = night_supernight_latched_off_;
        const uint64_t stage_dl_us = req_entry_us + static_cast<uint64_t>(eff_wait_ms) * 1000ULL;
        const uint64_t req_deadline_us =
            (abs_deadline_us > 0ULL && abs_deadline_us < stage_dl_us) ? abs_deadline_us : stage_dl_us;
        const bool enforce_req_deadline = (is_still_stream || abs_deadline_us > 0ULL);
        const bool use_hbm_mode = active_camera_hbm_;
        const uint32_t cam_crop_w = active_camera_w_ ? active_camera_w_ : 4096u;
        const uint32_t cam_crop_h = active_camera_h_ ? active_camera_h_ : 3072u;

        const bool attach_companion_preview =
            ShouldAttachCompanionPreviewForStill(active_op_mode, stream_id, is_blob_req, has_preview_stream);
        bool has_stream_hbm_pool = false;
        size_t alloc_slot_idx = DIJUN_AIDL_MAX_HBM_POOL;
        bool has_prev_hbm_pool = false;
        size_t prev_alloc_slot_idx = DIJUN_AIDL_MAX_HBM_POOL;
        for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
            if (!hbm_pool_[i].in_use) continue;
            if (hbm_pool_[i].stream_id == stream_id) {
                has_stream_hbm_pool = true;
                if (!use_hbm_mode && alloc_slot_idx >= DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[i].is_alloc_slot && !hbm_pool_[i].checked_out &&
                    hbm_pool_[i].has_raw_ints &&
                    hbm_pool_[i].dmabuf_fd >= 0 && hbm_pool_[i].attr_fd >= 0) {
                    hbm_pool_[i].checked_out = true;
                    alloc_slot_idx = i;
                }
            } else if (attach_companion_preview && hbm_pool_[i].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
                has_prev_hbm_pool = true;
                if (!use_hbm_mode && prev_alloc_slot_idx >= DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[i].is_alloc_slot && !hbm_pool_[i].checked_out &&
                    hbm_pool_[i].has_raw_ints &&
                    hbm_pool_[i].dmabuf_fd >= 0 && hbm_pool_[i].attr_fd >= 0) {
                    hbm_pool_[i].checked_out = true;
                    prev_alloc_slot_idx = i;
                }
            }
        }
        pthread_mutex_unlock(&mu_);

        if (sh == 0u) {
            if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL || prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                pthread_mutex_lock(&mu_);
                if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                    hbm_pool_[alloc_slot_idx].checked_out = false;
                }
                if (prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                    hbm_pool_[prev_alloc_slot_idx].checked_out = false;
                }
                pthread_mutex_unlock(&mu_);
            }
            unlock_io_and_dispatch();
            return -EAGAIN;
        }

        /* Tighten active_transact_deadline_us_ under io_mu_ BEFORE lazy gralloc allocation
         * so AllocateGrallocSlotIo() and PROC_REQ share the single monotonic req_deadline_us. */
        ScopedTransactDeadline stage_req_dl(
            &mu_, &active_transact_deadline_us_, enforce_req_deadline ? req_deadline_us : 0ULL);
        auto unlock_stage_io_and_dispatch = [&]() {
            stage_req_dl.Reset();
            unlock_io_and_dispatch();
        };

        /* Lazy-allocate a genuine gralloc slot if IAllocator is online and pool has none yet for this stream */
        const uint32_t lazy_alloc_w = is_blob_req ? blob_bytes : eff_w;
        const uint32_t lazy_alloc_h = is_blob_req ? 1u : eff_h;
        const int32_t lazy_alloc_fmt = is_blob_req ? DIJUN_HAL_PIXEL_FMT_BLOB : (hal_ovr_fmt ? hal_ovr_fmt : eff_fmt);
        int lazy_alloc_rc = 0;
        if (use_hbm_mode && !has_stream_hbm_pool && ah != 0u) {
            size_t new_idx = DIJUN_AIDL_MAX_HBM_POOL;
            lazy_alloc_rc = AllocateGrallocSlotIo(stream_id, lazy_alloc_w, lazy_alloc_h,
                                                  lazy_alloc_fmt, eff_usage, &new_idx);
            if (lazy_alloc_rc == 0 && new_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                has_stream_hbm_pool = true;
            }
        } else if (!use_hbm_mode && alloc_slot_idx >= DIJUN_AIDL_MAX_HBM_POOL && ah != 0u) {
            size_t new_idx = DIJUN_AIDL_MAX_HBM_POOL;
            lazy_alloc_rc = AllocateGrallocSlotIo(stream_id, lazy_alloc_w, lazy_alloc_h,
                                                  lazy_alloc_fmt, eff_usage, &new_idx);
            if (lazy_alloc_rc == 0 && new_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                pthread_mutex_lock(&mu_);
                if (hbm_pool_[new_idx].in_use && !hbm_pool_[new_idx].checked_out) {
                    hbm_pool_[new_idx].checked_out = true;
                    alloc_slot_idx = new_idx;
                }
                pthread_mutex_unlock(&mu_);
            }
        }
        if (enforce_req_deadline && lazy_alloc_rc == -ETIMEDOUT) {
            if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL || prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                pthread_mutex_lock(&mu_);
                if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[alloc_slot_idx].checked_out = false;
                if (prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[prev_alloc_slot_idx].checked_out = false;
                pthread_mutex_unlock(&mu_);
            }
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, -ETIMEDOUT, "capture_alloc_deadline_exceeded");
            pthread_mutex_unlock(&mu_);
            unlock_stage_io_and_dispatch();
            return -ETIMEDOUT;
        }

        /* Binary-verified stock MIVI HBM contract (libmicamera_hal_core.so::MiHal3BufferMgr::processCaptureRequest
         * @ 0x2ba6a0 & libmicamera_aidl_device.so::convertStreamBuffer @ 0x407f4): when camera advertises
         * ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION == 0, CaptureRequest.outputBuffers[] carries
         * bufferId = 0 + empty NativeHandle so HAL pulls buffers via requestStreamBuffers without wasting slots. */
        const bool send_hbm_empty_buf = (use_hbm_mode && has_stream_hbm_pool);
        const bool used_owned_alloc_slot = (!send_hbm_empty_buf && alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL);
        int64_t buf_id = 0LL;
        struct dijun_xring_private_handle xph{};
        const struct dijun_xring_private_handle *send_ph = nullptr;
        ScopedAidlFd attr_guard(-1);

        if (send_hbm_empty_buf) {
            buf_id = 0LL;
            send_ph = nullptr;
        } else if (used_owned_alloc_slot) {
            pthread_mutex_lock(&mu_);
            const HbmBufferSlot &asl = hbm_pool_[alloc_slot_idx];
            buf_id = asl.buffer_id;
            const bool already_cached = asl.hal_cached;
            if (!already_cached) {
                memset(&xph, 0, sizeof(xph));
                xph.version = DIJUN_XRING_HANDLE_VERSION;
                xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                xph.share_fd = asl.dmabuf_fd;
                xph.attr_fd = asl.attr_fd;
                memcpy(&xph.magic, asl.raw_ints, sizeof(asl.raw_ints));
                send_ph = &xph;
            } else {
                /* Binary-verified stock libmicamera_aidl_utils.so::BufferHandleCache::importBuffer
                 * (@ 0x241d4): once bufferId is cached in HAL, subsequent reuse MUST send an empty
                 * NativeHandle (nullptr) or importBuffer rejects the frame with "has a cached buffer handle"! */
                send_ph = nullptr;
            }
            pthread_mutex_unlock(&mu_);
        } else {
            /* Fallback path (when IAllocator service is unavailable, e.g. legacy mock tests) */
            pthread_mutex_lock(&mu_);
            buf_id = static_cast<int64_t>(next_buffer_id_++);
            pthread_mutex_unlock(&mu_);
            uint64_t attr_size = 0ULL;
            attr_guard.Reset(dijun_aidl_create_xring_attr_fd("dijun_aidl_buf_meta", eff_usage, &attr_size));
            if (!attr_guard.Valid()) {
                unlock_stage_io_and_dispatch();
                return attr_guard.Get();
            }
            dijun_aidl_fill_xring_private_handle(
                &xph, dmabuf_fd, attr_guard.Get(), attr_size,
                is_blob_req ? blob_bytes : eff_w,
                is_blob_req ? 1u : eff_h,
                eff_stride, static_cast<uint32_t>(eff_fmt), eff_bytes);
            send_ph = &xph;
        }

        /* Companion Preview slot prep for SingleCameraJpegTopo (0x0000 NORMAL + 0x21 BLOB) */
        if (attach_companion_preview && ah != 0u) {
            const int32_t prev_lazy_fmt = prev_cfg_ovr_fmt ? prev_cfg_ovr_fmt : prev_cfg_fmt;
            int prev_alloc_rc = 0;
            if (use_hbm_mode && !has_prev_hbm_pool) {
                size_t pnew_idx = DIJUN_AIDL_MAX_HBM_POOL;
                prev_alloc_rc = AllocateGrallocSlotIo(DIJUN_AIDL_STREAM_PREVIEW, prev_cfg_w, prev_cfg_h,
                                                      prev_lazy_fmt, prev_cfg_usage, &pnew_idx);
                if (prev_alloc_rc == 0 && pnew_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                    has_prev_hbm_pool = true;
                }
            } else if (!use_hbm_mode && prev_alloc_slot_idx >= DIJUN_AIDL_MAX_HBM_POOL) {
                size_t pnew_idx = DIJUN_AIDL_MAX_HBM_POOL;
                prev_alloc_rc = AllocateGrallocSlotIo(DIJUN_AIDL_STREAM_PREVIEW, prev_cfg_w, prev_cfg_h,
                                                      prev_lazy_fmt, prev_cfg_usage, &pnew_idx);
                if (prev_alloc_rc == 0 && pnew_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                    pthread_mutex_lock(&mu_);
                    if (hbm_pool_[pnew_idx].in_use && !hbm_pool_[pnew_idx].checked_out) {
                        hbm_pool_[pnew_idx].checked_out = true;
                        prev_alloc_slot_idx = pnew_idx;
                    }
                    pthread_mutex_unlock(&mu_);
                }
            }
            if (enforce_req_deadline && prev_alloc_rc == -ETIMEDOUT) {
                if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL || prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                    pthread_mutex_lock(&mu_);
                    if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL && hbm_pool_[alloc_slot_idx].buffer_id == buf_id) {
                        hbm_pool_[alloc_slot_idx].checked_out = false;
                    }
                    if (prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL) {
                        hbm_pool_[prev_alloc_slot_idx].checked_out = false;
                    }
                    pthread_mutex_unlock(&mu_);
                }
                pthread_mutex_lock(&mu_);
                LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, -ETIMEDOUT, "capture_prev_alloc_deadline_exceeded");
                pthread_mutex_unlock(&mu_);
                unlock_stage_io_and_dispatch();
                return -ETIMEDOUT;
            }
        }

        const bool prev_send_hbm_empty = (attach_companion_preview && use_hbm_mode && has_prev_hbm_pool);
        const bool prev_used_owned_alloc =
            (attach_companion_preview && !prev_send_hbm_empty && prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL);
        int64_t prev_buf_id = 0LL;
        struct dijun_xring_private_handle prev_xph{};
        const struct dijun_xring_private_handle *prev_send_ph = nullptr;
        ScopedAidlFd prev_fallback_fd(-1);
        ScopedAidlFd prev_attr_guard(-1);
        bool emit_companion_preview = false;

        if (attach_companion_preview) {
            if (prev_send_hbm_empty) {
                prev_buf_id = 0LL;
                prev_send_ph = nullptr;
                emit_companion_preview = true;
            } else if (prev_used_owned_alloc) {
                pthread_mutex_lock(&mu_);
                const HbmBufferSlot &psl = hbm_pool_[prev_alloc_slot_idx];
                prev_buf_id = psl.buffer_id;
                if (!psl.hal_cached) {
                    memset(&prev_xph, 0, sizeof(prev_xph));
                    prev_xph.version = DIJUN_XRING_HANDLE_VERSION;
                    prev_xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                    prev_xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                    prev_xph.share_fd = psl.dmabuf_fd;
                    prev_xph.attr_fd = psl.attr_fd;
                    memcpy(&prev_xph.magic, psl.raw_ints, sizeof(psl.raw_ints));
                    prev_send_ph = &prev_xph;
                } else {
                    prev_send_ph = nullptr;
                }
                pthread_mutex_unlock(&mu_);
                emit_companion_preview = true;
            } else {
                const uint32_t p_stride = (prev_cfg_w + 63u) & ~63u;
                const uint32_t p_bytes = (p_stride * prev_cfg_h * 3u) / 2u;
                int pfd = static_cast<int>(syscall(SYS_memfd_create, "dijun_still_prev", MFD_CLOEXEC));
                if (pfd >= 0 && ftruncate(pfd, static_cast<off_t>(p_bytes ? p_bytes : 4096u)) == 0) {
                    prev_fallback_fd.Reset(pfd);
                    uint64_t pattr_sz = 0ULL;
                    prev_attr_guard.Reset(
                        dijun_aidl_create_xring_attr_fd("dijun_still_prev_meta", prev_cfg_usage, &pattr_sz));
                    if (prev_attr_guard.Valid()) {
                        pthread_mutex_lock(&mu_);
                        prev_buf_id = static_cast<int64_t>(next_buffer_id_++);
                        pthread_mutex_unlock(&mu_);
                        dijun_aidl_fill_xring_private_handle(
                            &prev_xph, prev_fallback_fd.Get(), prev_attr_guard.Get(), pattr_sz,
                            prev_cfg_w, prev_cfg_h, p_stride,
                            static_cast<uint32_t>(DIJUN_HAL_PIXEL_FMT_YCBCR_420_888),
                            p_bytes ? p_bytes : 4096u);
                        prev_send_ph = &prev_xph;
                        emit_companion_preview = true;
                    } else {
                        prev_fallback_fd.Reset(-1);
                    }
                } else if (pfd >= 0) {
                    close(pfd);
                }
            }
        }

        auto release_checked_out_slot = [&](bool release_prev = true) {
            if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL ||
                (release_prev && prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL)) {
                pthread_mutex_lock(&mu_);
                if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[alloc_slot_idx].in_use &&
                    hbm_pool_[alloc_slot_idx].buffer_id == buf_id) {
                    hbm_pool_[alloc_slot_idx].checked_out = false;
                }
                if (release_prev &&
                    prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[prev_alloc_slot_idx].in_use &&
                    hbm_pool_[prev_alloc_slot_idx].buffer_id == prev_buf_id) {
                    hbm_pool_[prev_alloc_slot_idx].checked_out = false;
                }
                pthread_mutex_unlock(&mu_);
            }
        };

        /* Build complete Android request metadata blob (standard 3A defaults + CONTROL_MODE=0x0001000F +
         * FLASH + JPEG_* tags for STILL + SCALER_CROP_REGION + dynamically verified MIVI snapshot vendor tags)
         * sorted strictly ascending so XRING ISP 3A firmware & MIVI JPEG compressor receive valid parameters. */
        uint8_t meta_blob[2048];
        const uint8_t ae_antibanding = 3u; /* ANDROID_CONTROL_AE_ANTIBANDING_MODE_AUTO */
        const int32_t ae_comp = 0;         /* ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION = 0 */
        const uint8_t ae_lock = 0u;        /* ANDROID_CONTROL_AE_LOCK_OFF */
        const uint8_t ae_mode = (settings && settings->ae_mode <= 5u) ? settings->ae_mode : 1u;
        int32_t fps_range[2] = {15, 30};
        if (settings && settings->fps_min > 0 && settings->fps_max >= settings->fps_min && settings->fps_max <= 240) {
            fps_range[0] = settings->fps_min;
            fps_range[1] = settings->fps_max;
            /* b000046 R1 (P1-1): Clamp per-frame AE_TARGET_FPS_RANGE to configured session bounds */
            if (cfg_fps_min > 0 && cfg_fps_max >= cfg_fps_min) {
                if (fps_range[0] < cfg_fps_min) fps_range[0] = cfg_fps_min;
                if (fps_range[0] > cfg_fps_max) fps_range[0] = cfg_fps_max;
                if (fps_range[1] < cfg_fps_min) fps_range[1] = cfg_fps_min;
                if (fps_range[1] > cfg_fps_max) fps_range[1] = cfg_fps_max;
                if (fps_range[0] > fps_range[1]) fps_range[0] = fps_range[1];
            } else if (active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD && fps_range[1] > 60) {
                fps_range[1] = 60;
                if (fps_range[0] > 60) fps_range[0] = 60;
            }
        } else {
            ResolveSessionFpsRange(active_op_mode, cfg_fps_min, cfg_fps_max, fps_range);
        }
        const uint8_t ae_trigger = 0u;     /* ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER_IDLE */
        const uint8_t af_mode = (settings && settings->af_mode <= 4u) ? settings->af_mode : 4u;
        const uint8_t af_trigger = 0u;     /* ANDROID_CONTROL_AF_TRIGGER_IDLE */
        const uint8_t awb_lock = 0u;       /* ANDROID_CONTROL_AWB_LOCK_OFF */
        const uint8_t awb_mode = (settings && settings->awb_mode <= 8u) ? settings->awb_mode : 1u;
        const uint8_t intent = (stream_id == DIJUN_AIDL_STREAM_STILL || stream_id == DIJUN_AIDL_STREAM_RAW16)
                                   ? 2u /* STILL_CAPTURE */
                                   : ((stream_id == DIJUN_AIDL_STREAM_VIDEO) ? 3u : 1u);
        const uint8_t ctrl_mode = 1u;  /* ANDROID_CONTROL_MODE_AUTO (tag 0x0001000Fu) */
        const uint8_t scene_mode = 0u; /* ANDROID_CONTROL_SCENE_MODE_DISABLED */
        const uint8_t flash_mode = 0u; /* OFF: torch/flash single-writer owned by libdijun_torch_bridge.so */
        const int32_t crop_region[4] = {0, 0, static_cast<int32_t>(cam_crop_w), static_cast<int32_t>(cam_crop_h)};

        int32_t jpeg_orient = settings ? settings->jpeg_orientation : 0;
        jpeg_orient = ((jpeg_orient % 360) + 360) % 360;
        if (jpeg_orient != 0 && jpeg_orient != 90 && jpeg_orient != 180 && jpeg_orient != 270) {
            jpeg_orient = 0;
        }
        const uint8_t jpeg_qual =
            (settings && settings->jpeg_quality >= 1u && settings->jpeg_quality <= 100u)
                ? static_cast<uint8_t>(settings->jpeg_quality)
                : 95u;
        const uint8_t jpeg_thumb_qual = 90u;
        const int32_t jpeg_thumb_size[2] = {0, 0};
        char snap_img_name[48];
        snprintf(snap_img_name, sizeof(snap_img_name), "IMG_DIJUN_%u.jpg", frame_number);

        constexpr size_t kMaxReqTags = 56u;
        uint32_t tags[kMaxReqTags] = {
            DIJUN_ANDROID_CONTROL_AE_ANTIBANDING_MODE,
            DIJUN_ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION,
            DIJUN_ANDROID_CONTROL_AE_LOCK,
            DIJUN_ANDROID_CONTROL_AE_MODE,
            DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE,
            DIJUN_ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER,
            DIJUN_ANDROID_CONTROL_AF_MODE,
            DIJUN_ANDROID_CONTROL_AF_TRIGGER,
            DIJUN_ANDROID_CONTROL_AWB_LOCK,
            DIJUN_ANDROID_CONTROL_AWB_MODE,
            DIJUN_ANDROID_CONTROL_CAPTURE_INTENT,
            DIJUN_ANDROID_CONTROL_MODE,
            DIJUN_ANDROID_CONTROL_SCENE_MODE,
            DIJUN_ANDROID_CONTROL_ZOOM_RATIO,
            DIJUN_ANDROID_FLASH_MODE,
            DIJUN_ANDROID_SCALER_CROP_REGION,
        };
        uint8_t types[kMaxReqTags] = {0u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 2u, 0u, 1u};
        uint32_t counts[kMaxReqTags] = {1u, 1u, 1u, 1u, 2u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 4u};
        const void *datas[kMaxReqTags] = {
            &ae_antibanding,
            &ae_comp,
            &ae_lock,
            &ae_mode,
            fps_range,
            &ae_trigger,
            &af_mode,
            &af_trigger,
            &awb_lock,
            &awb_mode,
            &intent,
            &ctrl_mode,
            &scene_mode,
            &zoom_ratio,
            &flash_mode,
            crop_region,
        };
        size_t tag_cnt = 16u;

        auto append_meta_tag = [&](uint32_t tid, uint8_t ty, uint32_t cnt, const void *dptr) {
            if (tag_cnt >= kMaxReqTags || tid == 0u || !dptr || cnt == 0u) return;
            for (size_t k = 0u; k < tag_cnt; ++k) {
                if (tags[k] == tid) return;
            }
            tags[tag_cnt] = tid;
            types[tag_cnt] = ty;
            counts[tag_cnt] = cnt;
            datas[tag_cnt] = dptr;
            ++tag_cnt;
        };

        const uint8_t req_sdk_en = 1u;
        const uint8_t req_heic_en = 0u;
        const uint8_t req_mivi_sn_mode_u8 = 2u; /* MIVI Rear SuperNight Hand/SE (!=0 && !=0xa) */
        const int32_t req_mivi_sn_mode_i32 = 2;
        const uint8_t req_sn_en_u8 = 1u;
        const int32_t req_sn_en_i32 = 1;
        const uint8_t req_sn_off_u8 = 0u;
        const int32_t req_sn_off_i32 = 0;
        const uint8_t req_sr_en_u8 = 1u;
        const int32_t req_sr_en_i32 = 1;
        const uint8_t req_u8_one = 1u;
        const bool eff_explicit_supernight_off =
            emit_explicit_supernight_off || (is_night_vtag_req && night_sn_latched_off);
        const uint32_t raw_req_ohos_op =
            (settings && settings->operation_mode != 0u) ? settings->operation_mode : active_ohos_op_mode;
        const uint32_t req_ohos_op =
            (eff_explicit_supernight_off && raw_req_ohos_op == 4u) ? 1u : raw_req_ohos_op;
        const int32_t req_app_mod = ResolveXiaomiAppModule(req_ohos_op, active_op_mode);
        const float req_target_zoom = (zoom_ratio >= 0.5f) ? zoom_ratio : 1.0f;
        /* Wave C1 outer-scope storage (MUST outlive dijun_android_meta_build_simple; ASan stack-use-after-scope safe) */
        const bool wc1_has_hald8_color = settings &&
            (settings->hald8_color_style_set != 0u || (settings->wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE) != 0u) &&
            settings->hald8_color_color_style <= 3u;
        const uint8_t wc1_hald8_color_style = wc1_has_hald8_color ? static_cast<uint8_t>(settings->hald8_color_color_style + 1u) : 0u;
        const int32_t wc1_filter_id = static_cast<int32_t>(wc1_hald8_color_style);
        const float wc1_focal_35mm = settings ? static_cast<float>(settings->master_lens_mm) : 0.0f;
        const uint8_t wc1_bokeh_on = 1u;
        const int32_t wc1_spatial_dap_en_i32 = (settings && settings->spatial_dap_vision_mode != 0u) ? 1 : 0;
        const int32_t wc1_hdr_vid_mode = settings ? static_cast<int32_t>(settings->spatial_dap_vision_mode) : 0;
        const uint8_t wc1_raw14_en = 1u;
        const int32_t wc1_sdsr_mode = settings ? static_cast<int32_t>(settings->sdsr_mode) : 0;
        const uint8_t wc1_sdsr_en = 1u;
        const uint8_t wc1_parallel_snap = 1u;

        {
            uint32_t b_tid = 0u;
            int32_t b_ttype = -1;
            if (ResolveVendorTag("app_module", "xiaomi.app.module", &b_tid, &b_ttype) &&
                b_tid != 0u && b_ttype == 1 /* TYPE_INT32 */) {
                append_meta_tag(b_tid, 1u, 1u, &req_app_mod);
            }
            const bool rear_non_front = (active_ohos_sid != 1u && active_ohos_sid != 5u);
            if (rear_non_front &&
                (active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM ||
                 active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD ||
                 req_ohos_op == 8u || req_ohos_op == 9u) &&
                ResolveVendorTag("sat_target_zoom", "xiaomi.sat.targetzoom", &b_tid, &b_ttype) &&
                b_tid != 0u && b_ttype == 2 /* TYPE_FLOAT */) {
                append_meta_tag(b_tid, 2u, 1u, &req_target_zoom);
            }
            if (req_ohos_op == 8u || req_ohos_op == 9u) {
                if (ResolveVendorTag("macro_mode_enabled", "xiaomi.MacroMode.enabled", &b_tid, &b_ttype) &&
                    b_tid != 0u && b_ttype == 0) {
                    append_meta_tag(b_tid, 0u, 1u, &req_u8_one);
                }
                if (ResolveVendorTag("sat_disable_fallback", "xiaomi.smoothTransition.disablefallback", &b_tid, &b_ttype) &&
                    b_tid != 0u && b_ttype == 0) {
                    append_meta_tag(b_tid, 0u, 1u, &req_u8_one);
                }
                if (ResolveVendorTag("tele_fallback_disable", "com.xiaomi.teleFallback.isDisable", &b_tid, &b_ttype) &&
                    b_tid != 0u && b_ttype == 0) {
                    append_meta_tag(b_tid, 0u, 1u, &req_u8_one);
                }
            }
            if (active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                ResolveVendorTag("hdr_checker_enabled", "xiaomi.hdr.hdrChecker.enabled", &b_tid, &b_ttype) &&
                b_tid != 0u && b_ttype == 0) {
                append_meta_tag(b_tid, 0u, 1u, &req_u8_one);
            }
            if (active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC &&
                ResolveVendorTag("remosaic_enabled", "xiaomi.remosaic.enabled", &b_tid, &b_ttype) &&
                b_tid != 0u && b_ttype == 0) {
                append_meta_tag(b_tid, 0u, 1u, &req_u8_one);
            }

            /* Wave C1: Dynamically resolved extended VendorTags (zero hardcoded IDs, strict type check) */
            if (wc1_has_hald8_color) {
                if (ResolveVendorTagTyped("hald8_color_stylization_type", "com.xiaomi.sessionparams.stylizationType", 0, &b_tid)) {
                    append_meta_tag(b_tid, 0u, 1u, &wc1_hald8_color_style);
                }
                if (ResolveVendorTagTyped("mivi2_filter_id", "com.xiaomi.mivi2.filterId", 1, &b_tid)) {
                    append_meta_tag(b_tid, 1u, 1u, &wc1_filter_id);
                }
            }
            if (settings && (settings->master_lens_mm == 35u || settings->master_lens_mm == 50u ||
                             settings->master_lens_mm == 75u || settings->master_lens_mm == 90u)) {
                if (ResolveVendorTagTyped("master_lens_focal_35mm", "com.xiaomi.sensor.info.focalLength35mm", 2, &b_tid)) {
                    append_meta_tag(b_tid, 2u, 1u, &wc1_focal_35mm);
                }
                if (ResolveVendorTagTyped("master_lens_bokeh_mode", "com.xiaomi.sessionparams.BokehMode", 0, &b_tid)) {
                    append_meta_tag(b_tid, 0u, 1u, &wc1_bokeh_on);
                }
            }
            if (wc1_spatial_dap_en_i32 != 0) {
                /* Binary-verified OS4.0.5.0 librcam_metadata.so VA 0x606a0: EnableVideoHDR is INT32 (type=1) */
                if (ResolveVendorTagTyped("session_enable_video_hdr", "com.xiaomi.sessionparams.EnableVideoHDR", 1, &b_tid)) {
                    append_meta_tag(b_tid, 1u, 1u, &wc1_spatial_dap_en_i32);
                }
                if (ResolveVendorTagTyped("session_hdr_video_mode", "com.xiaomi.miCam.sessionParameters.hdrVideoMode", 1, &b_tid)) {
                    append_meta_tag(b_tid, 1u, 1u, &wc1_hdr_vid_mode);
                }
            }
            if (stream_id == DIJUN_AIDL_STREAM_RAW16 || (settings && settings->ultraraw_mode != 0u)) {
                if (ResolveVendorTagTyped("raw14_unpacked_enabled", "xiaomi.raw14unpacked.enabled", 0, &b_tid)) {
                    append_meta_tag(b_tid, 0u, 1u, &wc1_raw14_en);
                }
                if (ResolveVendorTagTyped("mivi2_raw_zsl_enable", "com.xiaomi.mivi2.rawzsl.enable", 0, &b_tid)) {
                    append_meta_tag(b_tid, 0u, 1u, &wc1_raw14_en);
                }
            }
            if (wc1_sdsr_mode == 1) {
                if (ResolveVendorTagTyped("sdsr_mode", "com.xiaomi.stableDiffusionSR.mode", 1, &b_tid)) {
                    append_meta_tag(b_tid, 1u, 1u, &wc1_sdsr_mode);
                }
                if (ResolveVendorTagTyped("sdsr_snapshot_enable", "xiaomi.snapshot.stableDiffusionSREnable", 0, &b_tid)) {
                    append_meta_tag(b_tid, 0u, 1u, &wc1_sdsr_en);
                }
            }
            if (settings && settings->dps_stage_mode == 1u && stream_id == DIJUN_AIDL_STREAM_STILL) {
                if (ResolveVendorTagTyped("dps_parallel_snapshot", "xiaomi.snapshot.isParallelSnapshot", 0, &b_tid)) {
                    append_meta_tag(b_tid, 0u, 1u, &wc1_parallel_snap);
                }
            }
        }

        if (stream_id == DIJUN_AIDL_STREAM_STILL) {
            append_meta_tag(DIJUN_ANDROID_JPEG_ORIENTATION, 1u, 1u, &jpeg_orient);
            append_meta_tag(DIJUN_ANDROID_JPEG_QUALITY, 0u, 1u, &jpeg_qual);
            append_meta_tag(DIJUN_ANDROID_JPEG_THUMBNAIL_QUALITY, 0u, 1u, &jpeg_thumb_qual);
            append_meta_tag(DIJUN_ANDROID_JPEG_THUMBNAIL_SIZE, 1u, 2u, jpeg_thumb_size);

            /* Dynamically verify MIVI snapshot vendor tags via truth dict / getVendorTags() */
            uint32_t vt_id = 0u;
            int32_t vt_type = -1;
            if (ResolveVendorTag("jpeg_orientation", "xiaomi.jpeg.orientation", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 1 /* INT32 */) {
                append_meta_tag(vt_id, 1u, 1u, &jpeg_orient);
            }
            vt_id = 0u;
            vt_type = -1;
            if (ResolveVendorTag("snapshot_image_name", "xiaomi.snapshot.imageName", &vt_id, &vt_type) &&
                vt_id != 0u && vt_type == 0 /* BYTE */) {
                append_meta_tag(vt_id, 0u, static_cast<uint32_t>(strlen(snap_img_name) + 1u), snap_img_name);
            }
            if (is_blob_req && active_op_mode == DIJUN_OS4_OPMODE_NORMAL) {
                vt_id = 0u;
                vt_type = -1;
                if (ResolveVendorTag("heic_snapshot_enabled", "xiaomi.HeicSnapshot.enabled", &vt_id, &vt_type) &&
                    vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                    append_meta_tag(vt_id, 0u, 1u, &req_heic_en);
                }
            }
            if (is_blob_req &&
                (active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM ||
                 active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC)) {
                vt_id = 0u;
                vt_type = -1;
                if (active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                    ResolveVendorTag("camera_sdk_enabled", "com.xiaomi.camera.sdk.enabled", &vt_id, &vt_type) &&
                    vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                    append_meta_tag(vt_id, 0u, 1u, &req_sdk_en);
                }
                vt_id = 0u;
                vt_type = -1;
                if (ResolveVendorTag("heic_snapshot_enabled", "xiaomi.HeicSnapshot.enabled", &vt_id, &vt_type) &&
                    vt_id != 0u && vt_type == 0 /* TYPE_BYTE */) {
                    append_meta_tag(vt_id, 0u, 1u, &req_heic_en);
                }
                if (eff_explicit_supernight_off && active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM) {
                    /* b000046-r3 P0-C / P1-2: Explicitly clear sticky SuperNight tags on clean 0x9002
                     * retry or latched-off night capture so MIVI DeviceSessionPolicyImpl::canDoSuperNight
                     * evaluates false cleanly. */
                    vt_id = 0u;
                    vt_type = -1;
                    if (ResolveVendorTag("mivi_supernight_mode", "xiaomi.mivi.supernight.mode", &vt_id, &vt_type) && vt_id != 0u) {
                        if (vt_type == 0 /* TYPE_BYTE */) {
                            append_meta_tag(vt_id, 0u, 1u, &req_sn_off_u8);
                        } else if (vt_type == 1 /* TYPE_INT32 */) {
                            append_meta_tag(vt_id, 1u, 1u, &req_sn_off_i32);
                        }
                    }
                    vt_id = 0u;
                    vt_type = -1;
                    if (ResolveVendorTag("supernight_enabled", "xiaomi.supernight.enabled", &vt_id, &vt_type) && vt_id != 0u) {
                        if (vt_type == 0 /* TYPE_BYTE */) {
                            append_meta_tag(vt_id, 0u, 1u, &req_sn_off_u8);
                        } else if (vt_type == 1 /* TYPE_INT32 */) {
                            append_meta_tag(vt_id, 1u, 1u, &req_sn_off_i32);
                        }
                    }
                } else if (ShouldEmitSuperNightVtags(is_blob_req, active_op_mode, is_night_vtag_req, flash_mode, night_sn_latched_off)) {
                    vt_id = 0u;
                    vt_type = -1;
                    if (ResolveVendorTag("mivi_supernight_mode", "xiaomi.mivi.supernight.mode", &vt_id, &vt_type) && vt_id != 0u) {
                        if (vt_type == 0 /* TYPE_BYTE */) {
                            append_meta_tag(vt_id, 0u, 1u, &req_mivi_sn_mode_u8);
                        } else if (vt_type == 1 /* TYPE_INT32 */) {
                            append_meta_tag(vt_id, 1u, 1u, &req_mivi_sn_mode_i32);
                        }
                    }
                    vt_id = 0u;
                    vt_type = -1;
                    if (ResolveVendorTag("supernight_enabled", "xiaomi.supernight.enabled", &vt_id, &vt_type) && vt_id != 0u) {
                        if (vt_type == 0 /* TYPE_BYTE */) {
                            append_meta_tag(vt_id, 0u, 1u, &req_sn_en_u8);
                        } else if (vt_type == 1 /* TYPE_INT32 */) {
                            append_meta_tag(vt_id, 1u, 1u, &req_sn_en_i32);
                        }
                    }
                } else if (ShouldEmitRawSrVtag(is_blob_req, active_op_mode, is_night_vtag_req, zoom_ratio)) {
                    vt_id = 0u;
                    vt_type = -1;
                    if (ResolveVendorTag("super_resolution_enabled", "xiaomi.superResolution.enabled", &vt_id, &vt_type) && vt_id != 0u) {
                        if (vt_type == 0 /* TYPE_BYTE */) {
                            append_meta_tag(vt_id, 0u, 1u, &req_sr_en_u8);
                        } else if (vt_type == 1 /* TYPE_INT32 */) {
                            append_meta_tag(vt_id, 1u, 1u, &req_sr_en_i32);
                        }
                    }
                }
            }
        }

        /* Keep Android camera_metadata entries strictly sorted ascending by tag ID */
        for (size_t i = 1u; i < tag_cnt; ++i) {
            const uint32_t kt = tags[i];
            const uint8_t  ky = types[i];
            const uint32_t kc = counts[i];
            const void *kd = datas[i];
            size_t j = i;
            while (j > 0u && tags[j - 1u] > kt) {
                tags[j] = tags[j - 1u];
                types[j] = types[j - 1u];
                counts[j] = counts[j - 1u];
                datas[j] = datas[j - 1u];
                --j;
            }
            tags[j] = kt;
            types[j] = ky;
            counts[j] = kc;
            datas[j] = kd;
        }
        const size_t meta_len = dijun_android_meta_build_simple(meta_blob, sizeof(meta_blob), tags, types, counts, datas, tag_cnt);

        pthread_mutex_lock(&mu_);
        frame_number = AllocMonotonicHalFrameNumberLocked(frame_number);
        pthread_mutex_unlock(&mu_);

        struct dijun_aidl_parcel_buf req{}, rep{};
        dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
        dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);

        bool ok = dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR) &&
                  dijun_aidl_parcel_write_i32(&req, 1) && /* 1 CaptureRequest */
                  dijun_aidl_parcel_write_i32(&req, 1);   /* non-null element 0 */
        size_t req_sp = 0u;
        ok = ok &&
             dijun_aidl_parcel_begin_parcelable(&req, &req_sp) &&
             dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(frame_number)) &&
             dijun_aidl_parcel_write_i64(&req, 0LL) && /* fmqSettingsSize = 0 */
             dijun_aidl_parcel_write_i32(&req, 1) &&
             write_camera_metadata_parcelable(&req, meta_blob, meta_len) &&
             dijun_aidl_parcel_write_i32(&req, 1) && /* inputBuffer (empty streamId=-1) */
             write_stream_buffer_parcelable_xring(&req, -1, 0LL, nullptr) &&
             dijun_aidl_parcel_write_i32(&req, 0) && /* inputWidth */
             dijun_aidl_parcel_write_i32(&req, 0) && /* inputHeight */
             dijun_aidl_parcel_write_i32(&req, emit_companion_preview ? 2 : 1) && /* outputBuffers count */
             dijun_aidl_parcel_write_i32(&req, 1) &&
             write_stream_buffer_parcelable_xring(&req, stream_id, buf_id, send_ph) &&
             (!emit_companion_preview ||
              (dijun_aidl_parcel_write_i32(&req, 1) &&
               write_stream_buffer_parcelable_xring(&req, DIJUN_AIDL_STREAM_PREVIEW, prev_buf_id, prev_send_ph))) &&
             dijun_aidl_parcel_write_i32(&req, 0) && /* physicalCameraSettings count = 0 */
             dijun_aidl_parcel_end_parcelable(&req, req_sp) &&
             dijun_aidl_parcel_write_i32(&req, 0);   /* cachesToRemove count = 0 */
        if (!ok) {
            release_checked_out_slot();
            pthread_mutex_lock(&mu_);
            LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, -ENOSPC, "capture_request_marshal_failed");
            pthread_mutex_unlock(&mu_);
            unlock_stage_io_and_dispatch();
            return -ENOSPC;
        }

        /* Register in-flight wait slot BEFORE transact() so synchronous/interleaved callbacks hit it! */
        pthread_mutex_lock(&mu_);
        int slot_idx = -1;
        int prev_slot_idx = -1;
        for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
            if (!inflight_frames_[i].active) {
                if (slot_idx < 0) {
                    slot_idx = static_cast<int>(i);
                } else if (emit_companion_preview && prev_slot_idx < 0) {
                    prev_slot_idx = static_cast<int>(i);
                    break;
                } else if (!emit_companion_preview) {
                    break;
                }
            }
        }
        if (slot_idx < 0 || (emit_companion_preview && prev_slot_idx < 0)) {
            pthread_mutex_unlock(&mu_);
            release_checked_out_slot();
            unlock_stage_io_and_dispatch();
            return -ENOSPC;
        }
        if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
            close(inflight_frames_[slot_idx].release_fence_fd);
        }
        memset(&inflight_frames_[slot_idx], 0, sizeof(inflight_frames_[slot_idx]));
        inflight_frames_[slot_idx].release_fence_fd = -1;
        inflight_frames_[slot_idx].active = true;
        inflight_frames_[slot_idx].auto_release_pool_slot = false;
        inflight_frames_[slot_idx].frame_number = frame_number;
        inflight_frames_[slot_idx].stream_id = stream_id;
        inflight_frames_[slot_idx].buffer_id = buf_id;
        inflight_frames_[slot_idx].delivered_buffer_id = buf_id;
        if (emit_companion_preview && prev_slot_idx >= 0) {
            if (inflight_frames_[prev_slot_idx].release_fence_fd >= 0) {
                close(inflight_frames_[prev_slot_idx].release_fence_fd);
            }
            memset(&inflight_frames_[prev_slot_idx], 0, sizeof(inflight_frames_[prev_slot_idx]));
            inflight_frames_[prev_slot_idx].release_fence_fd = -1;
            inflight_frames_[prev_slot_idx].active = true;
            inflight_frames_[prev_slot_idx].auto_release_pool_slot = true;
            inflight_frames_[prev_slot_idx].frame_number = frame_number;
            inflight_frames_[prev_slot_idx].stream_id = DIJUN_AIDL_STREAM_PREVIEW;
            inflight_frames_[prev_slot_idx].buffer_id = prev_buf_id;
            inflight_frames_[prev_slot_idx].delivered_buffer_id = prev_buf_id;
        }
        pthread_mutex_unlock(&mu_);

        uint32_t tx_override_ms = 0u;
        bool pre_tx_expired = false;
        if (enforce_req_deadline) {
            const uint32_t tx_rem_ms = remaining_deadline_ms(NowUs(), req_deadline_us);
            if (tx_rem_ms == 0u) {
                pre_tx_expired = true;
            } else {
                const uint32_t orig_tx_ms =
                    cfg_tx_to_snap ? cfg_tx_to_snap
                                   : (is_still_stream ? eff_wait_ms : DIJUN_AIDL_DEFAULT_PREVIEW_PROC_REQ_TIMEOUT_MS);
                tx_override_ms = (tx_rem_ms < orig_tx_ms) ? tx_rem_ms : orig_tx_ms;
            }
        }

        int rc = 0;
        if (pre_tx_expired) {
            rc = -ETIMEDOUT;
        } else {
            ScopedTransactTimeoutOverride tx_guard(&mu_, &active_transact_timeout_override_ms_, tx_override_ms);
            rc = binder_ops_.transact(sh, DIJUN_AIDL_TX_SESS_PROC_REQ, kBinderFlagAcceptFds, &req, &rep, binder_ctx_);
        }
        /* attr_fd has already been dup'd by Binder kernel into provider; ScopedAidlFd closes transient fallback fds */
        attr_guard.Reset(-1);
        prev_attr_guard.Reset(-1);
        prev_fallback_fd.Reset(-1);

        auto clear_companion_inflight = [&](bool force_clear) -> bool {
            if (prev_slot_idx < 0) return false;
            bool still_pending = false;
            pthread_mutex_lock(&mu_);
            if (inflight_frames_[prev_slot_idx].active &&
                inflight_frames_[prev_slot_idx].frame_number == frame_number &&
                inflight_frames_[prev_slot_idx].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
                if (!force_clear && !inflight_frames_[prev_slot_idx].buffer_delivered) {
                    still_pending = true;
                } else {
                    const int64_t p_deliv = inflight_frames_[prev_slot_idx].delivered_buffer_id
                                                ? inflight_frames_[prev_slot_idx].delivered_buffer_id
                                                : inflight_frames_[prev_slot_idx].buffer_id;
                    if (p_deliv != 0LL) {
                        for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                            if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == p_deliv) {
                                hbm_pool_[pi].checked_out = false;
                                break;
                            }
                        }
                    }
                    if (inflight_frames_[prev_slot_idx].release_fence_fd >= 0) {
                        close(inflight_frames_[prev_slot_idx].release_fence_fd);
                        inflight_frames_[prev_slot_idx].release_fence_fd = -1;
                    }
                    inflight_frames_[prev_slot_idx].active = false;
                }
            }
            pthread_mutex_unlock(&mu_);
            return still_pending;
        };

        if (rc != 0) {
            (void)clear_companion_inflight(true);
            release_checked_out_slot(true);
            pthread_mutex_lock(&mu_);
            if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
                close(inflight_frames_[slot_idx].release_fence_fd);
                inflight_frames_[slot_idx].release_fence_fd = -1;
            }
            inflight_frames_[slot_idx].active = false;
            if (is_transport_dead_err(rc)) {
                SetTransportDeadLocked(true);
            } else if (rc == -ETIMEDOUT && !pre_tx_expired) {
                session_invalidated_ = true;
                if (binder_ops_.transact != &Os4AidlHalBackend::DefaultTransact) {
                    SetTransportDeadLocked(true);
                }
                reconnect_not_before_us_ = NowUs() + 500000ULL;
            }
            LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, rc,
                            pre_tx_expired ? "capture_request_deadline_exceeded"
                                           : ((rc == -ETIMEDOUT) ? "process_capture_request_timeout"
                                                                 : "process_capture_request_transact_failed"));
            pthread_mutex_unlock(&mu_);
            unlock_stage_io_and_dispatch();
            /* Fast 1-time auto-reconnect for preview/video on -EPIPE/-ECONNRESET; NEVER block
             * still/RAW16 capture on synchronous 2-3s sidecar respawn (prevents UpdateSettings 3000ms stall)
             * and NEVER amplify -ETIMEDOUT with a synchronous retry! */
            const bool allow_sync_dead_retry =
                (stream_id != DIJUN_AIDL_STREAM_STILL && stream_id != DIJUN_AIDL_STREAM_RAW16);
            if (allow_sync_dead_retry && is_transport_dead_err(rc) && rc != -ETIMEDOUT && attempt == 0) {
                if (active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                    pthread_mutex_lock(&mu_);
                    super_hd_0x9004_runtime_latched_off_ = true;
                    ++diag_.super_hd_runtime_fallback_normal_count;
                    pthread_mutex_unlock(&mu_);
                }
                continue;
            }
            return rc;
        }

        int32_t exc = 0, serr = 0, processed = 0;
        if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
            !dijun_aidl_parcel_read_i32(&rep, &processed) || processed <= 0) {
            (void)clear_companion_inflight(true);
            release_checked_out_slot(true);
            pthread_mutex_lock(&mu_);
            if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
                close(inflight_frames_[slot_idx].release_fence_fd);
                inflight_frames_[slot_idx].release_fence_fd = -1;
            }
            inflight_frames_[slot_idx].active = false;
            LatchFailLocked(DIJUN_AIDL_STAGE_CAPTURE_REQUEST, -EIO, "process_capture_request_rejected");
            pthread_mutex_unlock(&mu_);
            unlock_stage_io_and_dispatch();
            return -EIO;
        }

        pthread_mutex_lock(&mu_);
        if (alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
            hbm_pool_[alloc_slot_idx].in_use &&
            hbm_pool_[alloc_slot_idx].buffer_id == buf_id) {
            /* HAL has now imported & cached this bufferId in BufferHandleCache */
            hbm_pool_[alloc_slot_idx].hal_cached = true;
        }
        if (prev_alloc_slot_idx < DIJUN_AIDL_MAX_HBM_POOL &&
            hbm_pool_[prev_alloc_slot_idx].in_use &&
            hbm_pool_[prev_alloc_slot_idx].buffer_id == prev_buf_id) {
            hbm_pool_[prev_alloc_slot_idx].hal_cached = true;
        }
        if (emit_companion_preview) {
            ++diag_.highres_dual_out_requests;
        }
        ++diag_.capture_requests_sent;
        pthread_mutex_unlock(&mu_);
        if (out_num_processed) *out_num_processed = static_cast<uint32_t>(processed);

        unlock_stage_io_and_dispatch();

        /* Real wait-for-frame completion: NEVER return 0 before HAL delivers the output buffer!
         * Share the single monotonic req_deadline_us across transact + WaitForFrameCompletion + release_fence! */
        int64_t delivered_buf_id = 0LL;
        int release_fence_fd = -1;
        int wrc = WaitForFrameCompletion(
            frame_number, stream_id, eff_wait_ms,
            &delivered_buf_id, &release_fence_fd,
            /*record_timeout_as_fault=*/true,
            /*abs_deadline_us=*/enforce_req_deadline ? req_deadline_us : 0ULL);
        if (wrc == 0 && release_fence_fd >= 0) {
            int frc = 0;
            if (enforce_req_deadline) {
                const uint32_t fence_rem_ms = remaining_deadline_ms(NowUs(), req_deadline_us);
                if (fence_rem_ms == 0u) {
                    struct pollfd pfd{};
                    pfd.fd = release_fence_fd;
                    pfd.events = POLLIN;
                    int pr = poll(&pfd, 1, 0);
                    if (pr > 0) {
                        frc = ((pfd.revents & POLLNVAL) != 0) ? -EBADF : 0;
                    } else if (pr < 0) {
                        frc = -errno;
                    } else {
                        frc = -ETIMEDOUT;
                    }
                } else {
                    const uint32_t fence_to_ms = (fence_rem_ms < 500u) ? fence_rem_ms : 500u;
                    frc = wait_release_fence_fd(release_fence_fd, fence_to_ms);
                }
            } else {
                frc = wait_release_fence_fd(release_fence_fd, 500u);
            }
            close(release_fence_fd);
            release_fence_fd = -1;
            if (frc != 0) {
                wrc = frc;
            }
        } else if (release_fence_fd >= 0) {
            close(release_fence_fd);
            release_fence_fd = -1;
        }
        if (wrc == 0) {
            const int64_t target_bid = (delivered_buf_id != 0LL) ? delivered_buf_id : buf_id;
            const bool expect_pool_copy = used_owned_alloc_slot || send_hbm_empty_buf ||
                                          (delivered_buf_id != 0LL && delivered_buf_id != buf_id);
            if (expect_pool_copy) {
                const bool strict_dst =
                    (stream_id == DIJUN_AIDL_STREAM_STILL || stream_id == DIJUN_AIDL_STREAM_RAW16 ||
                     (width > 0u && height > 0u));
                int copy_rc = CopyDeliveredSlotToCallerFd(
                    target_bid, dmabuf_fd,
                    eff_w, eff_h, eff_stride, eff_bytes, eff_fmt,
                    (used_owned_alloc_slot || send_hbm_empty_buf),
                    out_blob_jpeg_len,
                    strict_dst);
                if (copy_rc != 0) {
                    wrc = copy_rc;
                }
            } else if (is_blob_req) {
                /* Direct-to-caller-fd BLOB fallback: still verify trailer & SOI/EOI strictly! */
                struct stat dst_st{};
                size_t map_sz = eff_bytes;
                if (fstat(dmabuf_fd, &dst_st) == 0 && dst_st.st_size > 0) {
                    map_sz = static_cast<size_t>(dst_st.st_size);
                }
                void *mp = (map_sz >= 64u) ? mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0) : MAP_FAILED;
                if (mp == MAP_FAILED) {
                    wrc = -EIO;
                } else {
                    size_t jpg_off = 0u, jpg_len = 0u;
                    int ex_rc = dijun_jpeg_extract_blob_payload(
                        static_cast<const uint8_t *>(mp), map_sz, &jpg_off, &jpg_len, nullptr, nullptr);
                    if (ex_rc == 0 && jpg_len > 0u) {
                        if (jpg_off > 0u) memmove(mp, static_cast<uint8_t *>(mp) + jpg_off, jpg_len);
                        if (out_blob_jpeg_len) *out_blob_jpeg_len = jpg_len;
                    } else {
                        pthread_mutex_lock(&mu_);
                        ++diag_.still_blob_integrity_rejects;
                        pthread_mutex_unlock(&mu_);
                        wrc = (ex_rc != 0) ? ex_rc : -EBADMSG;
                    }
                    munmap(mp, map_sz);
                }
            }
        }
        if (wrc == 0) {
            pthread_mutex_lock(&mu_);
            ++diag_.frames_delivered_ok;
            pthread_mutex_unlock(&mu_);
            if (stream_id == DIJUN_AIDL_STREAM_VIDEO &&
                (active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD ||
                 active_op_mode == DIJUN_OS4_OPMODE_HFR_SLOWMO) &&
                eff_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888) {
                CacheLatestVideoFrame(dmabuf_fd, eff_w, eff_h, eff_stride, eff_fmt, sh);
            }
        }
        if (delivered_buf_id != 0LL && delivered_buf_id != buf_id) {
            pthread_mutex_lock(&mu_);
            for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == delivered_buf_id) {
                    hbm_pool_[pi].checked_out = false;
                    break;
                }
            }
            pthread_mutex_unlock(&mu_);
        }
        const bool prev_still_pending = clear_companion_inflight(wrc != 0);
        release_checked_out_slot(!prev_still_pending);
        {
            pthread_mutex_lock(&mu_);
            const bool trigger_hfr_fb = RecordHfrFrameOutcomeLocked(active_op_mode, wrc);
            pthread_mutex_unlock(&mu_);
            if (trigger_hfr_fb && TriggerHfrRuntimeFallbackTo60Fps() == 0) {
                return SubmitCaptureRequestEx(
                    frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
                    settings, wait_timeout_ms, out_num_processed, out_blob_jpeg_len, allow_async_pipe);
            }
        }
        const bool allow_sync_wait_retry =
            (stream_id != DIJUN_AIDL_STREAM_STILL && stream_id != DIJUN_AIDL_STREAM_RAW16);
        if (allow_sync_wait_retry && is_transport_dead_err(wrc) && attempt == 0) {
            if (active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                pthread_mutex_lock(&mu_);
                super_hd_0x9004_runtime_latched_off_ = true;
                ++diag_.super_hd_runtime_fallback_normal_count;
                SetTransportDeadLocked(true);
                pthread_mutex_unlock(&mu_);
            }
            continue;
        }
        return wrc;
    }
    return -EPIPE;
}

int Os4AidlHalBackend::PrewarmProvider(
    uint32_t ttl_ms,
    const char *tag,
    uint32_t *out_clamped_ttl_ms,
    uint32_t *out_state_code,
    uint32_t *out_prewarm_flag)
{
    uint32_t eff_ttl = (ttl_ms == 0u) ? DIJUN_CAM_PREWARM_DEFAULT_TTL_MS : ttl_ms;
    if (eff_ttl < DIJUN_CAM_PREWARM_MIN_TTL_MS) eff_ttl = DIJUN_CAM_PREWARM_MIN_TTL_MS;
    if (eff_ttl > DIJUN_CAM_PREWARM_MAX_TTL_MS) eff_ttl = DIJUN_CAM_PREWARM_MAX_TTL_MS;
    if (out_clamped_ttl_ms) *out_clamped_ttl_ms = eff_ttl;
    if (out_state_code) *out_state_code = DIJUN_CAM_PREWARM_STATE_FAILED;
    if (out_prewarm_flag) *out_prewarm_flag = 0u;

    char clean_tag[24];
    size_t ti = 0u;
    if (tag && tag[0]) {
        for (size_t i = 0u; tag[i] != '\0' && ti + 1u < sizeof(clean_tag); ++i) {
            char c = tag[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '-') {
                clean_tag[ti++] = c;
            }
        }
    }
    clean_tag[ti] = '\0';
    if (clean_tag[0] == '\0') {
        copy_str(clean_tag, sizeof(clean_tag), "face_pickup");
    }

    char sock_path[256];
    int (*req_fn)(const char *, const char *, char *, size_t, uint32_t, void *) = nullptr;
    void *req_ctx = nullptr;
    pthread_mutex_lock(&mu_);
    copy_str(sock_path, sizeof(sock_path),
             cfg_.control_sock_path[0] ? cfg_.control_sock_path : DIJUN_AIDL_DEFAULT_PROV_SOCK);
    req_fn = lease_ops_.request ? lease_ops_.request : &Os4AidlHalBackend::DefaultLeaseRequest;
    req_ctx = lease_ctx_;
    pthread_mutex_unlock(&mu_);

    char cmd[64];
    snprintf(cmd, sizeof(cmd), "PREWARM %u %s", static_cast<unsigned>(eff_ttl), clean_tag);
    char resp[256];
    memset(resp, 0, sizeof(resp));
    /* Inner timeout 400ms (strictly < face_auth outer 600ms timeout) so cold SM barrier +
     * spawn completes without false client timeout breaking Guardrail #4 miss accounting. */
    int rc = req_fn(sock_path, cmd, resp, sizeof(resp), 400u, req_ctx);
    if (rc != 0) {
        return (rc < 0) ? rc : -EIO;
    }

    auto parse_kv_u32 = [](const char *s, const char *key, uint32_t *out_v) -> bool {
        const size_t klen = strlen(key);
        const char *cur = s;
        while ((cur = strstr(cur, key)) != nullptr) {
            if (cur == s || cur[-1] == ' ') {
                const char *p = cur + klen;
                if (*p < '0' || *p > '9') return false;
                errno = 0;
                char *end = nullptr;
                unsigned long long v = strtoull(p, &end, 10);
                if (errno == ERANGE || v > 0xFFFFFFFFULL || !end ||
                    (*end != '\0' && *end != ' ' && *end != '\r' && *end != '\n')) {
                    return false;
                }
                *out_v = static_cast<uint32_t>(v);
                return true;
            }
            cur += klen;
        }
        return false;
    };

    if (strncmp(resp, "OK PREWARMING", 13u) == 0) {
        uint32_t granted_ttl = eff_ttl;
        (void)parse_kv_u32(resp, "ttl=", &granted_ttl);
        if (granted_ttl > DIJUN_CAM_PREWARM_MAX_TTL_MS) granted_ttl = DIJUN_CAM_PREWARM_MAX_TTL_MS;
        uint32_t pw_flag = 1u;
        (void)parse_kv_u32(resp, "prewarm=", &pw_flag);
        if (out_clamped_ttl_ms) *out_clamped_ttl_ms = granted_ttl;
        if (out_state_code) *out_state_code = DIJUN_CAM_PREWARM_STATE_PREWARMING;
        if (out_prewarm_flag) *out_prewarm_flag = pw_flag ? 1u : 0u;
        return 0;
    }
    if (strncmp(resp, "OK READY", 8u) == 0) {
        uint32_t granted_ttl = eff_ttl;
        (void)parse_kv_u32(resp, "ttl=", &granted_ttl);
        if (granted_ttl > DIJUN_CAM_PREWARM_MAX_TTL_MS) granted_ttl = DIJUN_CAM_PREWARM_MAX_TTL_MS;
        uint32_t pw_flag = 1u;
        (void)parse_kv_u32(resp, "prewarm=", &pw_flag);
        if (out_clamped_ttl_ms) *out_clamped_ttl_ms = granted_ttl;
        if (out_state_code) *out_state_code = DIJUN_CAM_PREWARM_STATE_READY;
        if (out_prewarm_flag) *out_prewarm_flag = pw_flag ? 1u : 0u;
        return 0;
    }
    if (strncmp(resp, "ERR ", 4u) == 0) {
        long err_v = strtol(resp + 4, nullptr, 10);
        if (err_v < 0 && err_v >= -4095) {
            return static_cast<int>(err_v);
        }
        return -EIO;
    }
    return -EPROTO;
}

int Os4AidlHalBackend::SubmitCaptureRequest(
    uint32_t frame_number,
    int32_t stream_id,
    int dmabuf_fd,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed)
{
    return SubmitCaptureRequestEx(
        frame_number, stream_id, dmabuf_fd, 0u, 0u, 0u, 0,
        settings, 0u, out_num_processed);
}

bool Os4AidlHalBackend::IsConstrainedHighSpeedActive() const
{
    pthread_mutex_lock(&mu_);
    const bool active =
        (diag_.active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
         !hfr_0x0001_runtime_latched_off_);
    pthread_mutex_unlock(&mu_);
    return active;
}

bool Os4AidlHalBackend::RecordHfrFrameOutcomeLocked(uint32_t op_mode, int frame_rc)
{
    if (op_mode != DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
        return false;
    }
    if (frame_rc == 0) {
        hfr_consec_error_frames_ = 0u;
        return false;
    }
    if (frame_rc == -EIO) {
        ++hfr_consec_error_frames_;
        if (hfr_consec_error_frames_ >= kHfrConsecErrorFallbackThreshold &&
            !hfr_0x0001_runtime_latched_off_) {
            return true;
        }
    }
    return false;
}

int Os4AidlHalBackend::TriggerHfrRuntimeFallbackTo60Fps()
{
    LastStreamConfig cfg_snap{};
    pthread_mutex_lock(&mu_);
    if (diag_.active_op_mode != DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    hfr_0x0001_runtime_latched_off_ = true;
    hfr_overlap_latched_off_ = false;
    hfr_consec_error_frames_ = 0u;
    hfr_batch_index_ = 0u;
    ++diag_.hfr_fallback_60fps_count;
    cfg_snap = last_stream_cfg_;
    pthread_mutex_unlock(&mu_);

    if (!cfg_snap.valid) {
        return -EAGAIN;
    }

    dijun_cam_write_diag_line(
        "hfr_runtime_fallback_60fps: consec_eio>=%u sid=%u %ux%u mode=%u -> 0x8004@60fps",
        kHfrConsecErrorFallbackThreshold,
        cfg_snap.ohos_sensor_id, cfg_snap.preview_w, cfg_snap.preview_h, cfg_snap.ohos_op_mode);

    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    DrainPreviewPipelineCoreIo(150u, true);
    const uint32_t fb_pw = cfg_snap.preview_w ? cfg_snap.preview_w : 1920u;
    const uint32_t fb_ph = cfg_snap.preview_h ? cfg_snap.preview_h : 1080u;
    const uint32_t fb_vw = cfg_snap.video_w ? cfg_snap.video_w : fb_pw;
    const uint32_t fb_vh = cfg_snap.video_h ? cfg_snap.video_h : fb_ph;
    const int32_t fb_pfmt = cfg_snap.preview_ohos_fmt ? cfg_snap.preview_ohos_fmt : 24;
    const int32_t fb_vfmt = cfg_snap.video_ohos_fmt ? cfg_snap.video_ohos_fmt : fb_pfmt;
    int rc = ConfigureStreamsCoreIo(
        cfg_snap.ohos_sensor_id,
        fb_pw, fb_ph, fb_pfmt,
        fb_vw, fb_vh, fb_vfmt,
        cfg_snap.capture_w,
        cfg_snap.capture_h,
        cfg_snap.ohos_op_mode,
        false,
        false,
        nullptr, 0u, nullptr,
        60, 60, 0u);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::SubmitConstrainedHighSpeedBatch(
    uint32_t base_frame_number,
    int32_t stream_id,
    const int *dmabuf_fds,
    uint32_t batch_count,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    uint32_t target_fps,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed,
    uint32_t wait_timeout_ms)
{
    if (out_num_processed) *out_num_processed = 0u;
    if (!dmabuf_fds || batch_count == 0u || batch_count > DIJUN_HFR_MAX_BATCH_SIZE) {
        return -EINVAL;
    }
    for (uint32_t i = 0u; i < batch_count; ++i) {
        if (dmabuf_fds[i] < 0) return -EINVAL;
    }

    int erc = EnsureReady();
    if (erc != 0) return erc;

    pthread_mutex_lock(&mu_);
    const uint32_t sh = diag_.active_session_handle;
    const uint32_t active_sid = diag_.active_ohos_sensor_id;
    const uint32_t active_op_mode = diag_.active_op_mode;
    const uint32_t cam_crop_w = active_camera_w_ ? active_camera_w_ : 4096u;
    const uint32_t cam_crop_h = active_camera_h_ ? active_camera_h_ : 3072u;
    const bool use_hbm_mode = active_camera_hbm_;
    const uint32_t cur_batch_idx = hfr_batch_index_;
    bool has_preview_stream = false;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
        if (configured_streams_[i].valid && configured_streams_[i].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
            has_preview_stream = true;
            break;
        }
    }
    pthread_mutex_unlock(&mu_);
    if (sh == 0u) return -ENODEV;

    /* Physical sensor capability gate: forbid illegal HFR sensor/resolution/fps combinations */
    struct dijun_hfr_capability_plan hcap{};
    int cap_rc = dijun_hfr_query_capability(active_sid, width, height, target_fps, false, &hcap);
    if (cap_rc != 0 || !hcap.supported) {
        pthread_mutex_lock(&mu_);
        ++diag_.hfr_cap_rejects;
        pthread_mutex_unlock(&mu_);
        return (cap_rc != 0) ? cap_rc : -ENOTSUP;
    }
    struct dijun_hfr_batch_plan hplan{};
    int plan_rc = dijun_hfr_plan_batch(base_frame_number, cur_batch_idx, &hcap, &hplan);
    if (plan_rc != 0 || hplan.count == 0u) {
        pthread_mutex_lock(&mu_);
        ++diag_.hfr_cap_rejects;
        pthread_mutex_unlock(&mu_);
        return (plan_rc != 0) ? plan_rc : -EINVAL;
    }
    if (batch_count > hplan.count) {
        pthread_mutex_lock(&mu_);
        ++diag_.hfr_cap_rejects;
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }

    const uint32_t eff_w = width ? width : 1920u;
    const uint32_t eff_h = height ? height : 1080u;
    const uint32_t eff_stride = stride ? stride : dijun_cam_align256(eff_w);
    const int32_t eff_fmt = hal_format ? hal_format : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    const uint32_t eff_bytes = (eff_stride * eff_h * 3u) / 2u;

    /* Build batch CaptureRequest metadata (ConstrainedHighSpeed fixed [fps, fps] + slowmo app_module) */
    uint8_t meta_blob[1024];
    const uint8_t ae_mode = (settings && settings->ae_mode <= 5u) ? settings->ae_mode : 1u;
    const int32_t fps_range[2] = {hplan.fps_min, hplan.fps_max};
    const uint8_t af_mode = (settings && settings->af_mode <= 4u) ? settings->af_mode : 3u;
    const uint8_t awb_mode = (settings && settings->awb_mode <= 8u) ? settings->awb_mode : 1u;
    const uint8_t intent = 3u; /* RECORD */
    const uint8_t ctrl_mode = 1u;
    const uint8_t flash_mode = 0u;
    const int32_t crop_region[4] = {0, 0, static_cast<int32_t>(cam_crop_w), static_cast<int32_t>(cam_crop_h)};
    const int32_t slowmo_mod = DIJUN_XIAOMI_APP_MODULE_SLOWMO;

    uint32_t tags[16] = {
        DIJUN_ANDROID_CONTROL_AE_MODE,
        DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE,
        DIJUN_ANDROID_CONTROL_AF_MODE,
        DIJUN_ANDROID_CONTROL_AWB_MODE,
        DIJUN_ANDROID_CONTROL_CAPTURE_INTENT,
        DIJUN_ANDROID_CONTROL_MODE,
        DIJUN_ANDROID_FLASH_MODE,
        DIJUN_ANDROID_SCALER_CROP_REGION,
    };
    uint8_t types[16] = {0u, 1u, 0u, 0u, 0u, 0u, 0u, 1u};
    uint32_t counts[16] = {1u, 2u, 1u, 1u, 1u, 1u, 1u, 4u};
    const void *datas[16] = {
        &ae_mode, fps_range, &af_mode, &awb_mode, &intent, &ctrl_mode, &flash_mode, crop_region
    };
    size_t tag_cnt = 8u;
    uint32_t vt_id = 0u;
    if (ResolveVendorTagTyped("app_module", "xiaomi.app.module", 1, &vt_id)) {
        tags[tag_cnt] = vt_id;
        types[tag_cnt] = 1u;
        counts[tag_cnt] = 1u;
        datas[tag_cnt] = &slowmo_mod;
        ++tag_cnt;
    }
    for (size_t i = 1u; i < tag_cnt; ++i) {
        const uint32_t kt = tags[i];
        const uint8_t ky = types[i];
        const uint32_t kc = counts[i];
        const void *kd = datas[i];
        size_t j = i;
        while (j > 0u && tags[j - 1u] > kt) {
            tags[j] = tags[j - 1u];
            types[j] = types[j - 1u];
            counts[j] = counts[j - 1u];
            datas[j] = datas[j - 1u];
            --j;
        }
        tags[j] = kt;
        types[j] = ky;
        counts[j] = kc;
        datas[j] = kd;
    }
    const size_t meta_len = dijun_android_meta_build_simple(meta_blob, sizeof(meta_blob), tags, types, counts, datas, tag_cnt);

    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;

    int attr_fds[DIJUN_HFR_MAX_BATCH_SIZE];
    int64_t batch_bids[DIJUN_HFR_MAX_BATCH_SIZE];
    size_t alloc_slots[DIJUN_HFR_MAX_BATCH_SIZE];
    bool used_pool_slots[DIJUN_HFR_MAX_BATCH_SIZE];
    bool send_hbm_empty[DIJUN_HFR_MAX_BATCH_SIZE];
    bool req_has_prev[DIJUN_HFR_MAX_BATCH_SIZE];
    size_t prev_alloc_slots[DIJUN_HFR_MAX_BATCH_SIZE];
    int64_t prev_bids[DIJUN_HFR_MAX_BATCH_SIZE];
    for (uint32_t i = 0u; i < DIJUN_HFR_MAX_BATCH_SIZE; ++i) {
        attr_fds[i] = -1;
        batch_bids[i] = 0LL;
        alloc_slots[i] = DIJUN_AIDL_MAX_HBM_POOL;
        used_pool_slots[i] = false;
        send_hbm_empty[i] = false;
        req_has_prev[i] = false;
        prev_alloc_slots[i] = DIJUN_AIDL_MAX_HBM_POOL;
        prev_bids[i] = 0LL;
    }
    auto close_attr_fds = [&]() {
        for (uint32_t i = 0u; i < DIJUN_HFR_MAX_BATCH_SIZE; ++i) {
            if (attr_fds[i] >= 0) {
                close(attr_fds[i]);
                attr_fds[i] = -1;
            }
        }
    };
    auto release_batch_slots_locked = [&](uint32_t from_i) {
        for (uint32_t i = from_i; i < batch_count; ++i) {
            if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL &&
                hbm_pool_[alloc_slots[i]].in_use &&
                hbm_pool_[alloc_slots[i]].buffer_id == batch_bids[i]) {
                hbm_pool_[alloc_slots[i]].checked_out = false;
            }
            if (prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL &&
                hbm_pool_[prev_alloc_slots[i]].in_use &&
                hbm_pool_[prev_alloc_slots[i]].buffer_id == prev_bids[i]) {
                hbm_pool_[prev_alloc_slots[i]].checked_out = false;
            }
        }
    };
    auto clear_batch_inflight_locked = [&](uint32_t from_i) {
        for (uint32_t i = from_i; i < batch_count; ++i) {
            for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
                if (inflight_frames_[s].active &&
                    inflight_frames_[s].frame_number == base_frame_number + i &&
                    (inflight_frames_[s].stream_id == stream_id ||
                     (req_has_prev[i] && inflight_frames_[s].stream_id == DIJUN_AIDL_STREAM_PREVIEW))) {
                    if (inflight_frames_[s].release_fence_fd >= 0) {
                        close(inflight_frames_[s].release_fence_fd);
                        inflight_frames_[s].release_fence_fd = -1;
                    }
                    inflight_frames_[s].active = false;
                }
            }
        }
    };

    /* Check HBM / IAllocator pool availability so real XRING OS4 silicon NEVER receives fake memfds */
    bool has_stream_hbm_pool = false;
    bool has_prev_hbm_pool = false;
    pthread_mutex_lock(&mu_);
    if (base_frame_number < session_next_hal_fn_) {
        base_frame_number = session_next_hal_fn_;
    }
    if (base_frame_number == 0u) base_frame_number = 1u;
    session_next_hal_fn_ = base_frame_number + batch_count;
    for (size_t p = 0u; p < DIJUN_AIDL_MAX_HBM_POOL; ++p) {
        if (!hbm_pool_[p].in_use) continue;
        if (hbm_pool_[p].stream_id == stream_id) has_stream_hbm_pool = true;
        if (hbm_pool_[p].stream_id == DIJUN_AIDL_STREAM_PREVIEW) has_prev_hbm_pool = true;
    }
    if (!use_hbm_mode) {
        for (uint32_t i = 0u; i < batch_count; ++i) {
            for (size_t p = 0u; p < DIJUN_AIDL_MAX_HBM_POOL; ++p) {
                if (hbm_pool_[p].in_use && hbm_pool_[p].stream_id == stream_id &&
                    hbm_pool_[p].is_alloc_slot && !hbm_pool_[p].checked_out &&
                    hbm_pool_[p].has_raw_ints && hbm_pool_[p].dmabuf_fd >= 0 && hbm_pool_[p].attr_fd >= 0) {
                    hbm_pool_[p].checked_out = true;
                    alloc_slots[i] = p;
                    batch_bids[i] = hbm_pool_[p].buffer_id;
                    used_pool_slots[i] = true;
                    break;
                }
            }
            if (has_preview_stream && stream_id == DIJUN_AIDL_STREAM_VIDEO &&
                active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                hplan.reqs[i].include_preview) {
                for (size_t p = 0u; p < DIJUN_AIDL_MAX_HBM_POOL; ++p) {
                    if (hbm_pool_[p].in_use && hbm_pool_[p].stream_id == DIJUN_AIDL_STREAM_PREVIEW &&
                        hbm_pool_[p].is_alloc_slot && !hbm_pool_[p].checked_out &&
                        hbm_pool_[p].has_raw_ints && hbm_pool_[p].dmabuf_fd >= 0 && hbm_pool_[p].attr_fd >= 0) {
                        hbm_pool_[p].checked_out = true;
                        prev_alloc_slots[i] = p;
                        prev_bids[i] = hbm_pool_[p].buffer_id;
                        req_has_prev[i] = true;
                        break;
                    }
                }
            }
        }
    }
    pthread_mutex_unlock(&mu_);

    struct dijun_aidl_parcel_buf req{}, rep{};
    dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
    dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);

    bool ok = dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR) &&
              dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(batch_count));

    for (uint32_t i = 0u; ok && i < batch_count; ++i) {
        struct dijun_xring_private_handle xph{};
        const struct dijun_xring_private_handle *send_ph = nullptr;
        struct dijun_xring_private_handle prev_xph{};
        const struct dijun_xring_private_handle *prev_send_ph = nullptr;

        if (use_hbm_mode && has_stream_hbm_pool) {
            send_hbm_empty[i] = true;
            batch_bids[i] = 0LL;
            send_ph = nullptr;
            if (has_preview_stream && has_prev_hbm_pool &&
                stream_id == DIJUN_AIDL_STREAM_VIDEO &&
                active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                hplan.reqs[i].include_preview) {
                req_has_prev[i] = true;
                prev_bids[i] = 0LL;
                prev_send_ph = nullptr;
            }
        } else if (used_pool_slots[i]) {
            pthread_mutex_lock(&mu_);
            const HbmBufferSlot &asl = hbm_pool_[alloc_slots[i]];
            if (!asl.hal_cached) {
                memset(&xph, 0, sizeof(xph));
                xph.version = DIJUN_XRING_HANDLE_VERSION;
                xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                xph.share_fd = asl.dmabuf_fd;
                xph.attr_fd = asl.attr_fd;
                memcpy(&xph.magic, asl.raw_ints, sizeof(asl.raw_ints));
                send_ph = &xph;
            } else {
                send_ph = nullptr;
            }
            if (req_has_prev[i] && prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) {
                const HbmBufferSlot &psl = hbm_pool_[prev_alloc_slots[i]];
                if (!psl.hal_cached) {
                    memset(&prev_xph, 0, sizeof(prev_xph));
                    prev_xph.version = DIJUN_XRING_HANDLE_VERSION;
                    prev_xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                    prev_xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                    prev_xph.share_fd = psl.dmabuf_fd;
                    prev_xph.attr_fd = psl.attr_fd;
                    memcpy(&prev_xph.magic, psl.raw_ints, sizeof(psl.raw_ints));
                    prev_send_ph = &prev_xph;
                }
            }
            pthread_mutex_unlock(&mu_);
        } else {
            uint64_t attr_size = 0ULL;
            attr_fds[i] = dijun_aidl_create_xring_attr_fd("dijun_hfr_meta", 0x00020103ULL, &attr_size);
            if (attr_fds[i] < 0) {
                ok = false;
                break;
            }
            pthread_mutex_lock(&mu_);
            batch_bids[i] = static_cast<int64_t>(next_buffer_id_++);
            pthread_mutex_unlock(&mu_);
            dijun_aidl_fill_xring_private_handle(
                &xph, dmabuf_fds[i], attr_fds[i], attr_size,
                eff_w, eff_h, eff_stride, static_cast<uint32_t>(eff_fmt), eff_bytes);
            send_ph = &xph;
        }

        if (wait_timeout_ms > 0u) {
            pthread_mutex_lock(&mu_);
            int slot_idx = -1;
            int prev_slot_idx = -1;
            for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
                if (!inflight_frames_[s].active) {
                    if (slot_idx < 0) {
                        slot_idx = static_cast<int>(s);
                    } else if (req_has_prev[i] && prev_slot_idx < 0) {
                        prev_slot_idx = static_cast<int>(s);
                        break;
                    } else if (!req_has_prev[i]) {
                        break;
                    }
                }
            }
            if (slot_idx < 0 || (req_has_prev[i] && prev_slot_idx < 0)) {
                pthread_mutex_unlock(&mu_);
                ok = false;
                break;
            }
            if (inflight_frames_[slot_idx].release_fence_fd >= 0) {
                close(inflight_frames_[slot_idx].release_fence_fd);
            }
            memset(&inflight_frames_[slot_idx], 0, sizeof(inflight_frames_[slot_idx]));
            inflight_frames_[slot_idx].release_fence_fd = -1;
            inflight_frames_[slot_idx].active = true;
            inflight_frames_[slot_idx].frame_number = base_frame_number + i;
            inflight_frames_[slot_idx].stream_id = stream_id;
            inflight_frames_[slot_idx].buffer_id = batch_bids[i];
            inflight_frames_[slot_idx].delivered_buffer_id = batch_bids[i];
            if (req_has_prev[i] && prev_slot_idx >= 0) {
                if (inflight_frames_[prev_slot_idx].release_fence_fd >= 0) {
                    close(inflight_frames_[prev_slot_idx].release_fence_fd);
                }
                memset(&inflight_frames_[prev_slot_idx], 0, sizeof(inflight_frames_[prev_slot_idx]));
                inflight_frames_[prev_slot_idx].release_fence_fd = -1;
                inflight_frames_[prev_slot_idx].active = true;
                inflight_frames_[prev_slot_idx].auto_release_pool_slot = true;
                inflight_frames_[prev_slot_idx].frame_number = base_frame_number + i;
                inflight_frames_[prev_slot_idx].stream_id = DIJUN_AIDL_STREAM_PREVIEW;
                inflight_frames_[prev_slot_idx].buffer_id = prev_bids[i];
                inflight_frames_[prev_slot_idx].delivered_buffer_id = prev_bids[i];
            }
            pthread_mutex_unlock(&mu_);
        }

        size_t req_sp = 0u;
        ok = ok &&
             dijun_aidl_parcel_write_i32(&req, 1) && /* non-null CaptureRequest[i] */
             dijun_aidl_parcel_begin_parcelable(&req, &req_sp) &&
             dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(base_frame_number + i)) &&
             dijun_aidl_parcel_write_i64(&req, 0LL) &&
             dijun_aidl_parcel_write_i32(&req, 1) &&
             write_camera_metadata_parcelable(&req, (i == 0u) ? meta_blob : nullptr, (i == 0u) ? meta_len : 0u) &&
             dijun_aidl_parcel_write_i32(&req, 1) &&
             write_stream_buffer_parcelable_xring(&req, -1, 0LL, nullptr) &&
             dijun_aidl_parcel_write_i32(&req, 0) &&
             dijun_aidl_parcel_write_i32(&req, 0) &&
             dijun_aidl_parcel_write_i32(&req, req_has_prev[i] ? 2 : 1) &&
             dijun_aidl_parcel_write_i32(&req, 1) &&
             write_stream_buffer_parcelable_xring(&req, stream_id, batch_bids[i], send_ph) &&
             (!req_has_prev[i] ||
              (dijun_aidl_parcel_write_i32(&req, 1) &&
               write_stream_buffer_parcelable_xring(&req, DIJUN_AIDL_STREAM_PREVIEW, prev_bids[i], prev_send_ph))) &&
             dijun_aidl_parcel_write_i32(&req, 0) &&
             dijun_aidl_parcel_end_parcelable(&req, req_sp);
    }
    ok = ok && dijun_aidl_parcel_write_i32(&req, 0); /* cachesToRemove = 0 */

    if (!ok) {
        close_attr_fds();
        pthread_mutex_lock(&mu_);
        clear_batch_inflight_locked(0u);
        release_batch_slots_locked(0u);
        pthread_mutex_unlock(&mu_);
        active_transact_deferred_ = nullptr;
        pthread_mutex_unlock(&io_mu_);
        DispatchDeferredCallbacks(&deferred);
        return -ENOSPC;
    }

    int rc = binder_ops_.transact(sh, DIJUN_AIDL_TX_SESS_PROC_REQ, kBinderFlagAcceptFds, &req, &rep, binder_ctx_);
    close_attr_fds();

    int32_t exc = 0, serr = 0, num_proc = 0;
    if (rc == 0) {
        if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
            !dijun_aidl_parcel_read_i32(&rep, &num_proc) || num_proc <= 0) {
            rc = -EIO;
        }
    }

    if (rc == 0) {
        pthread_mutex_lock(&mu_);
        for (uint32_t i = 0u; i < batch_count; ++i) {
            if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL &&
                hbm_pool_[alloc_slots[i]].in_use &&
                hbm_pool_[alloc_slots[i]].buffer_id == batch_bids[i]) {
                hbm_pool_[alloc_slots[i]].hal_cached = true;
            }
            if (prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL &&
                hbm_pool_[prev_alloc_slots[i]].in_use &&
                hbm_pool_[prev_alloc_slots[i]].buffer_id == prev_bids[i]) {
                hbm_pool_[prev_alloc_slots[i]].hal_cached = true;
            }
        }
        ++diag_.hfr_batches_submitted;
        diag_.hfr_frames_batched += static_cast<uint32_t>(num_proc);
        diag_.capture_requests_sent += static_cast<uint32_t>(num_proc);
        ++hfr_batch_index_;
        if (wait_timeout_ms == 0u) {
            release_batch_slots_locked(0u);
        }
        pthread_mutex_unlock(&mu_);
        if (out_num_processed) *out_num_processed = static_cast<uint32_t>(num_proc);
    } else {
        pthread_mutex_lock(&mu_);
        if (wait_timeout_ms > 0u) clear_batch_inflight_locked(0u);
        release_batch_slots_locked(0u);
        pthread_mutex_unlock(&mu_);
    }

    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);

    if (rc == 0 && wait_timeout_ms > 0u) {
        bool trigger_fb = false;
        int first_err = 0;
        for (uint32_t i = 0u; i < batch_count; ++i) {
            int64_t deliv_bid = 0LL;
            int rel_fence = -1;
            int wrc = WaitForFrameCompletion(
                base_frame_number + i, stream_id, wait_timeout_ms, &deliv_bid, &rel_fence);
            if (wrc == 0 && rel_fence >= 0) {
                int frc = wait_release_fence_fd(rel_fence, 500u);
                close(rel_fence);
                rel_fence = -1;
                if (frc != 0) wrc = frc;
            } else if (rel_fence >= 0) {
                close(rel_fence);
                rel_fence = -1;
            }
            if (wrc == 0 && (used_pool_slots[i] || send_hbm_empty[i])) {
                const int64_t target_bid = (deliv_bid != 0LL) ? deliv_bid : batch_bids[i];
                int copy_rc = CopyDeliveredSlotToCallerFd(
                    target_bid, dmabuf_fds[i], eff_w, eff_h, eff_stride, eff_bytes, eff_fmt, true);
                if (copy_rc != 0) wrc = copy_rc;
            }
            pthread_mutex_lock(&mu_);
            if (wrc == 0) {
                ++diag_.frames_delivered_ok;
            }
            if (deliv_bid != 0LL) {
                for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                    if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == deliv_bid) {
                        hbm_pool_[pi].checked_out = false;
                        break;
                    }
                }
            }
            if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL &&
                hbm_pool_[alloc_slots[i]].in_use &&
                hbm_pool_[alloc_slots[i]].buffer_id == batch_bids[i]) {
                hbm_pool_[alloc_slots[i]].checked_out = false;
            }
            if (req_has_prev[i]) {
                bool prev_still_pending = false;
                for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
                    if (inflight_frames_[s].active &&
                        inflight_frames_[s].frame_number == base_frame_number + i &&
                        inflight_frames_[s].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
                        /* b000046 R1 (P0): Never force-clear active or checked_out on
                         * split callbacks (wrc == 0 && !buffer_delivered); let
                         * HandleCallbackInternal release upon PREVIEW delivery. */
                        if (wrc == 0 && !inflight_frames_[s].buffer_delivered) {
                            prev_still_pending = true;
                            continue;
                        }
                        const int64_t pbid = inflight_frames_[s].delivered_buffer_id
                                                 ? inflight_frames_[s].delivered_buffer_id
                                                 : inflight_frames_[s].buffer_id;
                        if (pbid != 0LL) {
                            for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                                if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == pbid) {
                                    hbm_pool_[pi].checked_out = false;
                                    break;
                                }
                            }
                        }
                        if (inflight_frames_[s].release_fence_fd >= 0) {
                            close(inflight_frames_[s].release_fence_fd);
                            inflight_frames_[s].release_fence_fd = -1;
                        }
                        inflight_frames_[s].active = false;
                    }
                }
                if (!prev_still_pending &&
                    prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[prev_alloc_slots[i]].in_use &&
                    hbm_pool_[prev_alloc_slots[i]].buffer_id == prev_bids[i]) {
                    hbm_pool_[prev_alloc_slots[i]].checked_out = false;
                }
            }
            if (RecordHfrFrameOutcomeLocked(active_op_mode, wrc)) {
                trigger_fb = true;
            }
            pthread_mutex_unlock(&mu_);
            if (wrc != 0) {
                first_err = wrc;
                pthread_mutex_lock(&mu_);
                clear_batch_inflight_locked(i + 1u);
                release_batch_slots_locked(i + 1u);
                pthread_mutex_unlock(&mu_);
                break;
            }
        }
        if (trigger_fb) {
            (void)TriggerHfrRuntimeFallbackTo60Fps();
        }
        return first_err;
    }
    return rc;
}

int Os4AidlHalBackend::SubmitConstrainedHighSpeedFrame(
    uint32_t frame_number,
    int32_t stream_id,
    int dmabuf_fd,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    uint32_t target_fps,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed,
    uint32_t wait_timeout_ms,
    bool allow_pipeline_overlap)
{
    if (out_num_processed) *out_num_processed = 0u;
    if (dmabuf_fd < 0 || stream_id <= 0) return -EINVAL;

    if (!IsConstrainedHighSpeedActive()) {
        return SubmitCaptureRequestEx(
            frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
            settings, wait_timeout_ms, out_num_processed);
    }

    const uint32_t eff_w = width ? width : 1920u;
    const uint32_t eff_h = height ? height : 1080u;
    const int32_t eff_fmt = hal_format ? hal_format : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    const uint32_t eff_stride = stride ? stride : eff_w;
    const uint32_t eff_bytes = (eff_stride * eff_h * 3u) / 2u;
    const uint32_t eff_wait_ms = wait_timeout_ms ? wait_timeout_ms : DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS;

    bool has_queued_hfr = false;
    size_t queued_pipe_cnt = 0u;
    bool overlap_latched_off = false;
    pthread_mutex_lock(&mu_);
    overlap_latched_off = hfr_overlap_latched_off_;
    if (preview_pipe_count_ > 0u &&
        preview_pipe_[preview_pipe_head_].active &&
        preview_pipe_[preview_pipe_head_].stream_id == stream_id) {
        has_queued_hfr = true;
        queued_pipe_cnt = preview_pipe_count_;
    }
    pthread_mutex_unlock(&mu_);

    if (has_queued_hfr &&
        (!allow_pipeline_overlap || overlap_latched_off || queued_pipe_cnt > DIJUN_HFR_MAX_BATCH_SIZE)) {
        int drc = DequeueCompletedFrame(
            dmabuf_fd, eff_wait_ms, nullptr, eff_w, eff_h, eff_stride, eff_bytes);
        if (drc == 0 && out_num_processed) *out_num_processed = 1u;
        pthread_mutex_lock(&mu_);
        const bool trigger_fb = RecordHfrFrameOutcomeLocked(diag_.active_op_mode, drc);
        pthread_mutex_unlock(&mu_);
        if (trigger_fb && TriggerHfrRuntimeFallbackTo60Fps() == 0) {
            return SubmitCaptureRequestEx(
                frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
                settings, wait_timeout_ms, out_num_processed);
        }
        return drc;
    }

    int erc = EnsureReady();
    if (erc != 0) return erc;

    pthread_mutex_lock(&mu_);
    const uint32_t sh = diag_.active_session_handle;
    const uint32_t active_sid = diag_.active_ohos_sensor_id;
    const uint32_t active_op_mode = diag_.active_op_mode;
    const uint32_t cam_crop_w = active_camera_w_ ? active_camera_w_ : 4096u;
    const uint32_t cam_crop_h = active_camera_h_ ? active_camera_h_ : 3072u;
    const float zoom_ratio = static_cast<float>(diag_.route_zoom_x100) / 100.0f;
    bool has_preview_stream = false;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
        if (configured_streams_[i].valid && configured_streams_[i].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
            has_preview_stream = true;
            break;
        }
    }
    pthread_mutex_unlock(&mu_);

    if (sh == 0u || active_op_mode != DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
        return SubmitCaptureRequestEx(
            frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
            settings, wait_timeout_ms, out_num_processed);
    }

    struct dijun_hfr_capability_plan hcap{};
    const bool cap_ok =
        (dijun_hfr_query_capability(active_sid, eff_w, eff_h, target_fps, false, &hcap) == 0 &&
         hcap.supported &&
         hcap.batch_size >= 2u && hcap.batch_size <= DIJUN_HFR_MAX_BATCH_SIZE);
    if (!cap_ok) {
        if (has_queued_hfr) {
            int drc = DequeueCompletedFrame(
                dmabuf_fd, eff_wait_ms, nullptr, eff_w, eff_h, eff_stride, eff_bytes);
            if (drc == 0 && out_num_processed) *out_num_processed = 1u;
            return drc;
        }
        return SubmitCaptureRequestEx(
            frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
            settings, wait_timeout_ms, out_num_processed);
    }

    /* b000046-r3 P0-B: Complete 3A metadata for compliant ConstrainedHighSpeed HFR batch
     * (req[0] carries full 3A + xiaomi.app.module=SLOWMO; req[1..3] carry empty metadata). */
    uint8_t meta_blob[1536];
    const uint8_t ae_antibanding = 3u;
    const int32_t ae_comp = 0;
    const uint8_t ae_lock = 0u;
    const uint8_t ae_mode = (settings && settings->ae_mode <= 5u) ? settings->ae_mode : 1u;
    const int32_t hfr_fps = static_cast<int32_t>(hcap.native_sensor_fps ? hcap.native_sensor_fps : 120u);
    const int32_t fps_range[2] = {hfr_fps, hfr_fps};
    const uint8_t ae_trigger = 0u;
    const uint8_t af_mode = (settings && settings->af_mode <= 4u) ? settings->af_mode : 3u;
    const uint8_t af_trigger = 0u;
    const uint8_t awb_lock = 0u;
    const uint8_t awb_mode = (settings && settings->awb_mode <= 8u) ? settings->awb_mode : 1u;
    const uint8_t intent = 3u;
    const uint8_t ctrl_mode = 1u;
    const uint8_t scene_mode = 0u;
    const uint8_t flash_mode = 0u;
    const int32_t crop_region[4] = {0, 0, static_cast<int32_t>(cam_crop_w), static_cast<int32_t>(cam_crop_h)};
    const int32_t slowmo_mod = DIJUN_XIAOMI_APP_MODULE_SLOWMO;

    constexpr size_t kMaxHfrTags = 24u;
    uint32_t tags[kMaxHfrTags] = {
        DIJUN_ANDROID_CONTROL_AE_ANTIBANDING_MODE,
        DIJUN_ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION,
        DIJUN_ANDROID_CONTROL_AE_LOCK,
        DIJUN_ANDROID_CONTROL_AE_MODE,
        DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE,
        DIJUN_ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER,
        DIJUN_ANDROID_CONTROL_AF_MODE,
        DIJUN_ANDROID_CONTROL_AF_TRIGGER,
        DIJUN_ANDROID_CONTROL_AWB_LOCK,
        DIJUN_ANDROID_CONTROL_AWB_MODE,
        DIJUN_ANDROID_CONTROL_CAPTURE_INTENT,
        DIJUN_ANDROID_CONTROL_MODE,
        DIJUN_ANDROID_CONTROL_SCENE_MODE,
        DIJUN_ANDROID_CONTROL_ZOOM_RATIO,
        DIJUN_ANDROID_FLASH_MODE,
        DIJUN_ANDROID_SCALER_CROP_REGION,
    };
    uint8_t types[kMaxHfrTags] = {0u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 2u, 0u, 1u};
    uint32_t counts[kMaxHfrTags] = {1u, 1u, 1u, 1u, 2u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 4u};
    const void *datas[kMaxHfrTags] = {
        &ae_antibanding, &ae_comp, &ae_lock, &ae_mode, fps_range, &ae_trigger,
        &af_mode, &af_trigger, &awb_lock, &awb_mode, &intent, &ctrl_mode,
        &scene_mode, &zoom_ratio, &flash_mode, crop_region,
    };
    size_t tag_cnt = 16u;
    uint32_t vt_id = 0u;
    if (ResolveVendorTagTyped("app_module", "xiaomi.app.module", 1, &vt_id)) {
        tags[tag_cnt] = vt_id;
        types[tag_cnt] = 1u;
        counts[tag_cnt] = 1u;
        datas[tag_cnt] = &slowmo_mod;
        ++tag_cnt;
    }
    for (size_t i = 1u; i < tag_cnt; ++i) {
        const uint32_t kt = tags[i];
        const uint8_t ky = types[i];
        const uint32_t kc = counts[i];
        const void *kd = datas[i];
        size_t j = i;
        while (j > 0u && tags[j - 1u] > kt) {
            tags[j] = tags[j - 1u];
            types[j] = types[j - 1u];
            counts[j] = counts[j - 1u];
            datas[j] = datas[j - 1u];
            --j;
        }
        tags[j] = kt;
        types[j] = ky;
        counts[j] = kc;
        datas[j] = kd;
    }
    const size_t meta_len = dijun_android_meta_build_simple(meta_blob, sizeof(meta_blob), tags, types, counts, datas, tag_cnt);

    auto submit_one_hfr_batch = [&](uint32_t req_fn, bool is_overlap_refill, uint32_t *batch_proc_out) -> int {
        if (batch_proc_out) *batch_proc_out = 0u;
        DeferredCbBatch deferred;
        pthread_mutex_lock(&io_mu_);
        active_transact_deferred_ = &deferred;

        if (!is_overlap_refill) {
            pthread_mutex_lock(&mu_);
            const bool need_drain = (preview_pipe_count_ > 0u);
            pthread_mutex_unlock(&mu_);
            if (need_drain) {
                DrainPreviewPipelineCoreIo(100u, true);
            }
        }

        size_t alloc_slots[DIJUN_HFR_MAX_BATCH_SIZE];
        int64_t batch_bids[DIJUN_HFR_MAX_BATCH_SIZE];
        bool req_has_prev[DIJUN_HFR_MAX_BATCH_SIZE];
        size_t prev_alloc_slots[DIJUN_HFR_MAX_BATCH_SIZE];
        int64_t prev_bids[DIJUN_HFR_MAX_BATCH_SIZE];
        for (uint32_t i = 0u; i < DIJUN_HFR_MAX_BATCH_SIZE; ++i) {
            alloc_slots[i] = DIJUN_AIDL_MAX_HBM_POOL;
            batch_bids[i] = 0LL;
            req_has_prev[i] = false;
            prev_alloc_slots[i] = DIJUN_AIDL_MAX_HBM_POOL;
            prev_bids[i] = 0LL;
        }

        pthread_mutex_lock(&mu_);
        if (diag_.active_session_handle != sh ||
            diag_.active_op_mode != DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED ||
            transport_dead_) {
            const bool is_dead = transport_dead_;
            pthread_mutex_unlock(&mu_);
#if defined(DIJUN_HOST_UNITTEST)
            invoke_host_hfr_early_exit_hook();
#endif
            active_transact_deferred_ = nullptr;
            pthread_mutex_unlock(&io_mu_);
            DispatchDeferredCallbacks(&deferred);
            return is_dead ? -EPIPE : -EAGAIN;
        }
        const bool use_hbm_mode = active_camera_hbm_;
        const uint32_t cur_batch_idx = hfr_batch_index_;
        struct dijun_hfr_batch_plan hplan{};
        if (dijun_hfr_plan_batch(req_fn ? req_fn : session_next_hal_fn_, cur_batch_idx, &hcap, &hplan) != 0 ||
            hplan.count < 2u || hplan.count > DIJUN_HFR_MAX_BATCH_SIZE) {
            pthread_mutex_unlock(&mu_);
            active_transact_deferred_ = nullptr;
            pthread_mutex_unlock(&io_mu_);
            DispatchDeferredCallbacks(&deferred);
            return -EAGAIN;
        }
        const uint32_t batch_count = hplan.count;
        size_t stream_pool_cnt = 0u;
        size_t stream_free_hbm = 0u;
        size_t stream_free_alloc = 0u;
        size_t prev_free_hbm = 0u;
        size_t prev_free_alloc = 0u;
        for (size_t p = 0u; p < DIJUN_AIDL_MAX_HBM_POOL; ++p) {
            if (!hbm_pool_[p].in_use) continue;
            if (hbm_pool_[p].stream_id == stream_id) {
                ++stream_pool_cnt;
                if (!hbm_pool_[p].checked_out) {
                    ++stream_free_hbm;
                    if (hbm_pool_[p].is_alloc_slot &&
                        hbm_pool_[p].has_raw_ints && hbm_pool_[p].dmabuf_fd >= 0 && hbm_pool_[p].attr_fd >= 0) {
                        ++stream_free_alloc;
                    }
                }
            } else if (hbm_pool_[p].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
                if (!hbm_pool_[p].checked_out) {
                    ++prev_free_hbm;
                    if (hbm_pool_[p].is_alloc_slot &&
                        hbm_pool_[p].has_raw_ints && hbm_pool_[p].dmabuf_fd >= 0 && hbm_pool_[p].attr_fd >= 0) {
                        ++prev_free_alloc;
                    }
                }
            }
        }
        size_t active_inflight_cnt = 0u;
        for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
            if (inflight_frames_[s].active) ++active_inflight_cnt;
        }
        uint32_t prev_reqs_needed = 0u;
        if (has_preview_stream && stream_id == DIJUN_AIDL_STREAM_VIDEO) {
            for (uint32_t i = 0u; i < batch_count; ++i) {
                if (hplan.reqs[i].include_preview) ++prev_reqs_needed;
            }
        }
        const bool pipe_has_room = (preview_pipe_count_ + batch_count <= DIJUN_AIDL_MAX_INFLIGHT_FRAMES);
        const bool inflight_has_room =
            (active_inflight_cnt + batch_count + prev_reqs_needed <= DIJUN_AIDL_MAX_INFLIGHT_FRAMES);
        const bool pool_ready =
            use_hbm_mode
                ? (stream_pool_cnt >= preview_pipe_count_ + batch_count &&
                   stream_free_hbm >= batch_count &&
                   (!is_overlap_refill ||
                    (stream_pool_cnt >= 2u * batch_count &&
                     stream_free_hbm >= batch_count &&
                     (prev_reqs_needed == 0u || prev_free_hbm >= prev_reqs_needed))))
                : (stream_free_alloc >= batch_count);
        if (!pipe_has_room || !inflight_has_room || !pool_ready) {
            pthread_mutex_unlock(&mu_);
            active_transact_deferred_ = nullptr;
            pthread_mutex_unlock(&io_mu_);
            DispatchDeferredCallbacks(&deferred);
            return -EAGAIN;
        }

        uint32_t base_fn = (req_fn >= session_next_hal_fn_) ? req_fn : session_next_hal_fn_;
        if (base_fn == 0u) base_fn = 1u;
        session_next_hal_fn_ = base_fn + batch_count;

        bool alloc_ok = true;
        for (uint32_t i = 0u; i < batch_count; ++i) {
            if (!use_hbm_mode) {
                bool found = false;
                for (size_t p = 0u; p < DIJUN_AIDL_MAX_HBM_POOL; ++p) {
                    if (hbm_pool_[p].in_use && hbm_pool_[p].stream_id == stream_id &&
                        hbm_pool_[p].is_alloc_slot && !hbm_pool_[p].checked_out &&
                        hbm_pool_[p].has_raw_ints && hbm_pool_[p].dmabuf_fd >= 0 && hbm_pool_[p].attr_fd >= 0) {
                        hbm_pool_[p].checked_out = true;
                        alloc_slots[i] = p;
                        batch_bids[i] = hbm_pool_[p].buffer_id;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    alloc_ok = false;
                    break;
                }
            }
            if (has_preview_stream && stream_id == DIJUN_AIDL_STREAM_VIDEO && hplan.reqs[i].include_preview) {
                if (use_hbm_mode && prev_free_hbm > 0u) {
                    req_has_prev[i] = true;
                    prev_bids[i] = 0LL;
                    --prev_free_hbm;
                } else if (!use_hbm_mode && prev_free_alloc > 0u) {
                    for (size_t p = 0u; p < DIJUN_AIDL_MAX_HBM_POOL; ++p) {
                        if (hbm_pool_[p].in_use && hbm_pool_[p].stream_id == DIJUN_AIDL_STREAM_PREVIEW &&
                            hbm_pool_[p].is_alloc_slot && !hbm_pool_[p].checked_out &&
                            hbm_pool_[p].has_raw_ints && hbm_pool_[p].dmabuf_fd >= 0 && hbm_pool_[p].attr_fd >= 0) {
                            hbm_pool_[p].checked_out = true;
                            prev_alloc_slots[i] = p;
                            prev_bids[i] = hbm_pool_[p].buffer_id;
                            req_has_prev[i] = true;
                            --prev_free_alloc;
                            break;
                        }
                    }
                }
            }
        }
        if (!alloc_ok) {
            for (uint32_t i = 0u; i < batch_count; ++i) {
                if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[alloc_slots[i]].checked_out = false;
                if (prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[prev_alloc_slots[i]].checked_out = false;
            }
        }
        pthread_mutex_unlock(&mu_);

        if (!alloc_ok) {
            active_transact_deferred_ = nullptr;
            pthread_mutex_unlock(&io_mu_);
            DispatchDeferredCallbacks(&deferred);
            return -EAGAIN;
        }

        struct dijun_aidl_parcel_buf req{}, rep{};
        dijun_aidl_parcel_init(&req, tx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);
        dijun_aidl_parcel_init(&rep, rx_buf_, DIJUN_AIDL_MAX_PARCEL_BYTES);

        bool ok = dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_SESSION_DESCRIPTOR) &&
                  dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(batch_count));

        for (uint32_t i = 0u; ok && i < batch_count; ++i) {
            struct dijun_xring_private_handle xph{};
            const struct dijun_xring_private_handle *send_ph = nullptr;
            struct dijun_xring_private_handle prev_xph{};
            const struct dijun_xring_private_handle *prev_send_ph = nullptr;

            pthread_mutex_lock(&mu_);
            if (!use_hbm_mode && alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) {
                const HbmBufferSlot &asl = hbm_pool_[alloc_slots[i]];
                if (!asl.hal_cached) {
                    memset(&xph, 0, sizeof(xph));
                    xph.version = DIJUN_XRING_HANDLE_VERSION;
                    xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                    xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                    xph.share_fd = asl.dmabuf_fd;
                    xph.attr_fd = asl.attr_fd;
                    memcpy(&xph.magic, asl.raw_ints, sizeof(asl.raw_ints));
                    send_ph = &xph;
                }
            }
            if (!use_hbm_mode && req_has_prev[i] && prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) {
                const HbmBufferSlot &psl = hbm_pool_[prev_alloc_slots[i]];
                if (!psl.hal_cached) {
                    memset(&prev_xph, 0, sizeof(prev_xph));
                    prev_xph.version = DIJUN_XRING_HANDLE_VERSION;
                    prev_xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                    prev_xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                    prev_xph.share_fd = psl.dmabuf_fd;
                    prev_xph.attr_fd = psl.attr_fd;
                    memcpy(&prev_xph.magic, psl.raw_ints, sizeof(psl.raw_ints));
                    prev_send_ph = &prev_xph;
                }
            }
            int slot_idx = -1;
            int prev_slot_idx = -1;
            for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
                if (!inflight_frames_[s].active) {
                    if (slot_idx < 0) slot_idx = static_cast<int>(s);
                    else if (req_has_prev[i] && prev_slot_idx < 0) { prev_slot_idx = static_cast<int>(s); break; }
                    else if (!req_has_prev[i]) break;
                }
            }
            if (slot_idx < 0 || (req_has_prev[i] && prev_slot_idx < 0)) {
                pthread_mutex_unlock(&mu_);
                ok = false;
                break;
            }
            if (inflight_frames_[slot_idx].release_fence_fd >= 0) close(inflight_frames_[slot_idx].release_fence_fd);
            memset(&inflight_frames_[slot_idx], 0, sizeof(inflight_frames_[slot_idx]));
            inflight_frames_[slot_idx].release_fence_fd = -1;
            inflight_frames_[slot_idx].active = true;
            inflight_frames_[slot_idx].frame_number = base_fn + i;
            inflight_frames_[slot_idx].stream_id = stream_id;
            inflight_frames_[slot_idx].buffer_id = batch_bids[i];
            inflight_frames_[slot_idx].delivered_buffer_id = batch_bids[i];
            if (req_has_prev[i] && prev_slot_idx >= 0) {
                if (inflight_frames_[prev_slot_idx].release_fence_fd >= 0) close(inflight_frames_[prev_slot_idx].release_fence_fd);
                memset(&inflight_frames_[prev_slot_idx], 0, sizeof(inflight_frames_[prev_slot_idx]));
                inflight_frames_[prev_slot_idx].release_fence_fd = -1;
                inflight_frames_[prev_slot_idx].active = true;
                inflight_frames_[prev_slot_idx].auto_release_pool_slot = true;
                inflight_frames_[prev_slot_idx].frame_number = base_fn + i;
                inflight_frames_[prev_slot_idx].stream_id = DIJUN_AIDL_STREAM_PREVIEW;
                inflight_frames_[prev_slot_idx].buffer_id = prev_bids[i];
                inflight_frames_[prev_slot_idx].delivered_buffer_id = prev_bids[i];
            }
            pthread_mutex_unlock(&mu_);

            size_t req_sp = 0u;
            ok = ok &&
                 dijun_aidl_parcel_write_i32(&req, 1) &&
                 dijun_aidl_parcel_begin_parcelable(&req, &req_sp) &&
                 dijun_aidl_parcel_write_i32(&req, static_cast<int32_t>(base_fn + i)) &&
                 dijun_aidl_parcel_write_i64(&req, 0LL) &&
                 dijun_aidl_parcel_write_i32(&req, 1) &&
                 write_camera_metadata_parcelable(&req, (i == 0u) ? meta_blob : nullptr, (i == 0u) ? meta_len : 0u) &&
                 dijun_aidl_parcel_write_i32(&req, 1) &&
                 write_stream_buffer_parcelable_xring(&req, -1, 0LL, nullptr) &&
                 dijun_aidl_parcel_write_i32(&req, 0) &&
                 dijun_aidl_parcel_write_i32(&req, 0) &&
                 dijun_aidl_parcel_write_i32(&req, req_has_prev[i] ? 2 : 1) &&
                 dijun_aidl_parcel_write_i32(&req, 1) &&
                 write_stream_buffer_parcelable_xring(&req, stream_id, batch_bids[i], send_ph) &&
                 (!req_has_prev[i] ||
                  (dijun_aidl_parcel_write_i32(&req, 1) &&
                   write_stream_buffer_parcelable_xring(&req, DIJUN_AIDL_STREAM_PREVIEW, prev_bids[i], prev_send_ph))) &&
                 dijun_aidl_parcel_write_i32(&req, 0) &&
                 dijun_aidl_parcel_end_parcelable(&req, req_sp);
        }
        ok = ok && dijun_aidl_parcel_write_i32(&req, 0);

        int rc = ok ? binder_ops_.transact(sh, DIJUN_AIDL_TX_SESS_PROC_REQ, kBinderFlagAcceptFds, &req, &rep, binder_ctx_)
                    : -ENOSPC;
        int32_t exc = 0, serr = 0, num_proc = 0;
        if (rc == 0) {
            if (!dijun_aidl_parcel_read_status_header(&rep, &exc, &serr) || exc != 0 ||
                !dijun_aidl_parcel_read_i32(&rep, &num_proc) || num_proc <= 0) {
                rc = -EIO;
            }
        }

        if (rc == 0) {
            const uint32_t accepted =
                (static_cast<uint32_t>(num_proc) < batch_count)
                    ? static_cast<uint32_t>(num_proc)
                    : batch_count;
            pthread_mutex_lock(&mu_);
            const bool had_inflight_before = (preview_pipe_count_ > 0u);
            for (uint32_t i = 0u; i < accepted; ++i) {
                if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL && hbm_pool_[alloc_slots[i]].in_use) {
                    hbm_pool_[alloc_slots[i]].hal_cached = true;
                }
                if (prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL && hbm_pool_[prev_alloc_slots[i]].in_use) {
                    hbm_pool_[prev_alloc_slots[i]].hal_cached = true;
                }
                const size_t tail = (preview_pipe_head_ + preview_pipe_count_) % DIJUN_AIDL_MAX_INFLIGHT_FRAMES;
                PreviewPipeEntry &pe = preview_pipe_[tail];
                memset(&pe, 0, sizeof(pe));
                pe.active = true;
                pe.frame_number = base_fn + i;
                pe.stream_id = stream_id;
                pe.req_buffer_id = batch_bids[i];
                pe.alloc_slot_idx = alloc_slots[i];
                pe.used_owned_alloc = (!use_hbm_mode && alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL);
                pe.send_hbm_empty = use_hbm_mode;
                pe.eff_w = eff_w;
                pe.eff_h = eff_h;
                pe.eff_stride = eff_stride;
                pe.eff_bytes = eff_bytes;
                pe.eff_fmt = eff_fmt;
                ++preview_pipe_count_;
            }
            /* Clean up any tail requests rejected by a partial Camera3 processCaptureRequest
             * acceptance (0 < num_proc < batch_count) so inflight/HBM slots NEVER leak or stall. */
            if (accepted < batch_count) {
                for (uint32_t i = accepted; i < batch_count; ++i) {
                    for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
                        if (inflight_frames_[s].active && inflight_frames_[s].frame_number == base_fn + i) {
                            if (inflight_frames_[s].release_fence_fd >= 0) {
                                close(inflight_frames_[s].release_fence_fd);
                                inflight_frames_[s].release_fence_fd = -1;
                            }
                            inflight_frames_[s].active = false;
                        }
                    }
                    if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[alloc_slots[i]].checked_out = false;
                    if (prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[prev_alloc_slots[i]].checked_out = false;
                }
                if (session_next_hal_fn_ == base_fn + batch_count) {
                    session_next_hal_fn_ = base_fn + accepted;
                }
                if (is_overlap_refill) {
                    hfr_overlap_latched_off_ = true;
                }
            }
            if (preview_pipe_count_ > diag_.preview_inflight_peak) {
                diag_.preview_inflight_peak = static_cast<uint32_t>(preview_pipe_count_);
            }
            ++diag_.hfr_batches_submitted;
            if (is_overlap_refill && had_inflight_before) {
                ++diag_.hfr_overlap_batches_submitted;
            }
            diag_.hfr_frames_batched += accepted;
            diag_.capture_requests_sent += accepted;
            ++hfr_batch_index_;
            pthread_mutex_unlock(&mu_);
            if (batch_proc_out) *batch_proc_out = accepted;
        } else {
            pthread_mutex_lock(&mu_);
            for (uint32_t i = 0u; i < batch_count; ++i) {
                for (size_t s = 0u; s < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++s) {
                    if (inflight_frames_[s].active && inflight_frames_[s].frame_number == base_fn + i) {
                        if (inflight_frames_[s].release_fence_fd >= 0) {
                            close(inflight_frames_[s].release_fence_fd);
                            inflight_frames_[s].release_fence_fd = -1;
                        }
                        inflight_frames_[s].active = false;
                    }
                }
                if (alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[alloc_slots[i]].checked_out = false;
                if (prev_alloc_slots[i] < DIJUN_AIDL_MAX_HBM_POOL) hbm_pool_[prev_alloc_slots[i]].checked_out = false;
            }
            if (is_transport_dead_err(rc)) SetTransportDeadLocked(true);
            pthread_mutex_unlock(&mu_);
        }

        active_transact_deferred_ = nullptr;
        pthread_mutex_unlock(&io_mu_);
        DispatchDeferredCallbacks(&deferred);
        return rc;
    };

    pthread_mutex_lock(&mu_);
    const bool overlap_allowed = allow_pipeline_overlap && !hfr_overlap_latched_off_;
    pthread_mutex_unlock(&mu_);

    auto handle_overlap_refill_rc = [&](int ov_rc) -> int {
        if (ov_rc == 0 || ov_rc == -EAGAIN) return 0;
        if (is_transport_dead_err(ov_rc)) {
            return ov_rc;
        }
        /* Non-dead rejection on double-buffered refill (e.g. HAL maxBuffers cap): latch off
         * overlap for this session cleanly instead of hammering processCaptureRequest 4x/batch. */
        pthread_mutex_lock(&mu_);
        hfr_overlap_latched_off_ = true;
        pthread_mutex_unlock(&mu_);
        dijun_cam_write_diag_line("hfr_overlap_backoff: rc=%d -> single-batch 0x0001", ov_rc);
        return 0;
    };

    if (!has_queued_hfr) {
        uint32_t first_np = 0u;
        int brc = submit_one_hfr_batch(frame_number, /*is_overlap_refill=*/false, &first_np);
        if (brc == -EAGAIN) {
            return SubmitCaptureRequestEx(
                frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
                settings, wait_timeout_ms, out_num_processed);
        }
        if (brc != 0) {
            pthread_mutex_lock(&mu_);
            const bool trigger_fb = RecordHfrFrameOutcomeLocked(active_op_mode, brc);
            pthread_mutex_unlock(&mu_);
            if (trigger_fb && TriggerHfrRuntimeFallbackTo60Fps() == 0) {
                return SubmitCaptureRequestEx(
                    frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
                    settings, wait_timeout_ms, out_num_processed);
            }
            return brc;
        }
        if (out_num_processed) *out_num_processed = first_np;
        if (overlap_allowed) {
            /* Double-buffer batch 1 behind batch 0 so ISP pipeline stays continuously fed [4..8]. */
            int ov_rc = submit_one_hfr_batch(0u, /*is_overlap_refill=*/true, nullptr);
            int fatal_ov = handle_overlap_refill_rc(ov_rc);
            if (fatal_ov != 0) return fatal_ov;
        }
    } else if (overlap_allowed && queued_pipe_cnt <= hcap.batch_size) {
        /* Proactively submit batch N+1 while batch N still has frames in flight, preventing
         * the period-4 [85ms, 16.66ms x 3] drain-to-zero bubble! */
        int ov_rc = submit_one_hfr_batch(0u, /*is_overlap_refill=*/true, nullptr);
        int fatal_ov = handle_overlap_refill_rc(ov_rc);
        if (fatal_ov != 0) return fatal_ov;
    }

    int drc = DequeueCompletedFrame(
        dmabuf_fd, eff_wait_ms, nullptr, eff_w, eff_h, eff_stride, eff_bytes);
    if (drc == 0 && out_num_processed && *out_num_processed == 0u) *out_num_processed = 1u;
    pthread_mutex_lock(&mu_);
    const bool trigger_fb = RecordHfrFrameOutcomeLocked(diag_.active_op_mode, drc);
    pthread_mutex_unlock(&mu_);
    if (trigger_fb && TriggerHfrRuntimeFallbackTo60Fps() == 0) {
        return SubmitCaptureRequestEx(
            frame_number, stream_id, dmabuf_fd, width, height, stride, hal_format,
            settings, wait_timeout_ms, out_num_processed);
    }
    return drc;
}

int Os4AidlHalBackend::CaptureStill(
    uint32_t still_kind,
    const struct dijun_isp_render_params *params,
    int dmabuf_fd,
    uint8_t *mapped_buf,
    size_t buf_bytes,
    uint32_t flash_flags,
    const struct dijun_cam_settings *settings,
    uint32_t *out_raw_w,
    uint32_t *out_raw_h,
    uint8_t *out_raw_cfa,
    float out_cc_gains[4],
    uint8_t *out_cc_valid,
    struct dijun_flash_converge_stats *out_fstats,
    size_t *out_blob_jpeg_len)
{
    if (out_raw_w) *out_raw_w = 0u;
    if (out_raw_h) *out_raw_h = 0u;
    if (out_raw_cfa) *out_raw_cfa = 3u;
    if (out_cc_valid) *out_cc_valid = 0u;
    if (out_fstats) memset(out_fstats, 0, sizeof(*out_fstats));
    if (out_blob_jpeg_len) *out_blob_jpeg_len = 0u;
    if (!params || dmabuf_fd < 0 || !mapped_buf || buf_bytes == 0u) return -EINVAL;

    (void)ReapExpiredDpsJobs(0ULL);
    const bool want_two_stage_dps =
        ((flash_flags & DIJUN_STILL_FLAG_DEFERRED_STAGE1) != 0u) ||
        (settings && settings->dps_stage_mode == 1u);

    /* Fast-fail immediately if transport is already dead: NEVER stall single-threaded
     * DijunCamServerCore::RunLoop in synchronous 2-3s EnsureReady()/ReconnectCoreIo()
     * respawn inside CaptureStill (which starves concurrent UpdateSettings past 3000ms). */
    if (__atomic_load_n(&transport_dead_atomic_, __ATOMIC_ACQUIRE) != 0) {
        pthread_mutex_lock(&mu_);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    pthread_mutex_lock(&mu_);
    if (transport_dead_ || IsLeasePeerBrokenLocked()) {
        SetTransportDeadLocked(true);
        ++diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&mu_);
        return -EPIPE;
    }
    pthread_mutex_unlock(&mu_);

    const bool is_raw16 = (still_kind == DIJUN_AIDL_STILL_RAW16);
    const bool is_night = (still_kind == DIJUN_AIDL_STILL_NIGHT);
    const uint64_t capture_t0_us = NowUs();
    const uint32_t capture_total_budget_ms =
        is_night ? DIJUN_AIDL_DEFAULT_NIGHT_STILL_TIMEOUT_MS : 10000u;
    const uint64_t capture_deadline_us =
        capture_t0_us + static_cast<uint64_t>(capture_total_budget_ms) * 1000ULL;
    const auto capture_rem_ms = [&]() -> uint32_t {
        return remaining_deadline_ms(NowUs(), capture_deadline_us);
    };

    /* Propagate capture_deadline_us explicitly into each io_mu_-serialized operation instead of
     * mutating active_transact_deadline_us_ unlocked across WaitForFrameCompletion (prevents
     * cross-thread LIFO deadline corruption / permanent expired-deadline leak). */
    {
        const uint32_t ready_rem = capture_rem_ms();
        if (ready_rem == 0u) return -ETIMEDOUT;
        int erc = EnsureReady(ready_rem, capture_deadline_us);
        if (erc != 0) return erc;
    }

    pthread_mutex_lock(&mu_);
    const uint32_t cur_sid = diag_.active_ohos_sensor_id;
    const bool sat_enabled = diag_.sat_0x9002_enabled;
    const LastStreamConfig prev_cfg = last_stream_cfg_;
    const bool is_front = (cur_sid == 1u || cur_sid == 5u || params->sensor_id == 1u || params->sensor_id == 5u);
    const uint32_t eff_op_mode = prev_cfg.valid ? prev_cfg.ohos_op_mode : (settings ? settings->operation_mode : 0u);
    const uint32_t raw_sid = prev_cfg.valid ? prev_cfg.ohos_sensor_id : params->sensor_id;
    const bool has_phys_wide = (SelectBestCameraIndexLocked(4u) < camera_count_);
    const bool has_phys_tele = (SelectBestCameraIndexLocked(3u) < camera_count_);
    const bool allow_shd_0x9004 = cfg_.allow_super_hd_0x9004 && !super_hd_0x9004_runtime_latched_off_;
    const bool gpm_upscale_ok = cfg_.highres_gpm_upscale_supported;
    const bool normal_hr_latched = normal_highres_8192_gpm_latched_off_;
    const bool night_sn_latched = night_supernight_latched_off_;
    const uint32_t cfg_tx_to_ms = cfg_.transact_timeout_ms;
    const uint32_t cfg_night_stage_ms = cfg_.night_supernight_stage_timeout_ms;
    const uint32_t cfg_night_reconn_ms = cfg_.night_reconnect_budget_ms;
    const bool highres_gpm_safe_fb = ShouldUseHighResGpmSafeFallback(
        is_front, eff_op_mode, params->width, params->height,
        is_raw16, allow_shd_0x9004, gpm_upscale_ok, normal_hr_latched);
    bool did_highres_gpm_safe_fb = highres_gpm_safe_fb;
    uint32_t eff_still_w = highres_gpm_safe_fb ? 4096u : params->width;
    uint32_t eff_still_h = highres_gpm_safe_fb ? 3072u : params->height;
    uint32_t eff_still_stride = highres_gpm_safe_fb ? eff_still_w : params->stride;
    const uint32_t route_still_op_mode = (highres_gpm_safe_fb && eff_op_mode == 14u) ? 1u : eff_op_mode;
    const uint32_t eff_sid = ResolveEffectiveOhosSensorId(
        raw_sid, route_still_op_mode, eff_still_w, eff_still_h, is_raw16, has_phys_wide, has_phys_tele);
    const uint8_t req_ultraraw_mode =
        is_raw16 ? ((settings && settings->ultraraw_mode != 0u)
                        ? settings->ultraraw_mode
                        : ((params->width >= 8000u && params->height >= 6000u)
                               ? static_cast<uint8_t>(DIJUN_ULTRARAW_MODE_14BIT_50MP)
                               : static_cast<uint8_t>(DIJUN_ULTRARAW_MODE_14BIT_12MP)))
                 : 0u;
    const bool expect_rear_sat_blob =
        !is_raw16 &&
        (IsRearSatStillBlobOpMode(is_front, eff_sid, route_still_op_mode, sat_enabled,
                                  eff_still_w, eff_still_h, is_raw16, allow_shd_0x9004,
                                  req_ultraraw_mode) ||
         (highres_gpm_safe_fb && !is_front && eff_still_w >= 4000u && eff_still_h >= 3000u));
    const int32_t target_stream = is_raw16 ? DIJUN_AIDL_STREAM_RAW16 : DIJUN_AIDL_STREAM_STILL;
    int32_t target_fmt = is_raw16
                             ? DIJUN_HAL_PIXEL_FMT_RAW16
                             : (expect_rear_sat_blob ? DIJUN_HAL_PIXEL_FMT_BLOB : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888);

    /* Ensure the required still/RAW16 stream is configured on the active session */
    bool need_reconfig = false;
    bool found_stream = false;
    bool has_active_video_stream = false;
    uint32_t active_sh = diag_.active_session_handle;
    uint32_t active_op_mode_now = diag_.active_op_mode;
    uint32_t vid_stream_w = 0u;
    uint32_t vid_stream_h = 0u;
    int32_t vid_stream_fmt = 0;
    uint32_t prev_stream_w = 0u;
    uint32_t prev_stream_h = 0u;
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
        if (configured_streams_[i].valid && configured_streams_[i].stream_id == DIJUN_AIDL_STREAM_PREVIEW) {
            prev_stream_w = configured_streams_[i].width;
            prev_stream_h = configured_streams_[i].height;
        }
        if (configured_streams_[i].valid && configured_streams_[i].stream_id == DIJUN_AIDL_STREAM_VIDEO &&
            (configured_streams_[i].format == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 ||
             configured_streams_[i].override_format == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 ||
             configured_streams_[i].format == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) &&
            configured_streams_[i].width >= 16u && configured_streams_[i].height >= 16u) {
            has_active_video_stream = true;
            vid_stream_w = configured_streams_[i].width;
            vid_stream_h = configured_streams_[i].height;
            vid_stream_fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
        }
        if (configured_streams_[i].valid &&
            configured_streams_[i].stream_id == target_stream &&
            (configured_streams_[i].format == target_fmt ||
             (!is_raw16 && active_op_mode_now == DIJUN_OS4_OPMODE_NORMAL &&
              !(eff_still_w >= 8000u && eff_still_h >= 6000u) &&
              configured_streams_[i].format == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888)) &&
            configured_streams_[i].width == eff_still_w &&
            configured_streams_[i].height == eff_still_h) {
            target_fmt = configured_streams_[i].format;
            found_stream = true;
        }
    }
    if (!found_stream || diag_.active_session_handle == 0u) {
        need_reconfig = true;
    }
    pthread_mutex_unlock(&mu_);

    if (is_raw16 && is_front) {
        return -ENOTSUP;
    }

    /* b000039 Track B2 + b000041 Track T4: During active 0x8004 video or 0x800D HFR slowmo
     * recording with streamId:2 (YCBCR_420_888), NEVER submit a bare single-output streamId:3
     * request (XrCamProvider rejects it with -EIO/-ENODEV) and NEVER drain/reconfig streamId:2.
     * Extract directly from the latest cached full-size streamId:2 frame (cold-start fallback
     * pulls one streamId:2 frame once if none has arrived yet). */
    const bool use_video_snap_path =
        (!is_raw16 && !expect_rear_sat_blob &&
         active_sh != 0u &&
         (active_op_mode_now == DIJUN_OS4_OPMODE_VIDEO_STD ||
          active_op_mode_now == DIJUN_OS4_OPMODE_HFR_SLOWMO) &&
         has_active_video_stream);
    if (use_video_snap_path) {
        const uint32_t eff_dst_stride = params->stride ? params->stride : params->width;
        int snap_rc = ExtractCachedVideoFrameToNv12(
            active_sh, params->width, params->height, eff_dst_stride, mapped_buf, buf_bytes);
        if (snap_rc == -ENOENT) {
            /* If the recording producer already has streamId:2 frames in flight, wait briefly
             * (<=100ms) for the next live frame to populate the cache without stealing/draining. */
            for (int wstep = 0; wstep < 20 && snap_rc == -ENOENT; ++wstep) {
                if (capture_rem_ms() == 0u) return -ETIMEDOUT;
                pthread_mutex_lock(&mu_);
                const bool vid_in_flight =
                    (preview_pipe_count_ > 0u &&
                     preview_pipe_[preview_pipe_head_].active &&
                     preview_pipe_[preview_pipe_head_].stream_id == DIJUN_AIDL_STREAM_VIDEO);
                const bool dead_now = transport_dead_;
                pthread_mutex_unlock(&mu_);
                if (!vid_in_flight || dead_now) break;
                struct timespec nap{0, 5000000L};
                nanosleep(&nap, nullptr);
                snap_rc = ExtractCachedVideoFrameToNv12(
                    active_sh, params->width, params->height, eff_dst_stride, mapped_buf, buf_bytes);
            }
        }
        if (snap_rc == -ENOENT) {
            /* Cold-start fallback (0 frames delivered since ConfigureStreams): pull 1 frame on
             * streamId:2 (never bare streamId:3!) into a correctly sized temp memfd so it caches. */
            const uint32_t v_rem = capture_rem_ms();
            if (v_rem == 0u) return -ETIMEDOUT;
            const uint32_t v_stride = vid_stream_w;
            const size_t v_bytes = static_cast<size_t>(v_stride) *
                                   (static_cast<size_t>(vid_stream_h) + static_cast<size_t>(vid_stream_h >> 1));
            int tmp_vfd = static_cast<int>(syscall(SYS_memfd_create, "dijun_vid_snap", MFD_CLOEXEC));
            if (tmp_vfd < 0) {
                return -errno;
            }
            if (ftruncate(tmp_vfd, static_cast<off_t>(v_bytes)) != 0) {
                int fe = -errno;
                close(tmp_vfd);
                return fe;
            }
            uint32_t v_proc = 0u;
            const uint32_t v_base_wait = cfg_.frame_wait_timeout_ms
                                             ? cfg_.frame_wait_timeout_ms
                                             : DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS;
            const uint32_t v_wait_ms = (v_rem < v_base_wait) ? v_rem : v_base_wait;
            int vrc = SubmitCaptureRequestEx(
                params->frame_number ? params->frame_number : 1u,
                DIJUN_AIDL_STREAM_VIDEO,
                tmp_vfd,
                vid_stream_w,
                vid_stream_h,
                v_stride,
                vid_stream_fmt,
                settings,
                v_wait_ms,
                &v_proc,
                nullptr,
                /*allow_async_pipe=*/false,
                /*emit_explicit_supernight_off=*/false,
                /*abs_deadline_us=*/capture_deadline_us);
            close(tmp_vfd);
            if (vrc != 0) {
                return vrc;
            }
            snap_rc = ExtractCachedVideoFrameToNv12(
                active_sh, params->width, params->height, eff_dst_stride, mapped_buf, buf_bytes);
        }
        if (snap_rc != 0) {
            return snap_rc;
        }
        if (dijun_nv12_check_stride_integrity(
                mapped_buf, buf_bytes, params->width, params->height, eff_dst_stride,
                prev_stream_w, prev_stream_h) != 0) {
            pthread_mutex_lock(&mu_);
            ++diag_.still_yuv_stride_rejects;
            LatchFailLocked(DIJUN_AIDL_STAGE_STILL_CAPTURE, -EBADMSG, "video_snap_yuv_stride_rejected");
            pthread_mutex_unlock(&mu_);
            return -EBADMSG;
        }
        pthread_mutex_lock(&mu_);
        ++diag_.still_captures_ok;
        const struct dijun_hw_result_meta vhwm = latest_hw_meta_;
        pthread_mutex_unlock(&mu_);
        if (out_fstats) {
            out_fstats->converged_exposure_us = vhwm.valid && vhwm.exposure_us ? vhwm.exposure_us : params->exposure_us;
            out_fstats->converged_iso_gain = vhwm.valid && vhwm.iso_gain ? vhwm.iso_gain : params->iso_gain;
            out_fstats->ae_converged = 1u;
            out_fstats->highres_gpm_safe_fallback = 0u;
            dijun_cam_measure_nv12_luma_stats(
                mapped_buf, params->width, params->height, eff_dst_stride,
                &out_fstats->mean_y, &out_fstats->clip245_pct);
        }
        return 0;
    }

    if (need_reconfig) {
        if (capture_rem_ms() == 0u) return -ETIMEDOUT;
        const uint32_t sid = prev_cfg.valid ? prev_cfg.ohos_sensor_id : params->sensor_id;
        const uint32_t pw = prev_cfg.valid ? prev_cfg.preview_w : 1920u;
        const uint32_t ph = prev_cfg.valid ? prev_cfg.preview_h : 1080u;
        const int32_t pfmt = prev_cfg.valid ? prev_cfg.preview_ohos_fmt : 24;
        const uint32_t raw_opm = prev_cfg.valid ? prev_cfg.ohos_op_mode : (settings ? settings->operation_mode : 0u);
        const uint32_t opm = (is_night && !is_raw16 && night_sn_latched) ? 1u : raw_opm;
        prev_stream_w = pw;
        prev_stream_h = ph;
        int crc = ConfigureStreamsWithDeadline(
            sid, pw, ph, pfmt,
            prev_cfg.valid ? prev_cfg.video_w : 0u,
            prev_cfg.valid ? prev_cfg.video_h : 0u,
            prev_cfg.valid ? prev_cfg.video_ohos_fmt : 0,
            params->width, params->height,
            opm,
            prev_cfg.valid ? prev_cfg.hdr_vivid_p010 : false,
            nullptr, 0u, nullptr,
            /*include_raw16_stream=*/is_raw16,
            prev_cfg.valid ? prev_cfg.fps_min : 0,
            prev_cfg.valid ? prev_cfg.fps_max : 0,
            req_ultraraw_mode,
            capture_deadline_us);
        if (crc != 0) {
            return (is_raw16 && crc != -ETIMEDOUT) ? -ENOTSUP : crc;
        }
        /* Re-read actual configured still stream format & dims after ConfigureStreams */
        pthread_mutex_lock(&mu_);
        for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
            if (configured_streams_[i].valid && configured_streams_[i].stream_id == target_stream) {
                target_fmt = configured_streams_[i].format;
                if (configured_streams_[i].width > 0u && configured_streams_[i].height > 0u) {
                    eff_still_w = configured_streams_[i].width;
                    eff_still_h = configured_streams_[i].height;
                    if (eff_still_w != params->width || eff_still_h != params->height) {
                        eff_still_stride = eff_still_w;
                    }
                }
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    /* Drain active preview pipeline before committing still capture (clamped to unified deadline) */
    {
        const uint32_t drain_rem = capture_rem_ms();
        if (drain_rem == 0u) return -ETIMEDOUT;
        (void)DrainPreviewPipeline((drain_rem < 250u) ? drain_rem : 250u);
    }

    const bool skip_night_stage1 = (is_night && !is_raw16 && night_sn_latched);
    const uint32_t night_stage1_ms =
        cfg_night_stage_ms ? cfg_night_stage_ms : DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS;
    const uint32_t latched_night_wait_ms =
        (cfg_night_stage_ms > 0u && cfg_night_stage_ms < DIJUN_AIDL_DEFAULT_STILL_TIMEOUT_MS)
            ? cfg_night_stage_ms
            : DIJUN_AIDL_DEFAULT_STILL_TIMEOUT_MS;
    const uint32_t wait_ms = skip_night_stage1
                                 ? latched_night_wait_ms
                                 : (is_night ? night_stage1_ms : DIJUN_AIDL_DEFAULT_STILL_TIMEOUT_MS);
    struct dijun_cam_settings night_settings_copy{};
    const struct dijun_cam_settings *eff_still_settings = settings;
    if (is_night) {
        if (settings) {
            night_settings_copy = *settings;
        }
        /* When SuperNight was latched off after a prior Darkroom stall/-EIO/-EPIPE,
         * skip Stage-1 and shoot clean 0x9002 PHOTO directly (zero 5s stall / provider churn). */
        night_settings_copy.operation_mode = skip_night_stage1 ? 1u : 4u;
        eff_still_settings = &night_settings_copy;
    }
    /* Wave C1 Pillar 4: Wire two-stage DPS (Stage-1 quickview + IBGService/IPostProcService
     * stage-2 notification) directly into live still capture main chain. */
    uint64_t active_dps_job_id = 0ULL;
    char dps_img_name[DIJUN_DPS_MAX_IMAGE_NAME_LEN];
    dps_img_name[0] = '\0';
    DijunDpsSessionManager *dps_mgr_snap = nullptr;
    if (want_two_stage_dps && !is_raw16) {
        pthread_mutex_lock(&mu_);
        dps_mgr_snap = dps_mgr_;
        pthread_mutex_unlock(&mu_);
        if (dps_mgr_snap) {
            const uint32_t dps_fn = params->frame_number ? params->frame_number : 1u;
            snprintf(dps_img_name, sizeof(dps_img_name), "IMG_DPS_%u_%u", params->sensor_id, dps_fn);
            (void)dps_mgr_snap->SubmitStage1Job(
                dps_fn, params->sensor_id, dps_img_name, -1, -1,
                NowUs() / 1000ULL, 0u, &active_dps_job_id);
        }
    }

    uint32_t processed = 0u;
    size_t blob_jpeg_len = 0u;
    int rc = 0;
    {
        const uint32_t s1_rem = capture_rem_ms();
        if (s1_rem == 0u) {
            rc = -ETIMEDOUT;
        } else {
            const uint32_t s1_wait_ms = (s1_rem < wait_ms) ? s1_rem : wait_ms;
            rc = SubmitCaptureRequestEx(
                params->frame_number ? params->frame_number : 1u,
                target_stream,
                dmabuf_fd,
                eff_still_w,
                eff_still_h,
                eff_still_stride,
                target_fmt,
                eff_still_settings,
                s1_wait_ms,
                &processed,
                &blob_jpeg_len,
                /*allow_async_pipe=*/true,
                /*emit_explicit_supernight_off=*/skip_night_stage1,
                /*abs_deadline_us=*/capture_deadline_us);
        }
    }
    /* b000044 B44-2 + b000046-r3 P0-A: Runtime -EPIPE/-ECONNRESET safety recovery state machine
     * for BOTH opt-in 0x9004 SuperHD AND 0x0000 NORMAL 50MP (>=8000x6000) still capture ->
     * latch off the crashing path, reconnect XrCamProvider, reconfigure onto safe non-GPM-upscale
     * stream, and retry this shutter once cleanly (zero permanent hang / zero dropped shot). */
    if (is_transport_dead_err(rc) && !is_raw16) {
        pthread_mutex_lock(&mu_);
        const bool was_super_hd = (diag_.active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC);
        const bool was_normal_highres_50mp =
            (!was_super_hd &&
             diag_.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
             eff_still_w >= 8000u && eff_still_h >= 6000u);
        if (was_super_hd) {
            super_hd_0x9004_runtime_latched_off_ = true;
            ++diag_.super_hd_runtime_fallback_normal_count;
            SetTransportDeadLocked(true);
        } else if (was_normal_highres_50mp) {
            normal_highres_8192_gpm_latched_off_ = true;
            diag_.normal_highres_8192_gpm_latched_off = true;
            ++diag_.highres_normal_reconnect_retry_count;
            SetTransportDeadLocked(true);
        }
        pthread_mutex_unlock(&mu_);
        if (was_super_hd || was_normal_highres_50mp) {
            if (was_normal_highres_50mp) {
                dijun_cam_write_diag_line(
                    "highres_normal_50mp_reconnect_retry: rc=%d sid=%u %ux%u -> safe 4096x3072 HW JPEG",
                    rc, params->sensor_id, eff_still_w, eff_still_h);
            }
            DeferredCbBatch fb_deferred;
            pthread_mutex_lock(&io_mu_);
            active_transact_deferred_ = &fb_deferred;
            int rrc = 0;
            {
                ScopedTransactDeadline hr_cap_dl(&mu_, &active_transact_deadline_us_, capture_deadline_us);
                /* Cleanly reset crashed/BACKOFF provider stack to IDLE before bounded reconnect. */
                const uint32_t hr_reconn_cap_ms =
                    cfg_night_reconn_ms ? cfg_night_reconn_ms : DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS;
                CloseBinderTransportIo();
                ReleaseProviderLeaseIo();
                const uint32_t hr_reclaim_rem = capture_rem_ms();
                if (hr_reclaim_rem == 0u) {
                    rrc = -ETIMEDOUT;
                } else {
                    const uint32_t hr_reclaim_ms =
                        (hr_reclaim_rem < DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS)
                            ? hr_reclaim_rem
                            : DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS;
                    ReclaimProviderStackIo(/*force=*/true, hr_reclaim_ms);
                    const uint64_t hr_reconn_t0_us = NowUs();
                    const uint64_t hr_phase_dl_us =
                        hr_reconn_t0_us + static_cast<uint64_t>(hr_reconn_cap_ms) * 1000ULL;
                    const uint64_t hr_reconn_dl_us =
                        (hr_phase_dl_us < capture_deadline_us) ? hr_phase_dl_us : capture_deadline_us;
                    const uint32_t hr_reconn_rem = remaining_deadline_ms(hr_reconn_t0_us, hr_reconn_dl_us);
                    if (hr_reconn_rem == 0u) {
                        rrc = -ETIMEDOUT;
                    } else {
                        rrc = ReconnectCoreIo(/*restore_streams=*/false, hr_reconn_rem);
                    }
                    if (rrc == 0) {
                        const uint32_t cfg_rem = remaining_deadline_ms(NowUs(), hr_reconn_dl_us);
                        if (cfg_rem == 0u) {
                            rrc = -ETIMEDOUT;
                        } else {
                            const uint32_t orig_cfg_to = cfg_tx_to_ms ? cfg_tx_to_ms : 5000u;
                            const uint32_t cfg_budget = (cfg_rem < orig_cfg_to) ? cfg_rem : orig_cfg_to;
                            ScopedTransactTimeoutOverride hr_cfg_to(
                                &mu_, &active_transact_timeout_override_ms_, cfg_budget);
                            ScopedTransactDeadline hr_cfg_dl(
                                &mu_, &active_transact_deadline_us_, hr_reconn_dl_us);
                            const uint32_t fb_sid = prev_cfg.valid ? prev_cfg.ohos_sensor_id : params->sensor_id;
                            const uint32_t fb_pw = prev_cfg.valid ? prev_cfg.preview_w : 1920u;
                            const uint32_t fb_ph = prev_cfg.valid ? prev_cfg.preview_h : 1080u;
                            const int32_t fb_pfmt = prev_cfg.valid ? prev_cfg.preview_ohos_fmt : 24;
                            const uint32_t fb_opm = prev_cfg.valid ? prev_cfg.ohos_op_mode : (settings ? settings->operation_mode : 0u);
                            rrc = ConfigureStreamsCoreIo(
                                fb_sid, fb_pw, fb_ph, fb_pfmt,
                                prev_cfg.valid ? prev_cfg.video_w : 0u,
                                prev_cfg.valid ? prev_cfg.video_h : 0u,
                                prev_cfg.valid ? prev_cfg.video_ohos_fmt : 0,
                                params->width, params->height,
                                fb_opm,
                                false,
                                false,
                                nullptr, 0u, nullptr,
                                prev_cfg.valid ? prev_cfg.fps_min : 0,
                                prev_cfg.valid ? prev_cfg.fps_max : 0);
                        }
                    }
                }
            }
            active_transact_deferred_ = nullptr;
            pthread_mutex_unlock(&io_mu_);
            DispatchDeferredCallbacks(&fb_deferred);
            if (rrc == 0) {
                pthread_mutex_lock(&mu_);
                for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
                    if (configured_streams_[i].valid && configured_streams_[i].stream_id == target_stream) {
                        target_fmt = configured_streams_[i].format;
                        if (configured_streams_[i].width > 0u && configured_streams_[i].height > 0u) {
                            eff_still_w = configured_streams_[i].width;
                            eff_still_h = configured_streams_[i].height;
                            if (eff_still_w != params->width || eff_still_h != params->height) {
                                eff_still_stride = eff_still_w;
                            }
                        }
                        break;
                    }
                }
                pthread_mutex_unlock(&mu_);
                if (!is_front && params->width >= 8000u && params->height >= 6000u &&
                    eff_still_w == 4096u && eff_still_h == 3072u) {
                    did_highres_gpm_safe_fb = true;
                }
                const uint32_t hr_retry_rem = capture_rem_ms();
                if (hr_retry_rem == 0u) {
                    rc = -ETIMEDOUT;
                } else {
                    const uint32_t hr_retry_wait_ms = (hr_retry_rem < wait_ms) ? hr_retry_rem : wait_ms;
                    processed = 0u;
                    blob_jpeg_len = 0u;
                    rc = SubmitCaptureRequestEx(
                        params->frame_number ? params->frame_number : 1u,
                        target_stream,
                        dmabuf_fd,
                        eff_still_w,
                        eff_still_h,
                        eff_still_stride,
                        target_fmt,
                        eff_still_settings,
                        hr_retry_wait_ms,
                        &processed,
                        &blob_jpeg_len,
                        /*allow_async_pipe=*/true,
                        /*emit_explicit_supernight_off=*/false,
                        /*abs_deadline_us=*/capture_deadline_us);
                    if (rc == 0) {
                        pthread_mutex_lock(&mu_);
                        diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
                        diag_.last_errno = 0;
                        copy_str(diag_.reason, sizeof(diag_.reason),
                                 was_normal_highres_50mp ? "highres_normal_reconnect_retry_ok"
                                                         : "super_hd_fallback_normal_ok");
                        pthread_mutex_unlock(&mu_);
                    }
                }
            } else if (rrc == -ETIMEDOUT) {
                rc = -ETIMEDOUT;
            }
        }
    }
    /* b000046-r3 P0-C / P1-2 / P1-3: SuperNight MIVI Darkroom stall/error/crash recovery ->
     * latch night_supernight_latched_off_ so subsequent NIGHT shots bypass Stage-1 directly;
     * execute bounded FlushSession (or close + release + bounded RECLAIM FORCE + bounded reconnect +
     * clean PHOTO 0x9002 reconfigure) + ONE clean low-light 0x9002 retry, all strictly bounded
     * under the single unified monotonic capture_deadline_us (<= 12000ms < 14500ms client RPC). */
    if (is_night && !is_raw16 && !skip_night_stage1 &&
        (rc == -ETIMEDOUT || rc == -EIO || is_transport_dead_err(rc))) {
        const bool stage1_dead = is_transport_dead_err(rc);
        pthread_mutex_lock(&mu_);
        night_supernight_latched_off_ = true;
        diag_.night_supernight_latched_off = true;
        ++diag_.night_still_timeout_fallback_count;
        if (stage1_dead) {
            SetTransportDeadLocked(true);
        }
        pthread_mutex_unlock(&mu_);
        dijun_cam_write_diag_line(
            "night_still_stall_fallback: rc=%d sid=%u %ux%u -> %s + clean 0x9002 retry (latched_off=1)",
            rc, params->sensor_id, eff_still_w, eff_still_h,
            stage1_dead ? "reconnect" : "flush");

        DeferredCbBatch night_deferred;
        pthread_mutex_lock(&io_mu_);
        active_transact_deferred_ = &night_deferred;
        int nrec_rc = stage1_dead ? rc : 0;
        {
            ScopedTransactDeadline night_cap_dl(&mu_, &active_transact_deadline_us_, capture_deadline_us);
            if (!stage1_dead) {
                const uint32_t flush_rem = capture_rem_ms();
                if (flush_rem == 0u) {
                    nrec_rc = -ETIMEDOUT;
                } else {
                    const uint32_t flush_budget =
                        (flush_rem < DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS)
                            ? flush_rem
                            : DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS;
                    nrec_rc = FlushActiveSessionForRecoveryCoreIo(flush_budget);
                }
            }
            if (nrec_rc != 0 || IsTransportDeadFast()) {
                const uint32_t rem_before_reclaim = capture_rem_ms();
                if (rem_before_reclaim == 0u) {
                    pthread_mutex_lock(&mu_);
                    SetTransportDeadLocked(true);
                    pthread_mutex_unlock(&mu_);
                    CloseBinderTransportIo();
                    ReleaseProviderLeaseIo();
                    nrec_rc = -ETIMEDOUT;
                } else {
                    const uint32_t reclaim_budget_ms =
                        (rem_before_reclaim < DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS)
                            ? rem_before_reclaim
                            : DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS;
                    const uint32_t reconn_cap_ms =
                        cfg_night_reconn_ms ? cfg_night_reconn_ms : DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS;
                    dijun_cam_write_diag_line(
                        "night_still_force_reclaim: flush_rc=%d stage1_dead=%d reclaim_ms=%u reconn_ms=%u",
                        nrec_rc, stage1_dead ? 1 : 0, reclaim_budget_ms, reconn_cap_ms);
                    pthread_mutex_lock(&mu_);
                    SetTransportDeadLocked(true);
                    ++diag_.night_still_force_reclaim_count;
                    pthread_mutex_unlock(&mu_);
                    CloseBinderTransportIo();
                    ReleaseProviderLeaseIo();
                    ReclaimProviderStackIo(/*force=*/true, reclaim_budget_ms);

                    const uint64_t reconn_t0_us = NowUs();
                    const uint64_t reconn_phase_dl_us =
                        reconn_t0_us + static_cast<uint64_t>(reconn_cap_ms) * 1000ULL;
                    const uint64_t reconn_dl_us =
                        (reconn_phase_dl_us < capture_deadline_us) ? reconn_phase_dl_us : capture_deadline_us;
                    const uint32_t reconn_rem_ms = remaining_deadline_ms(reconn_t0_us, reconn_dl_us);
                    if (reconn_rem_ms == 0u) {
                        nrec_rc = -ETIMEDOUT;
                    } else {
                        nrec_rc = ReconnectCoreIo(/*restore_streams=*/false, reconn_rem_ms);
                    }
                    if (nrec_rc == 0) {
                        const uint32_t cfg_rem_ms = remaining_deadline_ms(NowUs(), reconn_dl_us);
                        if (cfg_rem_ms == 0u) {
                            nrec_rc = -ETIMEDOUT;
                        } else {
                            const uint32_t orig_cfg_to = cfg_tx_to_ms ? cfg_tx_to_ms : 5000u;
                            const uint32_t cfg_to_ms = (cfg_rem_ms < orig_cfg_to) ? cfg_rem_ms : orig_cfg_to;
                            ScopedTransactTimeoutOverride night_cfg_to(
                                &mu_, &active_transact_timeout_override_ms_, cfg_to_ms);
                            ScopedTransactDeadline night_cfg_dl(
                                &mu_, &active_transact_deadline_us_, reconn_dl_us);
                            const uint32_t fb_sid = prev_cfg.valid ? prev_cfg.ohos_sensor_id : params->sensor_id;
                            const uint32_t fb_pw = prev_cfg.valid ? prev_cfg.preview_w : 1920u;
                            const uint32_t fb_ph = prev_cfg.valid ? prev_cfg.preview_h : 1080u;
                            const int32_t fb_pfmt = prev_cfg.valid ? prev_cfg.preview_ohos_fmt : 24;
                            /* Keep last_stream_cfg_.ohos_op_mode == 1u (PHOTO) truthfully matching the
                             * reconfigured clean 0x9002 session instead of overwriting back to NIGHT(4u). */
                            nrec_rc = ConfigureStreamsCoreIo(
                                fb_sid, fb_pw, fb_ph, fb_pfmt,
                                0u, 0u, 0,
                                eff_still_w, eff_still_h,
                                1u /* PHOTO clean 0x9002 */,
                                false,
                                false,
                                nullptr, 0u, nullptr,
                                0, 0);
                        }
                    }
                }
            }
        }
        active_transact_deferred_ = nullptr;
        pthread_mutex_unlock(&io_mu_);
        DispatchDeferredCallbacks(&night_deferred);

        if (nrec_rc == 0) {
            pthread_mutex_lock(&mu_);
            for (size_t i = 0u; i < DIJUN_AIDL_MAX_STREAMS; ++i) {
                if (configured_streams_[i].valid && configured_streams_[i].stream_id == target_stream) {
                    target_fmt = configured_streams_[i].format;
                    break;
                }
            }
            pthread_mutex_unlock(&mu_);
            const uint32_t s2_rem_ms = capture_rem_ms();
            if (s2_rem_ms == 0u) {
                rc = -ETIMEDOUT;
            } else {
                struct dijun_cam_settings clean_night_fb = night_settings_copy;
                clean_night_fb.operation_mode = 1u; /* PHOTO: xiaomi.app.module=0xA3 */
                const uint32_t fb_cap_ms =
                    (cfg_night_stage_ms > 0u && cfg_night_stage_ms < DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS)
                        ? cfg_night_stage_ms
                        : DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS;
                const uint32_t fb_wait_ms = (s2_rem_ms < fb_cap_ms) ? s2_rem_ms : fb_cap_ms;
                processed = 0u;
                blob_jpeg_len = 0u;
                rc = SubmitCaptureRequestEx(
                    params->frame_number ? params->frame_number : 1u,
                    target_stream,
                    dmabuf_fd,
                    eff_still_w,
                    eff_still_h,
                    eff_still_stride,
                    target_fmt,
                    &clean_night_fb,
                    fb_wait_ms,
                    &processed,
                    &blob_jpeg_len,
                    /*allow_async_pipe=*/true,
                    /*emit_explicit_supernight_off=*/true,
                    /*abs_deadline_us=*/capture_deadline_us);
                if (rc == 0) {
                    pthread_mutex_lock(&mu_);
                    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
                    diag_.last_errno = 0;
                    copy_str(diag_.reason, sizeof(diag_.reason), "night_clean_fallback_ok");
                    pthread_mutex_unlock(&mu_);
                }
            }
        } else if (nrec_rc == -ETIMEDOUT) {
            rc = -ETIMEDOUT;
        }
    }
    if (rc != 0) {
        return rc;
    }

    const bool is_blob_out = (target_fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
    if (is_blob_out) {
        /* Double-validate extracted JPEG boundaries & true SOF0 dimensions in mapped caller buffer (fail-closed) */
        uint32_t sof_w = 0u, sof_h = 0u;
        if (blob_jpeg_len < 64u || blob_jpeg_len > buf_bytes ||
            mapped_buf[0] != 0xFFu || mapped_buf[1] != 0xD8u ||
            mapped_buf[blob_jpeg_len - 2u] != 0xFFu || mapped_buf[blob_jpeg_len - 1u] != 0xD9u ||
            dijun_jpeg_extract_blob_payload(mapped_buf, blob_jpeg_len, nullptr, nullptr, &sof_w, &sof_h) != 0 ||
            sof_w < 16u || sof_h < 16u) {
            pthread_mutex_lock(&mu_);
            ++diag_.still_blob_integrity_rejects;
            LatchFailLocked(DIJUN_AIDL_STAGE_STILL_CAPTURE, -EBADMSG, "still_blob_jpeg_integrity_failed");
            pthread_mutex_unlock(&mu_);
            return -EBADMSG;
        }
        if (sof_w != eff_still_w || sof_h != eff_still_h) {
            pthread_mutex_lock(&mu_);
            ++diag_.still_sof_dim_mismatches;
            pthread_mutex_unlock(&mu_);
        }
        /* B43-3 (1c) R2: Idempotently ensure EXIF OffsetTime / OffsetTimeOriginal / OffsetTimeDigitized = "+08:00"
         * on rear HAL 0x21 BLOB JPEGs with >= +8192 B relocation headroom (and failure counter, zero silent drop). */
        if (!is_front) {
            uint8_t has_ot = 0u, has_oto = 0u, has_otd = 0u;
            if (dijun_jpeg_inspect_exif_offset_time(mapped_buf, blob_jpeg_len, &has_ot, &has_oto, &has_otd) == 0 &&
                has_ot && has_oto && has_otd) {
                pthread_mutex_lock(&mu_);
                ++diag_.rear_blob_exif_tz_skipped;
                pthread_mutex_unlock(&mu_);
            } else if (blob_jpeg_len <= buf_bytes && blob_jpeg_len <= (64u * 1024u * 1024u)) {
                constexpr size_t kExifTzHeadroom = 8192u;
                const size_t tmp_cap = blob_jpeg_len + kExifTzHeadroom;
                uint8_t *tmp_jpg = static_cast<uint8_t *>(malloc(tmp_cap));
                if (!tmp_jpg) {
                    pthread_mutex_lock(&mu_);
                    ++diag_.rear_blob_exif_tz_failed;
                    pthread_mutex_unlock(&mu_);
                } else {
                    size_t patched_len = 0u;
                    const int tz_rc = dijun_jpeg_ensure_exif_offset_time(
                        mapped_buf, blob_jpeg_len, "+08:00",
                        tmp_jpg, tmp_cap, &patched_len);
                    if (tz_rc == 0 && patched_len >= 64u && patched_len <= buf_bytes) {
                        memcpy(mapped_buf, tmp_jpg, patched_len);
                        blob_jpeg_len = patched_len;
                        pthread_mutex_lock(&mu_);
                        ++diag_.rear_blob_exif_tz_patched;
                        pthread_mutex_unlock(&mu_);
                    } else {
                        pthread_mutex_lock(&mu_);
                        ++diag_.rear_blob_exif_tz_failed;
                        pthread_mutex_unlock(&mu_);
                    }
                    free(tmp_jpg);
                }
            } else {
                pthread_mutex_lock(&mu_);
                ++diag_.rear_blob_exif_tz_failed;
                pthread_mutex_unlock(&mu_);
            }
        }
        if (out_blob_jpeg_len) *out_blob_jpeg_len = blob_jpeg_len;
    } else if (!is_raw16) {
        /* Guardrail for 0x23 YUV still path: detect 1920->4096 stride wrap or blank corruption */
        const uint32_t eff_stride = eff_still_stride ? eff_still_stride : eff_still_w;
        if (dijun_nv12_check_stride_integrity(
                mapped_buf, buf_bytes, eff_still_w, eff_still_h, eff_stride,
                prev_stream_w, prev_stream_h) != 0) {
            pthread_mutex_lock(&mu_);
            ++diag_.still_yuv_stride_rejects;
            LatchFailLocked(DIJUN_AIDL_STAGE_STILL_CAPTURE, -EBADMSG, "still_yuv_stride_corruption_rejected");
            pthread_mutex_unlock(&mu_);
            return -EBADMSG;
        }
    }

    if (is_raw16) {
        const uint32_t eff_raw_stride = (params->stride >= params->width * 2u) ? params->stride : (params->width * 2u);
        struct dijun_ultraraw_sample_stats raw_stats{};
        (void)dijun_ultraraw_validate_raw16_samples(
            mapped_buf, buf_bytes, params->width, params->height, eff_raw_stride, &raw_stats);
    }

    pthread_mutex_lock(&mu_);
    if (is_raw16) {
        ++diag_.raw16_captures_ok;
        if (req_ultraraw_mode != 0u ||
            diag_.active_op_mode == DIJUN_OS4_OPMODE_ULTRARAW ||
            diag_.active_op_mode == DIJUN_OS4_OPMODE_HD_ULTRARAW) {
            ++diag_.ultraraw_captures_ok;
        }
        if (out_raw_w) *out_raw_w = params->width;
        if (out_raw_h) *out_raw_h = params->height;
        if (out_raw_cfa) *out_raw_cfa = 3u; /* BGGR default matching XRING OVX9100 */
        if (out_cc_gains) {
            memcpy(out_cc_gains, latest_cc_gains_, sizeof(latest_cc_gains_));
        }
        if (out_cc_valid) *out_cc_valid = latest_cc_valid_;
    } else {
        ++diag_.still_captures_ok;
        if (is_blob_out) {
            ++diag_.still_blob_captures_ok;
        }
    }
    const struct dijun_hw_result_meta hwm = latest_hw_meta_;
    pthread_mutex_unlock(&mu_);

    if (active_dps_job_id != 0ULL && dps_mgr_snap) {
        (void)dps_mgr_snap->MarkStage1QuickviewDelivered(active_dps_job_id, NowUs() / 1000ULL);
        (void)NotifyBgServiceRequestCompleted(
            static_cast<int64_t>(params->frame_number ? params->frame_number : 1u),
            dps_img_name,
            capture_deadline_us);
    }

    if (out_fstats) {
        out_fstats->converged_exposure_us = hwm.valid && hwm.exposure_us ? hwm.exposure_us : params->exposure_us;
        out_fstats->converged_iso_gain = hwm.valid && hwm.iso_gain ? hwm.iso_gain : params->iso_gain;
        out_fstats->ae_converged = 1u;
        out_fstats->highres_gpm_safe_fallback = did_highres_gpm_safe_fb ? 1u : 0u;
        if (is_blob_out) {
            out_fstats->mean_y = 128u;
            out_fstats->clip245_pct = 0u;
        } else if (!is_raw16) {
            dijun_cam_measure_nv12_luma_stats(
                mapped_buf, params->width, params->height,
                params->stride ? params->stride : params->width,
                &out_fstats->mean_y, &out_fstats->clip245_pct);
        }
    }
    return 0;
}

int Os4AidlHalBackend::CaptureUltraRaw14Bit(
    uint32_t capture_mode,
    const struct dijun_isp_render_params *params,
    int dmabuf_fd,
    uint8_t *mapped_buf,
    size_t buf_bytes,
    const struct dijun_cam_settings *settings,
    uint8_t *out_dng_buf,
    size_t out_dng_cap,
    size_t *out_dng_len,
    struct dijun_dng_validation_result *out_verify)
{
    if (out_dng_len) *out_dng_len = 0u;
    if (out_verify) memset(out_verify, 0, sizeof(*out_verify));
    if (!params || dmabuf_fd < 0 || !mapped_buf || buf_bytes == 0u) {
        return -EINVAL;
    }

    uint32_t ur_tag = 0u;
    const bool has_ur_vtag =
        ResolveVendorTagTyped("ultraraw_supported", "com.xiaomi.camera.supportedfeatures.ultraRawSupported", -1, &ur_tag) ||
        ResolveVendorTagTyped("raw14_unpacked_enabled", "xiaomi.raw14unpacked.enabled", -1, &ur_tag);

    struct dijun_ultraraw_capability cap{};
    int crc = dijun_ultraraw_query_capability(
        params->sensor_id, capture_mode, has_ur_vtag, true /* OS4 stock soft-lock aware */, &cap);
    if (crc != 0 || !cap.supported) {
        return (crc != 0) ? crc : -ENOTSUP;
    }

    uint32_t raw_w = 0u, raw_h = 0u;
    uint8_t raw_cfa = 3u;
    float cc_gains[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    uint8_t cc_valid = 0u;
    int rc = CaptureStill(
        DIJUN_AIDL_STILL_RAW16, params, dmabuf_fd, mapped_buf, buf_bytes,
        0u, settings, &raw_w, &raw_h, &raw_cfa, cc_gains, &cc_valid, nullptr, nullptr);
    if (rc != 0) {
        return rc;
    }

    const uint32_t eff_w = raw_w ? raw_w : params->width;
    const uint32_t eff_h = raw_h ? raw_h : params->height;
    const uint32_t eff_row_stride = (params->stride >= eff_w * 2u) ? params->stride : (eff_w * 2u);

    if (out_dng_buf && out_dng_len) {
        struct dijun_dng_meta_info dmeta{};
        dmeta.exif.sensor_id = params->sensor_id;
        dmeta.exif.exposure_us = params->exposure_us;
        dmeta.exif.iso_speed = params->iso_gain;
        dmeta.exif.orientation_deg = settings ? settings->jpeg_orientation : 0;
        dmeta.cfa_pattern = raw_cfa;
        dmeta.white_level = cap.white_level;
        for (size_t k = 0u; k < 4u; ++k) dmeta.black_level[k] = DIJUN_ULTRARAW_DEFAULT_BLACK;
        dmeta.as_shot_neutral_num[0] = 540u;
        dmeta.as_shot_neutral_num[1] = 1000u;
        dmeta.as_shot_neutral_num[2] = 606u;
        dmeta.as_shot_neutral_den[0] = 1000u;
        dmeta.as_shot_neutral_den[1] = 1000u;
        dmeta.as_shot_neutral_den[2] = 1000u;

        rc = dijun_ultraraw_encode_and_verify_dng(
            params->sensor_id, mapped_buf, buf_bytes, eff_w, eff_h, eff_row_stride,
            &dmeta, out_dng_buf, out_dng_cap, out_dng_len, out_verify);
        if (rc != 0) {
            return rc;
        }
    }

    pthread_mutex_lock(&mu_);
    ++diag_.ultraraw_captures_ok;
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::FlushAndCloseSession()
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    CloseActiveSessionIo();
    ClearVideoSnapshotCache(false);
    pthread_mutex_lock(&mu_);
    last_settings_fps_min_ = 0;
    last_settings_fps_max_ = 0;
    last_stream_cfg_.fps_min = 0;
    last_stream_cfg_.fps_max = 0;
    if (initialized_ && diag_.state == DIJUN_AIDL_STATE_STREAMING) {
        diag_.state = DIJUN_AIDL_STATE_READY;
    }
    pthread_mutex_unlock(&mu_);
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return 0;
}

void Os4AidlHalBackend::UpdateHwMetaFromResultLocked(const uint8_t *meta, size_t meta_len, int64_t shutter_ts_ns)
{
    if (shutter_ts_ns > 0LL) {
        latest_hw_meta_.sensor_timestamp_ns = static_cast<uint64_t>(shutter_ts_ns);
        latest_hw_meta_.valid = 1u;
    }
    if (!meta || meta_len < kAndroidMetaMinHeaderBytes) return;

    int64_t ts_ns = 0LL;
    if (dijun_android_meta_find_i64(meta, meta_len, DIJUN_ANDROID_SENSOR_TIMESTAMP, &ts_ns, 1u, nullptr) && ts_ns > 0LL) {
        latest_hw_meta_.sensor_timestamp_ns = static_cast<uint64_t>(ts_ns);
        latest_hw_meta_.valid = 1u;
    }
    int64_t exp_ns = 0LL;
    if (dijun_android_meta_find_i64(meta, meta_len, DIJUN_ANDROID_SENSOR_EXPOSURE_TIME, &exp_ns, 1u, nullptr) && exp_ns >= 1000LL) {
        latest_hw_meta_.exposure_us = static_cast<uint32_t>(exp_ns / 1000LL);
        latest_hw_meta_.valid = 1u;
    }
    int32_t iso = 0;
    if (dijun_android_meta_find_i32(meta, meta_len, DIJUN_ANDROID_SENSOR_SENSITIVITY, &iso, 1u, nullptr) && iso > 0) {
        latest_hw_meta_.iso_gain = static_cast<uint32_t>(iso);
        latest_hw_meta_.valid = 1u;
    }
    uint8_t st = 0u;
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_CONTROL_AE_STATE, &st, 1u, nullptr)) {
        latest_hw_meta_.ae_state = st;
        latest_hw_meta_.valid = 1u;
    }
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_CONTROL_AF_STATE, &st, 1u, nullptr)) {
        latest_hw_meta_.focus_state = st;
        latest_hw_meta_.valid = 1u;
    }
    if (dijun_android_meta_find_u8(meta, meta_len, DIJUN_ANDROID_CONTROL_AWB_STATE, &st, 1u, nullptr)) {
        latest_hw_meta_.awb_state = st;
        latest_hw_meta_.valid = 1u;
    }
    float cc[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    size_t ccn = 0u;
    if (dijun_android_meta_find_f32(meta, meta_len, DIJUN_ANDROID_COLOR_CORRECTION_GAINS, cc, 4u, &ccn) && ccn >= 4u) {
        memcpy(latest_cc_gains_, cc, sizeof(latest_cc_gains_));
        latest_cc_valid_ = 1u;
    }
}

void Os4AidlHalBackend::DispatchDeferredCallbacks(DeferredCbBatch *batch)
{
    if (!batch || batch->count == 0u) return;
    /* Copy cb_sink_ & dps_mgr_ under mu_, then invoke strictly WITHOUT holding io_mu_ or mu_! */
    pthread_mutex_lock(&mu_);
    struct dijun_aidl_callback_sink sink = cb_sink_;
    DijunDpsSessionManager *dps_mgr = dps_mgr_;
    pthread_mutex_unlock(&mu_);

    for (size_t i = 0u; i < batch->count; ++i) {
        const DeferredCbEvent &e = batch->events[i];
        if (e.kind == 1u && sink.on_shutter) {
            sink.on_shutter(e.frame_number, e.timestamp_ns, sink.ctx);
        } else if (e.kind == 2u && sink.on_error) {
            sink.on_error(e.frame_number, e.stream_id, e.code_or_partial, sink.ctx);
        } else if (e.kind == 3u && sink.on_result) {
            sink.on_result(e.frame_number, e.code_or_partial, e.meta_copy, e.meta_len, sink.ctx);
        } else if (e.kind == 4u && dps_mgr) {
            (void)dps_mgr->HandleBgEvent(&e.bg_ev, 0ULL);
            if (e.bg_ev.tx_code == DIJUN_AIDL_TX_BG_CB_CAPTURE_DONE) {
                pthread_mutex_lock(&mu_);
                ++diag_.dps_bg_completed;
                pthread_mutex_unlock(&mu_);
            } else if (e.bg_ev.tx_code == DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL) {
                pthread_mutex_lock(&mu_);
                ++diag_.dps_bg_failed;
                pthread_mutex_unlock(&mu_);
            }
        }
    }
    batch->Clear();
}

int Os4AidlHalBackend::HandleCallbackInternal(
    uint64_t target_ptr,
    uint32_t tx_code,
    const struct dijun_aidl_parcel_buf *in_parcel,
    struct dijun_aidl_parcel_buf *out_reply,
    DeferredCbBatch *deferred_out,
    int *out_owned_attr_fds,
    size_t max_owned_attr_fds,
    size_t *out_owned_attr_fd_cnt)
{
    if (out_owned_attr_fd_cnt) *out_owned_attr_fd_cnt = 0u;

    /* 1. Handle standard Binder protocol meta-transactions FIRST (in_parcel may have size == 0!).
     * Binary-verified against OS4.0.5.0 libbinder.so (BpBinder::getInterfaceDescriptor @ 0xb64d8,
     * BBinder::transact @ 0x69440, BBinder::onTransact @ 0xb52fc):
     *   - INTERFACE_TRANSACTION (0x5f4e5446, data_size=0): reply = raw UTF-16LE String16 descriptor
     *     (NO status header!). Required by AIBinder_associateClass during setCallback() & open()!
     *   - PING_TRANSACTION (0x5f504e47) / SYSPROPS_TRANSACTION (0x5f535052): 0-byte reply.
     *   - EXTENSION_TRANSACTION (0x5f455854): null flat_binder_object + stability(0).
     *   - DEBUG_PID_TRANSACTION (0x5f504944): int32(getpid()). */
    if (tx_code == DIJUN_AIDL_TX_INTERFACE) {
        const char *iface_desc = nullptr;
        if (target_ptr == kLocalProvCbPtr) {
            iface_desc = DIJUN_AIDL_PROV_CB_DESCRIPTOR;
        } else if (target_ptr == kLocalDevCbPtr) {
            iface_desc = DIJUN_AIDL_DEV_CB_DESCRIPTOR;
        } else if (target_ptr == kLocalBgEventCbPtr) {
            iface_desc = DIJUN_AIDL_BG_CB_DESCRIPTOR;
        } else {
            return -ENOENT;
        }
        pthread_mutex_lock(&mu_);
        ++diag_.callback_meta_queries;
        pthread_mutex_unlock(&mu_);
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_string16(out_reply, iface_desc)) return -ENOSPC;
        }
        return 0;
    }
    if (tx_code == DIJUN_AIDL_TX_PING || tx_code == DIJUN_AIDL_TX_SYSPROPS) {
        if (target_ptr != kLocalProvCbPtr && target_ptr != kLocalDevCbPtr && target_ptr != kLocalBgEventCbPtr) {
            return -ENOENT;
        }
        pthread_mutex_lock(&mu_);
        ++diag_.callback_meta_queries;
        pthread_mutex_unlock(&mu_);
        /* Leave out_reply->size == 0 for true 0-byte BC_REPLY */
        return 0;
    }
    if (tx_code == DIJUN_AIDL_TX_DEBUG_PID) {
        if (target_ptr != kLocalProvCbPtr && target_ptr != kLocalDevCbPtr && target_ptr != kLocalBgEventCbPtr) {
            return -ENOENT;
        }
        pthread_mutex_lock(&mu_);
        ++diag_.callback_meta_queries;
        pthread_mutex_unlock(&mu_);
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, static_cast<int32_t>(getpid()))) return -ENOSPC;
        }
        return 0;
    }
    if (tx_code == DIJUN_AIDL_TX_EXTENSION) {
        if (target_ptr != kLocalProvCbPtr && target_ptr != kLocalDevCbPtr && target_ptr != kLocalBgEventCbPtr) {
            return -ENOENT;
        }
        pthread_mutex_lock(&mu_);
        ++diag_.callback_meta_queries;
        pthread_mutex_unlock(&mu_);
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_null_strong_binder(out_reply)) return -ENOSPC;
        }
        return 0;
    }

    if ((tx_code & 0xff000000u) == 0x5f000000u) {
        return -EBADMSG; /* Unhandled Binder protocol meta-transaction -> UNKNOWN_TRANSACTION */
    }

    if (!in_parcel || !in_parcel->data || in_parcel->size < 16u) {
        return -EINVAL;
    }
    struct dijun_aidl_parcel_buf p = *in_parcel;
    p.pos = 0u;
    uint32_t u0 = 0u, u1 = 0u, u2 = 0u;
    char desc[96];
    if (!dijun_aidl_parcel_read_u32(&p, &u0) ||
        !dijun_aidl_parcel_read_u32(&p, &u1) ||
        !dijun_aidl_parcel_read_u32(&p, &u2) ||
        !dijun_aidl_parcel_read_string16(&p, desc, sizeof(desc))) {
        return -EPROTO;
    }

    /* Discriminate ICameraProviderCallback vs ICameraDeviceCallback vs IBGService IEventCallback */
    bool is_prov_cb = false;
    bool is_dev_cb = false;
    bool is_bg_cb = false;
    if (target_ptr == kLocalProvCbPtr) {
        if (strcmp(desc, DIJUN_AIDL_PROV_CB_DESCRIPTOR) != 0) return -EPROTO;
        is_prov_cb = true;
    } else if (target_ptr == kLocalDevCbPtr) {
        if (strcmp(desc, DIJUN_AIDL_DEV_CB_DESCRIPTOR) != 0) return -EPROTO;
        is_dev_cb = true;
    } else if (target_ptr == kLocalBgEventCbPtr) {
        if (strcmp(desc, DIJUN_AIDL_BG_CB_DESCRIPTOR) != 0) return -EPROTO;
        is_bg_cb = true;
    } else {
        /* Legacy/synthetic target_ptr==0 fallback: route strictly by interface token descriptor */
        if (strcmp(desc, DIJUN_AIDL_PROV_CB_DESCRIPTOR) == 0) {
            is_prov_cb = true;
        } else if (strcmp(desc, DIJUN_AIDL_DEV_CB_DESCRIPTOR) == 0) {
            is_dev_cb = true;
        } else if (strcmp(desc, DIJUN_AIDL_BG_CB_DESCRIPTOR) == 0) {
            is_bg_cb = true;
        } else if (target_ptr != 0ULL) {
            return -ENOENT;
        } else {
            return -EPROTO;
        }
    }

    /* 2. AIDL interface version / hash meta-calls (carry interface token header) */
    if (tx_code == DIJUN_AIDL_TX_GET_IFACE_VERSION) {
        const int32_t ver = is_bg_cb ? DIJUN_AIDL_BG_V1_VERSION : DIJUN_AIDL_CAMERA_V2_VERSION;
        pthread_mutex_lock(&mu_);
        ++diag_.callback_meta_queries;
        pthread_mutex_unlock(&mu_);
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, 0) ||
                !dijun_aidl_parcel_write_i32(out_reply, ver)) {
                return -ENOSPC;
            }
        }
        return 0;
    }
    if (tx_code == DIJUN_AIDL_TX_GET_IFACE_HASH) {
        const char *hash_str = is_bg_cb ? DIJUN_AIDL_BG_CB_HASH
                                        : (is_prov_cb ? DIJUN_AIDL_PROV_CB_HASH : DIJUN_AIDL_DEV_CB_HASH);
        pthread_mutex_lock(&mu_);
        ++diag_.callback_meta_queries;
        pthread_mutex_unlock(&mu_);
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, 0) ||
                !dijun_aidl_parcel_write_string16(out_reply, hash_str)) {
                return -ENOSPC;
            }
        }
        return 0;
    }

    /* 2b. IBGService IEventCallback V1 transactions (tx=1..5 -> decode DPS event + status(0) + empty String16) */
    if (is_bg_cb) {
        if (tx_code >= DIJUN_AIDL_TX_BG_CB_NOTIFY && tx_code <= DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL) {
            struct dijun_dps_event bg_ev{};
            bg_ev.tx_code = tx_code;
            if (tx_code == DIJUN_AIDL_TX_BG_CB_SNAPSHOT_AVAIL) {
                int32_t avail = 1;
                if (dijun_aidl_parcel_read_i32(&p, &avail)) {
                    bg_ev.availability = avail;
                }
            } else if (tx_code == DIJUN_AIDL_TX_BG_CB_CAPTURE_DONE ||
                       tx_code == DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL) {
                char img[DIJUN_DPS_MAX_IMAGE_NAME_LEN];
                char extra[96];
                int32_t fn = 0;
                img[0] = '\0';
                extra[0] = '\0';
                if (dijun_aidl_parcel_read_string16(&p, img, sizeof(img))) {
                    copy_str(bg_ev.image_name, sizeof(bg_ev.image_name), img);
                    if (dijun_aidl_parcel_read_i32(&p, &fn) && fn >= 0) {
                        bg_ev.frame_number = static_cast<uint32_t>(fn);
                    }
                    if (dijun_aidl_parcel_read_string16(&p, extra, sizeof(extra))) {
                        copy_str(bg_ev.extra_info, sizeof(bg_ev.extra_info), extra);
                    }
                }
                if (tx_code == DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL) {
                    bg_ev.status_code = -EIO;
                }
            } else if (tx_code == DIJUN_AIDL_TX_BG_CB_NOTIFY ||
                       tx_code == DIJUN_AIDL_TX_BG_CB_NOTIFY_INFO) {
                int32_t present = 0;
                if (dijun_aidl_parcel_read_i32(&p, &present) && present != 0) {
                    size_t end_pos = 0u;
                    if (dijun_aidl_parcel_begin_read_parcelable(&p, &end_pos)) {
                        int32_t fn = 0;
                        if (dijun_aidl_parcel_read_i32(&p, &fn) && fn >= 0) {
                            bg_ev.frame_number = static_cast<uint32_t>(fn);
                        }
                        char img[DIJUN_DPS_MAX_IMAGE_NAME_LEN];
                        if (dijun_aidl_parcel_read_string16(&p, img, sizeof(img))) {
                            copy_str(bg_ev.image_name, sizeof(bg_ev.image_name), img);
                        }
                        (void)dijun_aidl_parcel_end_read_parcelable(&p, end_pos);
                    }
                }
            }

            pthread_mutex_lock(&mu_);
            ++diag_.bgservice_cb_events;
            const bool has_dps = (dps_mgr_ != nullptr);
            pthread_mutex_unlock(&mu_);

            if (has_dps) {
                if (deferred_out) {
                    deferred_out->PushBgEvent(bg_ev);
                } else {
                    DeferredCbBatch bg_local;
                    bg_local.PushBgEvent(bg_ev);
                    DispatchDeferredCallbacks(&bg_local);
                }
            }
            if (out_reply && out_reply->data) {
                if (!dijun_aidl_parcel_write_i32(out_reply, 0) ||
                    !dijun_aidl_parcel_write_string16(out_reply, "")) {
                    return -ENOSPC;
                }
            }
            return 0;
        }
        return -EBADMSG;
    }

    /* 3. ICameraProviderCallback V2 transactions (tx=1/2/3; NEVER collide with ICameraDeviceCallback!) */
    if (is_prov_cb) {
        if (tx_code == DIJUN_AIDL_TX_PROV_CB_CAM_STATUS || tx_code == DIJUN_AIDL_TX_PROV_CB_TORCH_STATUS) {
            char cam_id[96];
            int32_t st = 0;
            if (!dijun_aidl_parcel_read_string16(&p, cam_id, sizeof(cam_id)) ||
                !dijun_aidl_parcel_read_i32(&p, &st)) {
                return -EPROTO;
            }
            pthread_mutex_lock(&mu_);
            ++diag_.provider_status_events;
            pthread_mutex_unlock(&mu_);
        } else if (tx_code == DIJUN_AIDL_TX_PROV_CB_PHYS_CAM_STATUS) {
            char cam_id[96];
            char phys_id[96];
            int32_t st = 0;
            if (!dijun_aidl_parcel_read_string16(&p, cam_id, sizeof(cam_id)) ||
                !dijun_aidl_parcel_read_string16(&p, phys_id, sizeof(phys_id)) ||
                !dijun_aidl_parcel_read_i32(&p, &st)) {
                return -EPROTO;
            }
            pthread_mutex_lock(&mu_);
            ++diag_.provider_status_events;
            pthread_mutex_unlock(&mu_);
        } else {
            return -EBADMSG; /* UNKNOWN_TRANSACTION (-74), matches stock BnCameraProviderCallback */
        }
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, 0)) return -ENOSPC;
        }
        return 0;
    }

    DeferredCbBatch local_batch;
    DeferredCbBatch *target_batch = deferred_out ? deferred_out : &local_batch;

    if (is_dev_cb && tx_code == DIJUN_AIDL_TX_CB_NOTIFY) {
        int32_t cnt = 0;
        if (!dijun_aidl_parcel_read_i32(&p, &cnt) || cnt < 0 || cnt > 64) return -EPROTO;
        for (int32_t i = 0; i < cnt; ++i) {
            int32_t present = 0;
            if (!dijun_aidl_parcel_read_i32(&p, &present)) return -EPROTO;
            if (present == 0) continue;
            int32_t utag = 0, sub_present = 0;
            if (!dijun_aidl_parcel_read_i32(&p, &utag) || !dijun_aidl_parcel_read_i32(&p, &sub_present)) {
                return -EPROTO;
            }
            if (utag != 0 && utag != 1) return -EPROTO;
            if (sub_present == 0) continue;
            size_t end_pos = 0u;
            if (!dijun_aidl_parcel_begin_read_parcelable(&p, &end_pos)) return -EPROTO;
            if (utag == 0 /* error */) {
                int32_t fn = 0, sid = 0, ecode = 0;
                if (!dijun_aidl_parcel_read_i32(&p, &fn) ||
                    !dijun_aidl_parcel_read_i32(&p, &sid) ||
                    !dijun_aidl_parcel_read_i32(&p, &ecode)) {
                    return -EPROTO;
                }
                if (!dijun_aidl_parcel_end_read_parcelable(&p, end_pos)) return -EPROTO;
                pthread_mutex_lock(&mu_);
                ++diag_.callback_error_events;
                for (size_t k = 0u; k < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++k) {
                    if (inflight_frames_[k].active &&
                        inflight_frames_[k].frame_number == static_cast<uint32_t>(fn) &&
                        (sid <= 0 || inflight_frames_[k].stream_id == sid)) {
                        inflight_frames_[k].error_code = ecode ? ecode : 1;
                    }
                }
                pthread_cond_broadcast(&frame_cv_);
                pthread_mutex_unlock(&mu_);
                target_batch->Push(2u, static_cast<uint32_t>(fn), sid, ecode, 0LL, nullptr, 0u);
            } else if (utag == 1 /* shutter */) {
                int32_t fn = 0;
                int64_t ts = 0, rts = 0;
                if (!dijun_aidl_parcel_read_i32(&p, &fn) ||
                    !dijun_aidl_parcel_read_i64(&p, &ts)) {
                    return -EPROTO;
                }
                if (p.pos + 8u <= end_pos) {
                    (void)dijun_aidl_parcel_read_i64(&p, &rts);
                }
                if (!dijun_aidl_parcel_end_read_parcelable(&p, end_pos)) return -EPROTO;
                pthread_mutex_lock(&mu_);
                ++diag_.callback_shutter_events;
                UpdateHwMetaFromResultLocked(nullptr, 0u, ts);
                for (size_t k = 0u; k < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++k) {
                    if (inflight_frames_[k].active &&
                        inflight_frames_[k].frame_number == static_cast<uint32_t>(fn)) {
                        inflight_frames_[k].shutter_seen = true;
                        inflight_frames_[k].shutter_ts_ns = ts;
                    }
                }
                pthread_cond_broadcast(&frame_cv_);
                pthread_mutex_unlock(&mu_);
                target_batch->Push(1u, static_cast<uint32_t>(fn), 0, 0, ts, nullptr, 0u);
            } else {
                return -EPROTO;
            }
        }
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, 0)) return -ENOSPC;
        }
        if (!deferred_out) DispatchDeferredCallbacks(&local_batch);
        return 0;
    }

    if (tx_code == DIJUN_AIDL_TX_CB_CAPTURE_RESULT) {
        int32_t cnt = 0;
        if (!dijun_aidl_parcel_read_i32(&p, &cnt) || cnt < 0 || cnt > 64) return -EPROTO;
        uint8_t *meta_tmp = static_cast<uint8_t *>(malloc(DIJUN_AIDL_MAX_CHARS_BYTES));
        if (!meta_tmp) return -ENOMEM;

        for (int32_t i = 0; i < cnt; ++i) {
            int32_t present = 0;
            if (!dijun_aidl_parcel_read_i32(&p, &present)) { free(meta_tmp); return -EPROTO; }
            if (present == 0) continue;
            size_t end_pos = 0u;
            if (!dijun_aidl_parcel_begin_read_parcelable(&p, &end_pos)) { free(meta_tmp); return -EPROTO; }

            int32_t fn = 0;
            int64_t fmq_sz = 0;
            size_t mlen = 0u;
            bool ok = dijun_aidl_parcel_read_i32(&p, &fn) &&
                      dijun_aidl_parcel_read_i64(&p, &fmq_sz) &&
                      read_camera_metadata_parcelable(&p, meta_tmp, DIJUN_AIDL_MAX_CHARS_BYTES, &mlen);

            ParsedStreamBuffer out_bufs[8];
            size_t out_buf_cnt = 0u;
            int32_t partial_res = 1;
            if (ok && p.pos < end_pos) {
                int32_t ob_cnt = 0;
                if (!dijun_aidl_parcel_read_i32(&p, &ob_cnt) || ob_cnt < 0 || ob_cnt > 16) {
                    ok = false;
                } else {
                    for (int32_t bi = 0; bi < ob_cnt; ++bi) {
                        int32_t bp = 0;
                        if (!dijun_aidl_parcel_read_i32(&p, &bp)) { ok = false; break; }
                        if (bp == 0) continue;
                        ParsedStreamBuffer sb{};
                        if (!read_stream_buffer_parcelable(&p, &sb)) { ok = false; break; }
                        if (out_buf_cnt < 8u) out_bufs[out_buf_cnt++] = sb;
                    }
                }
            }
            if (ok && p.pos < end_pos) {
                /* inputBuffer */
                int32_t ip = 0;
                if (!dijun_aidl_parcel_read_i32(&p, &ip)) {
                    ok = false;
                } else if (ip != 0) {
                    ParsedStreamBuffer ib{};
                    if (!read_stream_buffer_parcelable(&p, &ib)) ok = false;
                }
            }
            if (ok && p.pos + 4u <= end_pos) {
                if (!dijun_aidl_parcel_read_i32(&p, &partial_res)) ok = false;
            }
            if (!ok || !dijun_aidl_parcel_end_read_parcelable(&p, end_pos)) {
                free(meta_tmp);
                return -EPROTO;
            }

            int dup_rfds[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
            for (size_t bi = 0u; bi < out_buf_cnt; ++bi) {
                if (out_bufs[bi].release_fence_fd >= 0) {
                    dup_rfds[bi] = fcntl(out_bufs[bi].release_fence_fd, F_DUPFD_CLOEXEC, 0);
                }
            }

            pthread_mutex_lock(&mu_);
            ++diag_.callback_results_received;
            if (fmq_sz > 0LL) {
                ++diag_.fmq_results_observed;
            }
            UpdateHwMetaFromResultLocked(meta_tmp, mlen, 0LL);

            for (size_t k = 0u; k < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++k) {
                if (!inflight_frames_[k].active ||
                    inflight_frames_[k].frame_number != static_cast<uint32_t>(fn)) {
                    continue;
                }
                inflight_frames_[k].result_seen = true;
                if (out_buf_cnt > 0u) {
                    for (size_t bi = 0u; bi < out_buf_cnt; ++bi) {
                        if (out_bufs[bi].stream_id == inflight_frames_[k].stream_id) {
                            inflight_frames_[k].buffer_delivered = true;
                            inflight_frames_[k].buffer_status = out_bufs[bi].status;
                            if (out_bufs[bi].buffer_id != 0LL) {
                                inflight_frames_[k].delivered_buffer_id = out_bufs[bi].buffer_id;
                            }
                            if (inflight_frames_[k].auto_release_pool_slot) {
                                const int64_t rel_bid =
                                    (out_bufs[bi].buffer_id != 0LL) ? out_bufs[bi].buffer_id
                                                                    : inflight_frames_[k].buffer_id;
                                if (rel_bid != 0LL) {
                                    for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                                        if (hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == rel_bid) {
                                            hbm_pool_[pi].checked_out = false;
                                            break;
                                        }
                                    }
                                }
                                if (inflight_frames_[k].release_fence_fd >= 0) {
                                    close(inflight_frames_[k].release_fence_fd);
                                    inflight_frames_[k].release_fence_fd = -1;
                                }
                                inflight_frames_[k].active = false;
                            } else if (dup_rfds[bi] >= 0) {
                                if (inflight_frames_[k].release_fence_fd >= 0) {
                                    close(inflight_frames_[k].release_fence_fd);
                                }
                                inflight_frames_[k].release_fence_fd = dup_rfds[bi];
                                dup_rfds[bi] = -1;
                            }
                        }
                    }
                } else if (partial_res >= 1 && mlen > 0u && out_buf_cnt == 0u) {
                    /* Metadata-only partial result: do NOT mark buffer_delivered yet! */
                }
            }
            pthread_cond_broadcast(&frame_cv_);
            pthread_mutex_unlock(&mu_);
            for (size_t bi = 0u; bi < out_buf_cnt; ++bi) {
                if (dup_rfds[bi] >= 0) {
                    close(dup_rfds[bi]);
                    dup_rfds[bi] = -1;
                }
            }
            target_batch->Push(3u, static_cast<uint32_t>(fn), 0, partial_res, 0LL, meta_tmp, mlen);
        }
        free(meta_tmp);
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, 0)) return -ENOSPC;
        }
        if (!deferred_out) DispatchDeferredCallbacks(&local_batch);
        return 0;
    }

    if (tx_code == DIJUN_AIDL_TX_CB_REQ_BUFFERS) {
        /* HAL Buffer Management (HBM): ICameraDeviceCallback::requestStreamBuffers
         * Reply wire order (verified from OS4 android.hardware.camera.device-V2-ndk.so @ 0x1ba5c..0x1ba98):
         *   status(0) -> BufferRequestStatus(i32) -> StreamBufferRet[] parcelable array */
        int32_t req_cnt = 0;
        if (!dijun_aidl_parcel_read_i32(&p, &req_cnt) || req_cnt < 0 || req_cnt > 16) return -EPROTO;
        int32_t req_sids[16];
        int32_t req_nums[16];
        size_t nreqs = 0u;
        for (int32_t i = 0; i < req_cnt; ++i) {
            int32_t present = 0;
            if (!dijun_aidl_parcel_read_i32(&p, &present)) return -EPROTO;
            if (present == 0) continue;
            size_t end_pos = 0u;
            if (!dijun_aidl_parcel_begin_read_parcelable(&p, &end_pos)) return -EPROTO;
            int32_t sid = -1, num = 0;
            bool ok = dijun_aidl_parcel_read_i32(&p, &sid) && dijun_aidl_parcel_read_i32(&p, &num);
            if (!dijun_aidl_parcel_end_read_parcelable(&p, end_pos) || !ok || num < 0) return -EPROTO;
            if (nreqs < 16u) {
                req_sids[nreqs] = sid;
                req_nums[nreqs] = num;
                ++nreqs;
            }
        }
        /* Stock BpCameraDeviceCallback::requestStreamBuffers (@ 0x1b920) appends out-array size hint int32 */
        if (p.pos + 4u <= p.size) {
            int32_t out_hint = 0;
            (void)dijun_aidl_parcel_read_i32(&p, &out_hint);
        }

        constexpr size_t kMaxOwnedReplyFds = DIJUN_AIDL_MAX_HBM_POOL * 2u;
        int local_owned_fds[kMaxOwnedReplyFds];
        size_t local_owned_cnt = 0u;
        const bool dup_for_wire = (out_reply && out_reply->data && out_owned_attr_fds && out_owned_attr_fd_cnt);
        int dup_err = 0;

        pthread_mutex_lock(&mu_);
        ++diag_.hbm_buffer_requests;
        struct CheckedOutBuf {
            size_t   pool_idx;
            size_t   req_idx;
            int32_t  stream_id;
            int64_t  buffer_id;
            int      dmabuf_fd;
            int      attr_fd;
            bool     has_raw_ints;
            bool     is_alloc_slot;
            bool     hal_cached;
            int32_t  raw_ints[DIJUN_XRING_HANDLE_NUM_INTS];
            uint32_t width;
            uint32_t height;
            uint32_t stride;
            int32_t  hal_format;
            uint32_t byte_size;
        };
        CheckedOutBuf granted[DIJUN_AIDL_MAX_HBM_POOL];
        size_t granted_cnt = 0u;
        bool any_failed = false;
        bool any_ok = false;

        for (size_t ri = 0u; ri < nreqs && dup_err == 0; ++ri) {
            const int32_t want = req_nums[ri];
            int32_t got_here = 0;
            for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL && got_here < want && granted_cnt < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                if (hbm_pool_[pi].in_use && !hbm_pool_[pi].checked_out &&
                    hbm_pool_[pi].stream_id == req_sids[ri]) {
                    int use_dmabuf_fd = hbm_pool_[pi].dmabuf_fd;
                    int use_attr_fd = hbm_pool_[pi].attr_fd;
                    const bool need_wire_fds = !(hbm_pool_[pi].is_alloc_slot && hbm_pool_[pi].hal_cached);
                    if (dup_for_wire && need_wire_fds) {
                        /* Duplicate slot FDs strictly under mu_ BEFORE unlocking so concurrent
                         * FlushAndCloseSession/ConfigureStreams/ReleaseIdleLease calling
                         * FreeOwnedHbmSlotsLocked() can NEVER cause FD use-after-close in BC_REPLY! */
                        const bool need_attr_dup = (hbm_pool_[pi].has_raw_ints && hbm_pool_[pi].attr_fd >= 0);
                        const size_t need_dups = need_attr_dup ? 2u : 1u;
                        if (hbm_pool_[pi].dmabuf_fd < 0) {
                            dup_err = -EBADF;
                            break;
                        }
                        if (local_owned_cnt + need_dups > kMaxOwnedReplyFds ||
                            local_owned_cnt + need_dups > max_owned_attr_fds) {
                            dup_err = -ENOSPC;
                            break;
                        }
                        int d_dma = fcntl(hbm_pool_[pi].dmabuf_fd, F_DUPFD_CLOEXEC, 0);
                        if (d_dma < 0) {
                            dup_err = -errno;
                            break;
                        }
                        int d_attr = -1;
                        if (need_attr_dup) {
                            d_attr = fcntl(hbm_pool_[pi].attr_fd, F_DUPFD_CLOEXEC, 0);
                            if (d_attr < 0) {
                                dup_err = -errno;
                                close(d_dma);
                                break;
                            }
                        }
                        local_owned_fds[local_owned_cnt++] = d_dma;
                        use_dmabuf_fd = d_dma;
                        if (need_attr_dup) {
                            local_owned_fds[local_owned_cnt++] = d_attr;
                            use_attr_fd = d_attr;
                        }
                    }
                    hbm_pool_[pi].checked_out = true;
                    granted[granted_cnt].pool_idx = pi;
                    granted[granted_cnt].req_idx = ri;
                    granted[granted_cnt].stream_id = hbm_pool_[pi].stream_id;
                    granted[granted_cnt].buffer_id = hbm_pool_[pi].buffer_id;
                    granted[granted_cnt].dmabuf_fd = use_dmabuf_fd;
                    granted[granted_cnt].attr_fd = use_attr_fd;
                    granted[granted_cnt].has_raw_ints = hbm_pool_[pi].has_raw_ints;
                    granted[granted_cnt].is_alloc_slot = hbm_pool_[pi].is_alloc_slot;
                    granted[granted_cnt].hal_cached = hbm_pool_[pi].hal_cached;
                    if (hbm_pool_[pi].has_raw_ints) {
                        memcpy(granted[granted_cnt].raw_ints, hbm_pool_[pi].raw_ints,
                               sizeof(granted[granted_cnt].raw_ints));
                    }
                    granted[granted_cnt].width = hbm_pool_[pi].width;
                    granted[granted_cnt].height = hbm_pool_[pi].height;
                    granted[granted_cnt].stride = hbm_pool_[pi].stride;
                    granted[granted_cnt].hal_format = hbm_pool_[pi].hal_format;
                    granted[granted_cnt].byte_size = hbm_pool_[pi].byte_size;
                    ++granted_cnt;
                    ++got_here;
                }
            }
            if (got_here > 0) any_ok = true;
            if (got_here < want) any_failed = true;
        }
        if (dup_err != 0) {
            for (size_t gi = 0u; gi < granted_cnt; ++gi) {
                const size_t pi = granted[gi].pool_idx;
                if (pi < DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[pi].in_use &&
                    hbm_pool_[pi].buffer_id == granted[gi].buffer_id) {
                    hbm_pool_[pi].checked_out = false;
                }
            }
            pthread_mutex_unlock(&mu_);
            for (size_t fi = 0u; fi < local_owned_cnt; ++fi) {
                if (local_owned_fds[fi] >= 0) close(local_owned_fds[fi]);
            }
            if (out_reply && out_reply->data) {
                out_reply->size = 0u;
                out_reply->pos = 0u;
                out_reply->offset_count = 0u;
                out_reply->fd_count = 0u;
            }
            if (out_owned_attr_fd_cnt) *out_owned_attr_fd_cnt = 0u;
            return dup_err;
        }
        pthread_mutex_unlock(&mu_);

        if (out_reply && out_reply->data) {
            int marshal_err = 0;

            auto rollback_hbm = [&](int err_code) -> int {
                for (size_t fi = 0u; fi < local_owned_cnt; ++fi) {
                    if (local_owned_fds[fi] >= 0) close(local_owned_fds[fi]);
                }
                pthread_mutex_lock(&mu_);
                for (size_t gi = 0u; gi < granted_cnt; ++gi) {
                    const size_t pi = granted[gi].pool_idx;
                    if (pi < DIJUN_AIDL_MAX_HBM_POOL &&
                        hbm_pool_[pi].in_use &&
                        hbm_pool_[pi].buffer_id == granted[gi].buffer_id) {
                        hbm_pool_[pi].checked_out = false;
                    }
                }
                pthread_mutex_unlock(&mu_);
                out_reply->size = 0u;
                out_reply->pos = 0u;
                out_reply->offset_count = 0u;
                out_reply->fd_count = 0u;
                if (out_owned_attr_fd_cnt) *out_owned_attr_fd_cnt = 0u;
                return err_code;
            };

            /* BufferRequestStatus: 0=OK, 1=FAILED_PARTIAL, 2=FAILED_CONFIGURING */
            const int32_t overall_st = (!any_failed) ? 0 : (any_ok ? 1 : 2);
            bool ok = dijun_aidl_parcel_write_i32(out_reply, 0) && /* AIDL status OK */
                      dijun_aidl_parcel_write_i32(out_reply, overall_st) &&
                      dijun_aidl_parcel_write_i32(out_reply, static_cast<int32_t>(nreqs));
            for (size_t ri = 0u; ok && ri < nreqs; ++ri) {
                size_t ret_sp = 0u;
                ok = dijun_aidl_parcel_write_i32(out_reply, 1) && /* non-null StreamBufferRet */
                     dijun_aidl_parcel_begin_parcelable(out_reply, &ret_sp) &&
                     dijun_aidl_parcel_write_i32(out_reply, req_sids[ri]);
                if (!ok) break;

                /* Count buffers granted specifically to THIS BufferRequest entry (ri) */
                size_t sc = 0u;
                for (size_t gi = 0u; gi < granted_cnt; ++gi) {
                    if (granted[gi].req_idx == ri) ++sc;
                }
                ok = dijun_aidl_parcel_write_i32(out_reply, 1); /* non-null StreamBuffersVal union */
                if (!ok) break;

                if (sc == 0u && req_nums[ri] > 0) {
                    ok = dijun_aidl_parcel_write_i32(out_reply, 0) && /* union tag 0 = error */
                         dijun_aidl_parcel_write_i32(out_reply, 2);   /* MAX_BUFFER_EXCEEDED */
                } else {
                    ok = dijun_aidl_parcel_write_i32(out_reply, 1) && /* union tag 1 = buffers */
                         dijun_aidl_parcel_write_i32(out_reply, static_cast<int32_t>(sc));
                    for (size_t gi = 0u; ok && gi < granted_cnt; ++gi) {
                        if (granted[gi].req_idx != ri) continue;
                        struct dijun_xring_private_handle hph{};
                        const struct dijun_xring_private_handle *hph_ptr = nullptr;
                        if (granted[gi].is_alloc_slot && granted[gi].hal_cached) {
                            /* Binary-verified stock BufferHandleCache::importBuffer (@ 0x241d4):
                             * reused IAllocator bufferId MUST transmit an empty NativeHandle. */
                            hph_ptr = nullptr;
                        } else if (granted[gi].has_raw_ints && granted[gi].attr_fd >= 0) {
                            memset(&hph, 0, sizeof(hph));
                            hph.version = DIJUN_XRING_HANDLE_VERSION;
                            hph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
                            hph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
                            hph.share_fd = granted[gi].dmabuf_fd;
                            hph.attr_fd = granted[gi].attr_fd;
                            memcpy(&hph.magic, granted[gi].raw_ints, sizeof(granted[gi].raw_ints));
                            hph_ptr = &hph;
                        } else {
                            uint64_t asz = 0ULL;
                            int afd = dijun_aidl_create_xring_attr_fd("dijun_hbm_meta", 0x20103ULL, &asz);
                            if (afd < 0) {
                                marshal_err = afd;
                                ok = false;
                                break;
                            }
                            if (local_owned_cnt < kMaxOwnedReplyFds &&
                                (!out_owned_attr_fds || local_owned_cnt < max_owned_attr_fds)) {
                                local_owned_fds[local_owned_cnt++] = afd;
                            } else {
                                close(afd);
                                marshal_err = -ENOSPC;
                                ok = false;
                                break;
                            }
                            dijun_aidl_fill_xring_private_handle(
                                &hph, granted[gi].dmabuf_fd, afd, asz,
                                granted[gi].width, granted[gi].height, granted[gi].stride,
                                static_cast<uint32_t>(granted[gi].hal_format), granted[gi].byte_size);
                            hph_ptr = &hph;
                        }
                        ok = dijun_aidl_parcel_write_i32(out_reply, 1) &&
                             write_stream_buffer_parcelable_xring(
                                 out_reply, granted[gi].stream_id, granted[gi].buffer_id, hph_ptr);
                    }
                }
                ok = ok && dijun_aidl_parcel_end_parcelable(out_reply, ret_sp);
            }
            if (!ok) {
                return rollback_hbm(marshal_err ? marshal_err : -ENOSPC);
            }

            pthread_mutex_lock(&mu_);
            for (size_t gi = 0u; gi < granted_cnt; ++gi) {
                const size_t pi = granted[gi].pool_idx;
                if (granted[gi].is_alloc_slot && pi < DIJUN_AIDL_MAX_HBM_POOL &&
                    hbm_pool_[pi].in_use && hbm_pool_[pi].buffer_id == granted[gi].buffer_id) {
                    hbm_pool_[pi].hal_cached = true;
                }
            }
            pthread_mutex_unlock(&mu_);

            if (out_owned_attr_fds && out_owned_attr_fd_cnt) {
                size_t moved = 0u;
                for (size_t fi = 0u; fi < local_owned_cnt; ++fi) {
                    if (moved < max_owned_attr_fds) {
                        out_owned_attr_fds[moved++] = local_owned_fds[fi];
                    } else {
                        close(local_owned_fds[fi]);
                    }
                }
                *out_owned_attr_fd_cnt = moved;
            } else {
                for (size_t fi = 0u; fi < local_owned_cnt; ++fi) {
                    close(local_owned_fds[fi]);
                }
            }
        } else {
            for (size_t fi = 0u; fi < local_owned_cnt; ++fi) {
                if (local_owned_fds[fi] >= 0) close(local_owned_fds[fi]);
            }
        }
        return 0;
    }

    if (tx_code == DIJUN_AIDL_TX_CB_RET_BUFFERS) {
        int32_t cnt = 0;
        if (!dijun_aidl_parcel_read_i32(&p, &cnt) || cnt < 0 || cnt > 32) return -EPROTO;
        for (int32_t i = 0; i < cnt; ++i) {
            int32_t present = 0;
            if (!dijun_aidl_parcel_read_i32(&p, &present)) return -EPROTO;
            if (present == 0) continue;
            ParsedStreamBuffer sb{};
            if (!read_stream_buffer_parcelable(&p, &sb)) return -EPROTO;
            pthread_mutex_lock(&mu_);
            ++diag_.hbm_buffer_returns;
            for (size_t pi = 0u; pi < DIJUN_AIDL_MAX_HBM_POOL; ++pi) {
                if (hbm_pool_[pi].in_use &&
                    hbm_pool_[pi].stream_id == sb.stream_id &&
                    hbm_pool_[pi].buffer_id == sb.buffer_id) {
                    hbm_pool_[pi].checked_out = false;
                    break;
                }
            }
            pthread_mutex_unlock(&mu_);
        }
        if (out_reply && out_reply->data) {
            if (!dijun_aidl_parcel_write_i32(out_reply, 0)) return -ENOSPC;
        }
        return 0;
    }

    return -EBADMSG; /* UNKNOWN_TRANSACTION (-74), matches stock BnCameraDeviceCallback */
}

int Os4AidlHalBackend::HandleCallbackTransaction(
    uint32_t tx_code,
    const struct dijun_aidl_parcel_buf *in_parcel,
    struct dijun_aidl_parcel_buf *out_reply)
{
    return HandleCallbackInternal(0ULL, tx_code, in_parcel, out_reply, nullptr, nullptr, 0u, nullptr);
}

int Os4AidlHalBackend::HandleCallbackTransactionForTarget(
    uint64_t target_ptr,
    uint32_t tx_code,
    const struct dijun_aidl_parcel_buf *in_parcel,
    struct dijun_aidl_parcel_buf *out_reply)
{
    return HandleCallbackInternal(target_ptr, tx_code, in_parcel, out_reply, nullptr, nullptr, 0u, nullptr);
}

int Os4AidlHalBackend::ProcessBinderReadStreamInternal(
    const uint8_t *rbuf,
    size_t consumed,
    struct dijun_aidl_parcel_buf *reply_out,
    bool *out_got_reply,
    const struct dijun_aidl_binder_wire_ops *wire_ops,
    DeferredCbBatch *deferred_out)
{
    if (out_got_reply) *out_got_reply = false;
    if (!rbuf || consumed == 0u) return 0;

    size_t pos = 0u;
    while (pos + 4u <= consumed) {
        uint32_t br = 0u;
        memcpy(&br, rbuf + pos, 4u);
        pos += 4u;

        /* NEVER break on BR_NOOP / BR_OK / BR_TRANSACTION_COMPLETE! */
        if (br == kBrNoop || br == kBrOk || br == kBrTxnComplete ||
            br == kBrSpawnLooper || br == kBrFinished || br == kBrOnewaySpam ||
            br == kBrTxnPendFrozen) {
            continue;
        }
        if (br == kBrDeadReply || br == kBrFailedReply || br == kBrFrozenReply) {
            pthread_mutex_lock(&mu_);
            SetTransportDeadLocked(true);
            pthread_cond_broadcast(&frame_cv_);
            pthread_mutex_unlock(&mu_);
            return -EPIPE;
        }
        if (br == kBrError || br == kBrAcquireResult) {
            int32_t err = 0;
            if (pos + 4u > consumed) return -EPROTO;
            memcpy(&err, rbuf + pos, 4u);
            pos += 4u;
            if (br == kBrError) return (err < 0) ? err : -EIO;
            continue;
        }
        if (br == kBrIncrefs || br == kBrAcquire) {
            if (pos + sizeof(AidlBinderPtrCookie) > consumed) return -EPROTO;
            AidlBinderPtrCookie pc{};
            memcpy(&pc, rbuf + pos, sizeof(pc));
            pos += sizeof(pc);
            if (wire_ops && wire_ops->write_cmd) {
                struct {
                    uint32_t cmd;
                    AidlBinderPtrCookie pc;
                } __attribute__((packed)) ack{};
                ack.cmd = (br == kBrIncrefs) ? kBcIncrefsDone : kBcAcquireDone;
                ack.pc = pc;
                (void)wire_ops->write_cmd(&ack, sizeof(ack), wire_ops->ctx);
            }
            pthread_mutex_lock(&mu_);
            ++diag_.binder_ref_acks;
            pthread_mutex_unlock(&mu_);
            continue;
        }
        if (br == kBrRelease || br == kBrDecrefs) {
            if (pos + sizeof(AidlBinderPtrCookie) > consumed) return -EPROTO;
            pos += sizeof(AidlBinderPtrCookie);
            continue;
        }
        if (br == kBrAttemptAcq) {
            if (pos + sizeof(AidlBinderPriPtrCookie) > consumed) return -EPROTO;
            pos += sizeof(AidlBinderPriPtrCookie);
            if (wire_ops && wire_ops->write_cmd) {
                struct {
                    uint32_t cmd;
                    int32_t  ok;
                } __attribute__((packed)) acq{};
                acq.cmd = kBcAcquireResult;
                acq.ok = 1;
                (void)wire_ops->write_cmd(&acq, sizeof(acq), wire_ops->ctx);
            }
            continue;
        }
        if (br == kBrDeadBinder) {
            if (pos + 8u > consumed) return -EPROTO;
            uint64_t cookie = 0ULL;
            memcpy(&cookie, rbuf + pos, 8u);
            pos += 8u;
            if (wire_ops && wire_ops->write_cmd) {
                struct {
                    uint32_t cmd;
                    uint64_t cookie;
                } __attribute__((packed)) dn{};
                dn.cmd = kBcDeadBinderDone;
                dn.cookie = cookie;
                (void)wire_ops->write_cmd(&dn, sizeof(dn), wire_ops->ctx);
            }
            pthread_mutex_lock(&mu_);
            SetTransportDeadLocked(true);
            pthread_cond_broadcast(&frame_cv_);
            pthread_mutex_unlock(&mu_);
            continue;
        }
        if (br == kBrClearDeathDn || br == kBrClearFreezeDn) {
            if (pos + 8u > consumed) return -EPROTO;
            pos += 8u;
            continue;
        }
        if (br == kBrFrozenBinder) {
            if (pos + sizeof(AidlBinderFrozenInfo) > consumed) return -EPROTO;
            pos += sizeof(AidlBinderFrozenInfo);
            continue;
        }
        if (br == kBrTransaction || br == kBrTransactionSc) {
            const size_t sz = (br == kBrTransactionSc) ? sizeof(AidlBinderTxnDataSecctx) : sizeof(AidlBinderTxnData);
            if (pos + sz > consumed) return -EPROTO;
            AidlBinderTxnData tr{};
            memcpy(&tr, rbuf + pos, sizeof(tr));
            pos += sz;

            struct dijun_aidl_parcel_buf cbp{};
            cbp.data = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(tr.data.ptr.buffer));
            cbp.size = static_cast<size_t>(tr.data_size);
            cbp.cap = cbp.size;

            /* Extract ALL incoming BINDER_TYPE_FD objects from tr.offsets (including >64) so none ever leak! */
            int rx_fds[DIJUN_AIDL_MAX_PARCEL_OFFSETS];
            size_t rx_fd_cnt = 0u;
            uint32_t excess_fds_closed = 0u;
            const bool offsets_misaligned = (tr.offsets_size % sizeof(uint64_t)) != 0u;
            const size_t ocnt = static_cast<size_t>(tr.offsets_size / sizeof(uint64_t));
            const auto *src_offs = reinterpret_cast<const uint64_t *>(static_cast<uintptr_t>(tr.data.ptr.offsets));
            const bool malformed_txn =
                (tr.data_size > 0u && !cbp.data) ||
                offsets_misaligned ||
                (ocnt > 0u && !src_offs);
            if (!malformed_txn && src_offs && cbp.data) {
                for (size_t oi = 0u; oi < ocnt; ++oi) {
                    const uint64_t off = src_offs[oi];
                    if (oi < DIJUN_AIDL_MAX_PARCEL_OFFSETS) {
                        cbp.offsets[cbp.offset_count++] = off;
                    }
                    if (binder_offset_in_bounds(off, cbp.size)) {
                        AidlFlatBinderObject fbo{};
                        memcpy(&fbo, cbp.data + static_cast<size_t>(off), sizeof(fbo));
                        if (fbo.hdr_type == kBinderTypeFd) {
                            int rfd = static_cast<int>(static_cast<uint32_t>(fbo.binder_or_handle));
                            if (rfd >= 0) {
                                if (rx_fd_cnt < DIJUN_AIDL_MAX_PARCEL_OFFSETS) {
                                    rx_fds[rx_fd_cnt++] = rfd;
                                    cbp.fds[cbp.fd_count++] = rfd;
                                } else {
                                    close(rfd);
                                    ++excess_fds_closed;
                                }
                            }
                        }
                    }
                }
            }

            /* 16 KiB fits max 24-buffer (DIJUN_AIDL_MAX_HBM_POOL=24) XRING HBM requestStreamBuffers reply (~8.3 KiB) with generous headroom */
            uint8_t cb_rep_storage[16384];
            struct dijun_aidl_parcel_buf cb_rep{};
            dijun_aidl_parcel_init(&cb_rep, cb_rep_storage, sizeof(cb_rep_storage));

            int owned_attr_fds[DIJUN_AIDL_MAX_HBM_POOL * 2u];
            size_t owned_attr_fd_cnt = 0u;
            const int cb_rc = malformed_txn
                                  ? -EPROTO
                                  : HandleCallbackInternal(
                                        tr.target.ptr, tr.code, &cbp, &cb_rep, deferred_out,
                                        owned_attr_fds, DIJUN_AIDL_MAX_HBM_POOL * 2u, &owned_attr_fd_cnt);

            if ((tr.flags & kBinderFlagOneway) == 0u && wire_ops) {
                if (cb_rc == 0) {
                    if (wire_ops->send_reply) {
                        (void)wire_ops->send_reply(&cb_rep, wire_ops->ctx);
                    }
                } else {
                    const int32_t bstatus = map_cb_err_to_binder_status(cb_rc);
                    if (wire_ops->send_status_reply) {
                        (void)wire_ops->send_status_reply(bstatus, wire_ops->ctx);
                    } else if (wire_ops->write_cmd) {
                        struct {
                            uint32_t cmd;
                            AidlBinderTxnData txn;
                        } __attribute__((packed)) rcmd{};
                        rcmd.cmd = kBcReply;
                        rcmd.txn.flags = kBinderFlagStatusCode;
                        rcmd.txn.data_size = sizeof(bstatus);
                        rcmd.txn.offsets_size = 0ULL;
                        rcmd.txn.data.ptr.buffer = reinterpret_cast<uintptr_t>(&bstatus);
                        rcmd.txn.data.ptr.offsets = 0ULL;
                        (void)wire_ops->write_cmd(&rcmd, sizeof(rcmd), wire_ops->ctx);
                    }
                }
            }

            /* Close ONLY transient attr_fds created inside HBM requestStreamBuffers reply */
            for (size_t fi = 0u; fi < owned_attr_fd_cnt; ++fi) {
                if (owned_attr_fds[fi] >= 0) {
                    close(owned_attr_fds[fi]);
                }
            }

            /* Reclaim ALL incoming callback FDs (e.g., releaseFence PFDs) -> ZERO FD leak! */
            for (size_t fi = 0u; fi < rx_fd_cnt; ++fi) {
                if (rx_fds[fi] >= 0) {
                    close(rx_fds[fi]);
                    ++excess_fds_closed;
                }
            }
            if (excess_fds_closed > 0u) {
                pthread_mutex_lock(&mu_);
                diag_.callback_fds_reclaimed += excess_fds_closed;
                pthread_mutex_unlock(&mu_);
            }

            if (wire_ops && wire_ops->free_buffer) {
                (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
            }
            continue;
        }
        if (br == kBrReply) {
            if (pos + sizeof(AidlBinderTxnData) > consumed) return -EPROTO;
            AidlBinderTxnData tr{};
            memcpy(&tr, rbuf + pos, sizeof(tr));
            pos += sizeof(tr);

            const size_t dsz = static_cast<size_t>(tr.data_size);
            const bool offsets_misaligned = (tr.offsets_size % sizeof(uint64_t)) != 0u;
            const size_t ocnt = static_cast<size_t>(tr.offsets_size / sizeof(uint64_t));
            const auto *src_data = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(tr.data.ptr.buffer));
            const auto *src_offs = reinterpret_cast<const uint64_t *>(static_cast<uintptr_t>(tr.data.ptr.offsets));
            const size_t safe_ocnt = (!offsets_misaligned && src_offs) ? ocnt : 0u;

            if (!reply_out || !reply_out->data) {
                close_binder_buf_fds(src_data, dsz, src_offs, safe_ocnt);
                if (wire_ops && wire_ops->free_buffer) {
                    (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
                }
                return -EINVAL;
            }

            if ((tr.flags & kBinderFlagStatusCode) != 0u) {
                if (dsz < 4u || !src_data) {
                    close_binder_buf_fds(src_data, dsz, src_offs, safe_ocnt);
                    if (wire_ops && wire_ops->free_buffer) {
                        (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
                    }
                    return -EPROTO;
                }
                int32_t bstatus = 0;
                memcpy(&bstatus, src_data, 4u);
                close_binder_buf_fds(src_data, dsz, src_offs, safe_ocnt);
                if (wire_ops && wire_ops->free_buffer) {
                    (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
                }
                if (bstatus == DIJUN_AIDL_STATUS_OK) {
                    reply_out->size = 0u;
                    reply_out->pos = 0u;
                    reply_out->offset_count = 0u;
                    reply_out->fd_count = 0u;
                    if (out_got_reply) *out_got_reply = true;
                    continue;
                }
                if (bstatus == DIJUN_AIDL_STATUS_DEAD_OBJECT) {
                    pthread_mutex_lock(&mu_);
                    SetTransportDeadLocked(true);
                    pthread_mutex_unlock(&mu_);
                    return -EPIPE;
                }
                return -EIO;
            }

            if ((dsz > 0u && !src_data) || offsets_misaligned || (ocnt > 0u && !src_offs)) {
                close_binder_buf_fds(src_data, dsz, src_offs, safe_ocnt);
                if (wire_ops && wire_ops->free_buffer) {
                    (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
                }
                return -EPROTO;
            }
            if (dsz > reply_out->cap) {
                close_binder_buf_fds(src_data, dsz, src_offs, safe_ocnt);
                if (wire_ops && wire_ops->free_buffer) {
                    (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
                }
                return -ENOSPC;
            }
            if (dsz > 0u && src_data) {
                memcpy(reply_out->data, src_data, dsz);
            }
            reply_out->size = dsz;
            reply_out->pos = 0u;
            reply_out->offset_count = 0u;
            reply_out->fd_count = 0u;
            for (size_t oi = 0u; oi < ocnt && oi < DIJUN_AIDL_MAX_PARCEL_OFFSETS; ++oi) {
                const uint64_t off = src_offs[oi];
                reply_out->offsets[reply_out->offset_count++] = off;
                /* CRITICAL Linux Binder ordering invariant: acquire handles BEFORE BC_FREE_BUFFER! */
                if (binder_offset_in_bounds(off, dsz)) {
                    AidlFlatBinderObject fbo{};
                    memcpy(&fbo, reply_out->data + static_cast<size_t>(off), sizeof(fbo));
                    if (fbo.hdr_type == kBinderTypeHandle && fbo.binder_or_handle != 0u &&
                        wire_ops && wire_ops->acquire_handle) {
                        (void)wire_ops->acquire_handle(static_cast<uint32_t>(fbo.binder_or_handle), wire_ops->ctx);
                    } else if (fbo.hdr_type == kBinderTypeFd) {
                        int rfd = static_cast<int>(static_cast<uint32_t>(fbo.binder_or_handle));
                        if (rfd >= 0 && reply_out->fd_count < DIJUN_AIDL_MAX_PARCEL_OFFSETS) {
                            reply_out->fds[reply_out->fd_count++] = rfd;
                        }
                    }
                }
            }
            if (ocnt > DIJUN_AIDL_MAX_PARCEL_OFFSETS) {
                close_binder_buf_fds(src_data, dsz, src_offs, safe_ocnt, DIJUN_AIDL_MAX_PARCEL_OFFSETS);
            }
            if (wire_ops && wire_ops->free_buffer) {
                (void)wire_ops->free_buffer(tr.data.ptr.buffer, wire_ops->ctx);
            }
            if (out_got_reply) *out_got_reply = true;
            /* Continue draining any trailing BR_* items in this read buffer! */
            continue;
        }
        return -EPROTO;
    }
    return 0;
}

int Os4AidlHalBackend::ProcessBinderReadStream(
    const uint8_t *rbuf,
    size_t consumed,
    struct dijun_aidl_parcel_buf *reply_out,
    bool *out_got_reply,
    const struct dijun_aidl_binder_wire_ops *wire_ops,
    bool defer_cb_sink)
{
    if (defer_cb_sink) {
        return ProcessBinderReadStreamInternal(
            rbuf, consumed, reply_out, out_got_reply, wire_ops, active_transact_deferred_);
    }
    DeferredCbBatch local_deferred;
    int rc = ProcessBinderReadStreamInternal(
        rbuf, consumed, reply_out, out_got_reply, wire_ops, &local_deferred);
    DispatchDeferredCallbacks(&local_deferred);
    return rc;
}

int Os4AidlHalBackend::YieldForRouteB(uint32_t max_budget_ms, uint64_t *out_elapsed_us)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    const uint64_t t0_us = NowUs();
    const uint32_t budget_ms = max_budget_ms ? max_budget_ms : (cfg_.yield_budget_ms ? cfg_.yield_budget_ms : DIJUN_AIDL_DEFAULT_YIELD_BUDGET_MS);

    /* Wave C1 Pillar 4: Cancel pending two-stage DPS jobs BEFORE ISP teardown so zero
     * background callbacks race <120ms Route-B preemption. */
    pthread_mutex_lock(&mu_);
    DijunDpsSessionManager *dps_mgr = dps_mgr_;
    __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&mu_);
    if (dps_mgr) {
        (void)dps_mgr->CancelAllPending(-ECANCELED, t0_us / 1000ULL);
    }

    CloseBinderTransportIo();
    ReleaseProviderLeaseIo();
    {
        /* P0-2: Unconditionally force-reclaim Layer-4 on Route-B preemption even if
         * lease_sock_fd_ == -1 (e.g. async warmup canceled mid-STARTING), guaranteeing
         * resident=0 / binderfs=0 strictly within the <120ms budget. */
        const uint64_t spent_ms = (NowUs() >= t0_us) ? ((NowUs() - t0_us) / 1000ULL) : 0ULL;
        uint32_t rem_ms = (budget_ms > spent_ms + 15u) ? static_cast<uint32_t>(budget_ms - spent_ms - 15u) : 20u;
        if (rem_ms > 80u) rem_ms = 80u;
        ReclaimProviderStackIo(/*force=*/true, rem_ms);
    }

    const uint64_t t1_us = NowUs();
    const uint64_t elapsed_us = (t1_us >= t0_us) ? (t1_us - t0_us) : 0ULL;

    pthread_mutex_lock(&mu_);
    initialized_ = false;
    SetTransportDeadLocked(false);
    last_settings_fps_min_ = 0;
    last_settings_fps_max_ = 0;
    last_stream_cfg_.fps_min = 0;
    last_stream_cfg_.fps_max = 0;
    diag_.last_yield_us = elapsed_us;
    if (elapsed_us > diag_.max_yield_us) diag_.max_yield_us = elapsed_us;
    ++diag_.yield_count;
    if (elapsed_us > static_cast<uint64_t>(budget_ms) * 1000ULL) {
        ++diag_.yield_budget_exceeded_count;
    }
    diag_.state = DIJUN_AIDL_STATE_YIELDED_ROUTEB;
    diag_.fail_stage = DIJUN_AIDL_STAGE_NONE;
    diag_.last_errno = 0;
    copy_str(diag_.reason, sizeof(diag_.reason), "yielded_to_route_b_anco_miuicamera");
    if (out_elapsed_us) *out_elapsed_us = elapsed_us;
    pthread_cond_broadcast(&frame_cv_);
    pthread_mutex_unlock(&mu_);

    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return (elapsed_us <= static_cast<uint64_t>(budget_ms) * 1000ULL) ? 0 : -ETIMEDOUT;
}

int Os4AidlHalBackend::ReacquireAfterRouteB()
{
    struct dijun_aidl_backend_cfg saved_cfg{};
    pthread_mutex_lock(&mu_);
    if (!has_cfg_) {
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }
    saved_cfg = cfg_;
    pthread_mutex_unlock(&mu_);

    int rc = Init(&saved_cfg);
    if (rc == 0) {
        pthread_mutex_lock(&mu_);
        ++diag_.reacquire_count;
        pthread_mutex_unlock(&mu_);
    }
    return rc;
}

int Os4AidlHalBackend::RejectForbiddenAidlTorchCall(uint32_t tx_code)
{
    (void)tx_code;
    pthread_mutex_lock(&mu_);
    ++diag_.blocked_aidl_torch_calls;
    diag_.torch_single_writer_guarded = true;
    pthread_mutex_unlock(&mu_);
    return -EPERM;
}

void Os4AidlHalBackend::GetDiag(struct dijun_aidl_backend_diag *out) const
{
    if (!out) return;
    pthread_mutex_lock(&mu_);
    *out = diag_;
    pthread_mutex_unlock(&mu_);
}

void Os4AidlHalBackend::FillHalStatus(struct dijun_os4_hal_status *out) const
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&mu_);
    if (diag_.state == DIJUN_AIDL_STATE_READY ||
        diag_.state == DIJUN_AIDL_STATE_STREAMING ||
        diag_.state == DIJUN_AIDL_STATE_STANDBY_IDLE) {
        out->backend = DIJUN_CAM_BACKEND_OS4_HW;
        out->xrisp_present = 1u;
        out->isp_fw_present = 1u;
        out->provider_loaded = (diag_.state == DIJUN_AIDL_STATE_STANDBY_IDLE) ? 0u : 1u;
        out->mapper_loaded = 1u;
        out->hw_camera_count = diag_.discovered_camera_count;
        copy_str(out->reason, sizeof(out->reason), diag_.reason[0] ? diag_.reason : "aidl_v2_provider_ready");
    } else {
        out->backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        out->provider_loaded = 0u;
        out->hw_camera_count = diag_.discovered_camera_count;
        snprintf(out->reason, sizeof(out->reason), "aidl_%s:%s:%s",
                 dijun_aidl_state_name(diag_.state),
                 dijun_aidl_stage_name(diag_.fail_stage),
                 diag_.reason[0] ? diag_.reason : "none");
    }
    pthread_mutex_unlock(&mu_);
}

void Os4AidlHalBackend::GetLatestHwMeta(struct dijun_hw_result_meta *out) const
{
    if (!out) return;
    pthread_mutex_lock(&mu_);
    *out = latest_hw_meta_;
    pthread_mutex_unlock(&mu_);
}

void Os4AidlHalBackend::FillHwDiag(struct dijun_os4_hw_diag *out) const
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&mu_);
    out->stream_configured = (diag_.state == DIJUN_AIDL_STATE_STREAMING && diag_.configured_stream_count > 0u) ? 1u : 0u;
    out->last_hw_error = diag_.last_errno;
    out->active_sensor_id = diag_.active_physical_sensor_id ? diag_.active_physical_sensor_id : diag_.active_ohos_sensor_id;
    out->hw_frames_delivered = diag_.frames_delivered_ok;
    out->last_hal_zoom_x100 = diag_.active_rel_zoom_x100;
    out->last_hal_op_mode = static_cast<int32_t>(diag_.active_op_mode);
    out->sat_node_present = diag_.sat_0x9002_enabled ? 1u : 0u;
    out->sat_dual_standby_ready = (diag_.sat_0x9002_enabled && diag_.uw_06x_ready && diag_.tele_5x_ready) ? 1u : 0u;
    out->isp_yielded_route_b = (diag_.state == DIJUN_AIDL_STATE_YIELDED_ROUTEB) ? 1u : 0u;
    out->route_b_yield_count = diag_.yield_count;
    out->route_b_reacquire_count = diag_.reacquire_count;
    out->last_route_b_yield_us = diag_.last_yield_us;
    out->raw16_capture_ok = diag_.raw16_captures_ok;
    out->bayer_cfa_pattern = 3u;
    copy_str(out->last_stage, sizeof(out->last_stage), dijun_aidl_stage_name(diag_.fail_stage));
    pthread_mutex_unlock(&mu_);
}

size_t Os4AidlHalBackend::FormatDiagSummary(char *buf, size_t cap) const
{
    if (!buf || cap == 0u) return 0u;
    struct dijun_aidl_backend_diag d{};
    GetDiag(&d);
    const uint32_t stills_nv12 = (d.still_captures_ok >= d.still_blob_captures_ok)
                                     ? (d.still_captures_ok - d.still_blob_captures_ok)
                                     : 0u;
    int n = snprintf(
        buf, cap,
        "aidl_state=%s\n"
        "aidl_fail_stage=%s\n"
        "aidl_last_errno=%d\n"
        "aidl_reason=%s\n"
        "provider_status=%s\n"
        "provider_handle=%u\n"
        "allocator_handle=%u\n"
        "alloc_buffers=total:%u,active:%u\n"
        "provider_lease_id=%llu\n"
        "lease_keepalive=%u\n"
        "lease_heartbeats_ok=%u\n"
        "reconnects=att:%u,ok:%u,idle_releases:%u\n"
        "discovered_cameras=%u\n"
        "physical_cameras=%u\n"
        "logical_rear_ready=%u\n"
        "sat_0x9002_enabled=%u\n"
        "active_hbm_enabled=%u\n"
        "lenses_ready=uw06:%u,wide1:%u,tele5:%u,front:%u\n"
        "vendor_tags=%u\n"
        "truth_dict=loaded:%u,matched:%u,unmatched:%u\n"
        "active_aidl_id=%s\n"
        "active_ohos_sensor=%u\n"
        "active_physical_sensor=%u\n"
        "route_zoom_x100=%u\n"
        "active_rel_zoom_x100=%u\n"
        "active_op_mode=0x%04x\n"
        "lens_switch_count=%u\n"
        "video_format=0x%x\n"
        "video_dataspace=0x%08x\n"
        "video_chroma_order=%s\n"
        "requests_sent=%u\n"
        "frames_delivered=%u\n"
        "frame_wait_timeouts=%u\n"
        "transact_timeouts=%u\n"
        "stills_ok=total:%u,nv12:%u,blob:%u,raw16:%u\n"
        "callbacks=shutter:%u,result:%u,error:%u,fds_reclaimed:%u\n"
        "cb_meta=meta_queries:%u,prov_status_events:%u\n"
        "hbm=req:%u,ret:%u,fmq:%u,ref_acks:%u\n"
        "arbitration_yield=count:%u,reacquire:%u,last_us:%llu,max_us:%llu,budget_exceeded:%u\n"
        "torch_single_writer_guarded=%u\n"
        "blocked_aidl_torch_calls=%u\n"
        "bgservice=handle:%u,cid:%d,reg:%u,ev:%u\n"
        "preview_pipeline=depth:%u,peak:%u,cb_looper:%u\n"
        "hbm_mmap_cache=hits:%u,misses:%u\n"
        "still_blob=ok:%u,blob_rej:%u,yuv_rej:%u,sof_mismatch:%u,sdk_sync:%u,death_reg:%u,fmt:0x%x,buf_sz:%u\n"
        "dead_transport_fast_fails=%u\n"
        "b43_3=hfr_fb60:%u,macro_tele:%u,highres_wide:%u,vid_sat:%u,blob_tz_patch:%u,blob_tz_skip:%u\n"
        "b44_2=vid_cap_san:%u,shd_rt_fb:%u\n"
        "r6_1=trunc_err:%u,highres_blob:%u\n"
        "r7_1=cinema_no_sat:%u,highres_dual_out:%u\n"
        "r3_cam=hr_retry:%u,hr_gpm_guard:%u,night_fb:%u,night_flush:%u,night_reclaim:%u,hfr_ovlp:%u,night_sn_off:%u,hr_gpm_off:%u\n",
        dijun_aidl_state_name(d.state),
        dijun_aidl_stage_name(d.fail_stage),
        d.last_errno,
        d.reason[0] ? d.reason : "none",
        d.provider_status_line[0] ? d.provider_status_line : "none",
        d.provider_handle,
        d.allocator_handle,
        d.alloc_buffers_allocated,
        d.alloc_buffers_active,
        static_cast<unsigned long long>(d.provider_lease_id),
        d.lease_keepalive_active ? 1u : 0u,
        d.lease_heartbeats_ok,
        d.reconnect_attempts,
        d.reconnect_successes,
        d.idle_lease_releases,
        d.discovered_camera_count,
        d.physical_camera_count,
        d.logical_rear_ready ? 1u : 0u,
        d.sat_0x9002_enabled ? 1u : 0u,
        d.active_hbm_enabled ? 1u : 0u,
        d.uw_06x_ready ? 1u : 0u,
        d.wide_1x_ready ? 1u : 0u,
        d.tele_5x_ready ? 1u : 0u,
        d.front_ready ? 1u : 0u,
        d.vendor_tag_count,
        d.truth_dict_loaded_count,
        d.truth_dict_matched_count,
        d.truth_dict_unmatched_count,
        d.active_aidl_id[0] ? d.active_aidl_id : "none",
        d.active_ohos_sensor_id,
        d.active_physical_sensor_id,
        d.route_zoom_x100,
        d.active_rel_zoom_x100,
        d.active_op_mode,
        d.lens_switch_count,
        static_cast<unsigned>(d.video_pixel_format),
        static_cast<unsigned>(d.video_dataspace),
        (d.video_chroma_order == DIJUN_AIDL_CHROMA_UV_YCBCR) ? "UV_YCBCR" : "VU_YCRCB",
        d.capture_requests_sent,
        d.frames_delivered_ok,
        d.frame_wait_timeouts,
        d.transact_timeouts,
        d.still_captures_ok,
        stills_nv12,
        d.still_blob_captures_ok,
        d.raw16_captures_ok,
        d.callback_shutter_events,
        d.callback_results_received,
        d.callback_error_events,
        d.callback_fds_reclaimed,
        d.callback_meta_queries,
        d.provider_status_events,
        d.hbm_buffer_requests,
        d.hbm_buffer_returns,
        d.fmq_results_observed,
        d.binder_ref_acks,
        d.yield_count,
        d.reacquire_count,
        static_cast<unsigned long long>(d.last_yield_us),
        static_cast<unsigned long long>(d.max_yield_us),
        d.yield_budget_exceeded_count,
        d.torch_single_writer_guarded ? 1u : 0u,
        d.blocked_aidl_torch_calls,
        d.bgservice_handle,
        d.bgservice_client_id,
        d.bgservice_registered ? 1u : 0u,
        d.bgservice_cb_events,
        d.preview_pipeline_depth,
        d.preview_inflight_peak,
        d.cb_looper_active ? 1u : 0u,
        d.hbm_mmap_cache_hits,
        d.hbm_mmap_cache_misses,
        d.still_blob_captures_ok,
        d.still_blob_integrity_rejects,
        d.still_yuv_stride_rejects,
        d.still_sof_dim_mismatches,
        d.sdk_sync_snapshot_enabled ? 1u : 0u,
        d.death_notifications_registered,
        static_cast<unsigned>(d.last_still_stream_format),
        d.last_still_buffer_size,
        d.dead_transport_fast_fails,
        d.hfr_fallback_60fps_count,
        d.macro_physical_tele_routes,
        d.high_res_physical_wide_routes,
        d.video_sat_sessions_configured,
        d.rear_blob_exif_tz_patched,
        d.rear_blob_exif_tz_skipped,
        d.video_cap_dims_sanitized_count,
        d.super_hd_runtime_fallback_normal_count,
        d.gralloc_copy_truncation_errors,
        d.highres_blob_sessions_configured,
        d.video_cinema_sat_bypass_count,
        d.highres_dual_out_requests,
        d.highres_normal_reconnect_retry_count,
        d.highres_gpm_preflight_guarded,
        d.night_still_timeout_fallback_count,
        d.night_still_flush_count,
        d.night_still_force_reclaim_count,
        d.hfr_overlap_batches_submitted,
        d.night_supernight_latched_off ? 1u : 0u,
        d.normal_highres_8192_gpm_latched_off ? 1u : 0u);
    if (n <= 0) return 0u;
    return (static_cast<size_t>(n) < cap) ? static_cast<size_t>(n) : (cap - 1u);
}

/* ==================== Default Linux 6.18 Binder & Lease Ops ==================== */

void Os4AidlHalBackend::EnsureThreadInLooperLocked(int bfd)
{
    if (bfd < 0) return;
    const int cur_tid = static_cast<int>(syscall(SYS_gettid));
    if (cur_tid <= 0) return;

    bool already_in_looper = false;
    pthread_mutex_lock(&binder_tid_mu_);
    for (size_t i = 0u; i < linux_binder_.looper_tid_count; ++i) {
        if (linux_binder_.looper_tids[i] == cur_tid) {
            already_in_looper = true;
            break;
        }
    }
    pthread_mutex_unlock(&binder_tid_mu_);

    if (already_in_looper) return;

    const uint32_t enter_cmd = kBcEnterLooper;
    if (binder_write_raw_cmd(bfd, &enter_cmd, sizeof(enter_cmd)) != 0) {
        return;
    }

    pthread_mutex_lock(&binder_tid_mu_);
    bool present = false;
    for (size_t i = 0u; i < linux_binder_.looper_tid_count; ++i) {
        if (linux_binder_.looper_tids[i] == cur_tid) {
            present = true;
            break;
        }
    }
    if (!present) {
        if (linux_binder_.looper_tid_count < LinuxBinderState::kMaxLooperTids) {
            linux_binder_.looper_tids[linux_binder_.looper_tid_count++] = cur_tid;
        } else {
            memmove(linux_binder_.looper_tids, linux_binder_.looper_tids + 1u,
                    (LinuxBinderState::kMaxLooperTids - 1u) * sizeof(int));
            linux_binder_.looper_tids[LinuxBinderState::kMaxLooperTids - 1u] = cur_tid;
        }
    }
    pthread_mutex_unlock(&binder_tid_mu_);
}

int Os4AidlHalBackend::DefaultOpenBinder(const char *binder_path, void *ctx)
{
    auto *self = static_cast<Os4AidlHalBackend *>(ctx);
    if (!self || !binder_path || !binder_path[0]) return -EINVAL;
    DefaultCloseBinder(ctx);

    int fd = open(binder_path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;

    AidlBinderVersion ver{};
    if (binder_ioctl_call(fd, kIoctlBinderVersion, &ver) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (ver.protocol_version != kBinderProtoV8) {
        close(fd);
        return -EPROTO;
    }

    uint32_t max_threads = 4u;
    (void)binder_ioctl_call(fd, kIoctlBinderSetMaxThreads, &max_threads);

    void *base = mmap(nullptr, kBinderMmapBytes, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0);
    if (base == MAP_FAILED) {
        int e = -errno;
        close(fd);
        return e;
    }

    pthread_rwlock_wrlock(&self->binder_rwlock_);
    self->linux_binder_.fd = fd;
    self->linux_binder_.mmap_base = base;
    self->linux_binder_.mmap_size = kBinderMmapBytes;
    pthread_mutex_lock(&self->binder_tid_mu_);
    memset(self->linux_binder_.looper_tids, 0, sizeof(self->linux_binder_.looper_tids));
    self->linux_binder_.looper_tid_count = 0u;
    memset(self->linux_binder_.dirty_tids, 0, sizeof(self->linux_binder_.dirty_tids));
    self->linux_binder_.dirty_tid_count = 0u;
    self->linux_binder_.dirty_tids_overflow = false;
    pthread_mutex_unlock(&self->binder_tid_mu_);
    /* Register opening thread as a Binder Looper so kernel routes callbacks reliably */
    self->EnsureThreadInLooperLocked(fd);
    pthread_rwlock_unlock(&self->binder_rwlock_);
    return 0;
}

void Os4AidlHalBackend::DefaultCloseBinder(void *ctx)
{
    auto *self = static_cast<Os4AidlHalBackend *>(ctx);
    if (!self) return;
    /* Exclusive wrlock drains any concurrent DefaultPumpCallbacks/DefaultTransact before munmap/close */
    pthread_rwlock_wrlock(&self->binder_rwlock_);
    const int cur_tid = static_cast<int>(syscall(SYS_gettid));
    bool cur_tid_in_looper = false;
    pthread_mutex_lock(&self->binder_tid_mu_);
    if (cur_tid > 0) {
        for (size_t i = 0u; i < self->linux_binder_.looper_tid_count; ++i) {
            if (self->linux_binder_.looper_tids[i] == cur_tid) {
                cur_tid_in_looper = true;
                break;
            }
        }
    }
    memset(self->linux_binder_.looper_tids, 0, sizeof(self->linux_binder_.looper_tids));
    self->linux_binder_.looper_tid_count = 0u;
    memset(self->linux_binder_.dirty_tids, 0, sizeof(self->linux_binder_.dirty_tids));
    self->linux_binder_.dirty_tid_count = 0u;
    self->linux_binder_.dirty_tids_overflow = false;
    pthread_mutex_unlock(&self->binder_tid_mu_);

    /* Only emit BC_EXIT_LOOPER if this closing thread previously entered the Binder looper */
    if (self->linux_binder_.fd >= 0 && cur_tid_in_looper) {
        const uint32_t exit_cmd = kBcExitLooper;
        (void)binder_write_raw_cmd(self->linux_binder_.fd, &exit_cmd, sizeof(exit_cmd));
    }
    if (self->linux_binder_.mmap_base && self->linux_binder_.mmap_size > 0u) {
        munmap(self->linux_binder_.mmap_base, self->linux_binder_.mmap_size);
    }
    self->linux_binder_.mmap_base = nullptr;
    self->linux_binder_.mmap_size = 0u;
    if (self->linux_binder_.fd >= 0) {
        close(self->linux_binder_.fd);
        self->linux_binder_.fd = -1;
    }
    pthread_rwlock_unlock(&self->binder_rwlock_);
}

int Os4AidlHalBackend::DefaultAcquireHandle(uint32_t handle, void *ctx)
{
    auto *self = static_cast<Os4AidlHalBackend *>(ctx);
    if (!self || handle == 0u) return -EINVAL;
    ScopedRwRdLock rd(&self->binder_rwlock_);
    if (self->linux_binder_.fd < 0) return -EINVAL;
    int rc = binder_write_single_u32_cmd(self->linux_binder_.fd, kBcIncrefs, handle);
    if (rc != 0) return rc;
    return binder_write_single_u32_cmd(self->linux_binder_.fd, kBcAcquire, handle);
}

int Os4AidlHalBackend::DefaultReleaseHandle(uint32_t handle, void *ctx)
{
    auto *self = static_cast<Os4AidlHalBackend *>(ctx);
    if (!self || handle == 0u) return -EINVAL;
    ScopedRwRdLock rd(&self->binder_rwlock_);
    if (self->linux_binder_.fd < 0) return -EINVAL;
    (void)binder_write_single_u32_cmd(self->linux_binder_.fd, kBcRelease, handle);
    return binder_write_single_u32_cmd(self->linux_binder_.fd, kBcDecrefs, handle);
}

namespace {

int linux_wire_write_cmd(const void *buf, size_t len, void *ctx)
{
    auto *fdp = static_cast<int *>(ctx);
    return (fdp && *fdp >= 0) ? binder_write_raw_cmd(*fdp, buf, len) : -EBADF;
}

int linux_wire_send_reply(const struct dijun_aidl_parcel_buf *reply, void *ctx)
{
    auto *fdp = static_cast<int *>(ctx);
    return (fdp && *fdp >= 0) ? binder_send_reply_parcel(*fdp, reply) : -EBADF;
}

int linux_wire_send_status_reply(int32_t status_code, void *ctx)
{
    auto *fdp = static_cast<int *>(ctx);
    return (fdp && *fdp >= 0) ? binder_send_status_reply(*fdp, status_code) : -EBADF;
}

int linux_wire_free_buffer(uint64_t ptr, void *ctx)
{
    auto *fdp = static_cast<int *>(ctx);
    return (fdp && *fdp >= 0) ? binder_write_free_buffer(*fdp, ptr) : -EBADF;
}

int linux_wire_acquire_handle(uint32_t handle, void *ctx)
{
    auto *fdp = static_cast<int *>(ctx);
    if (!fdp || *fdp < 0 || handle == 0u) return -EINVAL;
    int rc = binder_write_single_u32_cmd(*fdp, kBcIncrefs, handle);
    if (rc != 0) return rc;
    return binder_write_single_u32_cmd(*fdp, kBcAcquire, handle);
}

} // namespace

bool Os4AidlHalBackend::IsTidDirty(int tid) const
{
    if (tid <= 0) return true;
    pthread_mutex_lock(&binder_tid_mu_);
    bool dirty = linux_binder_.dirty_tids_overflow;
    if (!dirty) {
        for (size_t i = 0u; i < linux_binder_.dirty_tid_count; ++i) {
            if (linux_binder_.dirty_tids[i] == tid) {
                dirty = true;
                break;
            }
        }
    }
    pthread_mutex_unlock(&binder_tid_mu_);
    return dirty;
}

void Os4AidlHalBackend::MarkTidDirty(int tid)
{
    if (tid <= 0) return;
    pthread_mutex_lock(&binder_tid_mu_);
    for (size_t i = 0u; i < linux_binder_.dirty_tid_count; ++i) {
        if (linux_binder_.dirty_tids[i] == tid) {
            pthread_mutex_unlock(&binder_tid_mu_);
            return;
        }
    }
    if (linux_binder_.dirty_tid_count < LinuxBinderState::kMaxDirtyTids) {
        linux_binder_.dirty_tids[linux_binder_.dirty_tid_count++] = tid;
    } else {
        linux_binder_.dirty_tids_overflow = true;
    }
    pthread_mutex_unlock(&binder_tid_mu_);
}

void Os4AidlHalBackend::ClearDirtyTids()
{
    pthread_mutex_lock(&binder_tid_mu_);
    memset(linux_binder_.dirty_tids, 0, sizeof(linux_binder_.dirty_tids));
    linux_binder_.dirty_tid_count = 0u;
    linux_binder_.dirty_tids_overflow = false;
    pthread_mutex_unlock(&binder_tid_mu_);
}

namespace {

struct IsolatedTxShared {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            hold_done;
};

struct IsolatedTxArgs {
    Os4AidlHalBackend                 *self;
    IsolatedTxShared                  *shared;
    uint32_t                           handle;
    uint32_t                           code;
    uint32_t                           flags;
    const struct dijun_aidl_parcel_buf *req;
    struct dijun_aidl_parcel_buf       *reply;
    uint32_t                           timeout_ms;
    void                               *deferred_out;
    bool                               allow_park_on_collision;
    bool                               tid_collision;
    bool                               done;
    int                                rc;
};

} // namespace

int Os4AidlHalBackend::DefaultTransactCore(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    Os4AidlHalBackend *self,
    uint32_t timeout_ms,
    DeferredCbBatch *deferred_target)
{
    constexpr uint32_t kMaxPollSliceMs = 20u;
    const uint64_t deadline_us = DefaultNowUs(nullptr) + static_cast<uint64_t>(timeout_ms) * 1000ULL;

    struct {
        uint32_t cmd;
        AidlBinderTxnData txn;
    } __attribute__((packed)) wcmd{};
    wcmd.cmd = kBcTransaction;
    wcmd.txn.target.handle = handle;
    wcmd.txn.code = code;
    wcmd.txn.flags = flags;
    wcmd.txn.data_size = static_cast<uint64_t>(req->size);
    wcmd.txn.offsets_size = static_cast<uint64_t>(req->offset_count * sizeof(uint64_t));
    wcmd.txn.data.ptr.buffer = reinterpret_cast<uintptr_t>(req->data);
    wcmd.txn.data.ptr.offsets = reinterpret_cast<uintptr_t>(req->offsets);

    size_t write_off = 0u;
    size_t write_rem = sizeof(wcmd);
    bool got_reply = false;
    bool prev_read_had_data = false;
    uint32_t consec_unpolled = 0u;
    bool timed_out = false;
    int rc = -ETIMEDOUT;

    for (int iter = 0; iter < 65536; ++iter) {
        if (__atomic_load_n(&self->transport_dead_atomic_, __ATOMIC_ACQUIRE) != 0) {
            rc = -EPIPE;
            break;
        }
        if (DefaultNowUs(nullptr) >= deadline_us) {
            timed_out = true;
            rc = -ETIMEDOUT;
            break;
        }
        bool done_loop = false;
        bool write_eagain_backoff = false;
        {
            ScopedRwRdLock rd(&self->binder_rwlock_);
            int bfd = self->linux_binder_.fd;
            if (bfd < 0) {
                rc = -EINVAL;
                break;
            }

            if (write_rem == 0u && (!prev_read_had_data || consec_unpolled >= 2u)) {
                consec_unpolled = 0u;
                const uint64_t now_us = DefaultNowUs(nullptr);
                if (now_us >= deadline_us) {
                    timed_out = true;
                    rc = -ETIMEDOUT;
                    break;
                }
                const uint64_t rem_ms = (deadline_us - now_us + 999ULL) / 1000ULL;
                const int slice_ms = static_cast<int>((rem_ms > kMaxPollSliceMs) ? kMaxPollSliceMs : rem_ms);
                struct pollfd pfd{};
                pfd.fd = bfd;
                pfd.events = POLLIN;
                int pr = poll(&pfd, 1, slice_ms);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    rc = -errno;
                    break;
                }
                if (pr == 0) {
                    /* Release binder_rwlock_ between <=20ms slices so concurrent CloseBinder/Yield never blocks */
                    continue;
                }
                if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && !(pfd.revents & POLLIN)) {
                    rc = -EPIPE;
                    break;
                }
            } else if (write_rem == 0u) {
                ++consec_unpolled;
            }

            struct dijun_aidl_binder_wire_ops wops = {
                &linux_wire_write_cmd,
                &linux_wire_send_reply,
                &linux_wire_free_buffer,
                &linux_wire_acquire_handle,
                &bfd,
                &linux_wire_send_status_reply,
            };

            uint8_t rbuf[2048];
            AidlBinderWriteRead bwr{};
            if (write_rem > 0u) {
                /* P1-3b: First pass with write_rem > 0 MUST set read_size = 0 on O_NONBLOCK binder fd
                 * so kernel executes BC_TRANSACTION without spamming -EAGAIN (-11); reply is read only
                 * after poll(POLLIN) reports ready. */
                bwr.write_size = static_cast<uint64_t>(write_rem);
                bwr.write_buffer = reinterpret_cast<uintptr_t>(&wcmd) + write_off;
                bwr.read_size = 0u;
                bwr.read_buffer = 0u;
            } else {
                bwr.read_size = sizeof(rbuf);
                bwr.read_buffer = reinterpret_cast<uintptr_t>(rbuf);
            }

            if (binder_ioctl_call(bfd, kIoctlBinderWriteRead, &bwr) != 0) {
                const int io_err = errno;
                if (io_err == EINTR || io_err == EAGAIN) {
                    if (bwr.write_consumed > bwr.write_size) {
                        rc = -EIO;
                        break;
                    }
                    if (bwr.write_consumed > 0u) {
                        write_off += static_cast<size_t>(bwr.write_consumed);
                        write_rem -= static_cast<size_t>(bwr.write_consumed);
                    }
                    if (bwr.read_consumed > sizeof(rbuf)) {
                        rc = -EPROTO;
                        break;
                    }
                    if (bwr.read_consumed == 0u) {
                        if (io_err == EAGAIN && write_rem > 0u && bwr.write_consumed == 0u) {
                            write_eagain_backoff = true;
                        }
                        prev_read_had_data = false;
                        consec_unpolled = 0u;
                        if (!write_eagain_backoff) continue;
                    }
                    /* If kernel populated bwr.read_consumed > 0 before EINTR/EAGAIN,
                     * fall through to process rbuf so BR_REPLY/BR_TRANSACTION are never dropped! */
                } else {
                    rc = -io_err;
                    break;
                }
            } else {
                if (bwr.write_consumed > bwr.write_size) {
                    rc = -EIO;
                    break;
                }
                if (bwr.write_consumed > 0u) {
                    write_off += static_cast<size_t>(bwr.write_consumed);
                    write_rem -= static_cast<size_t>(bwr.write_consumed);
                } else if (write_rem > 0u && bwr.read_consumed == 0u) {
                    write_eagain_backoff = true;
                }
            }
            if (!write_eagain_backoff) {
                if (bwr.read_consumed > sizeof(rbuf)) {
                    rc = -EPROTO;
                    break;
                }
                bool only_noop = (bwr.read_consumed == 4u);
                if (only_noop) {
                    uint32_t w0 = 0u;
                    memcpy(&w0, rbuf, 4u);
                    only_noop = (w0 == kBrNoop);
                }
                prev_read_had_data = (bwr.read_consumed > 0u && !only_noop);
                if (bwr.read_consumed > 0u) {
                    int prc = self->ProcessBinderReadStreamInternal(
                        rbuf, static_cast<size_t>(bwr.read_consumed),
                        reply, &got_reply, &wops, deferred_target);
                    if (prc != 0) {
                        rc = prc;
                        done_loop = true;
                    } else if (got_reply) {
                        rc = 0;
                        done_loop = true;
                    }
                }
            }
        }
        if (done_loop) break;
        if (write_eagain_backoff) {
            if (DefaultNowUs(nullptr) >= deadline_us) {
                timed_out = true;
                rc = -ETIMEDOUT;
                break;
            }
            /* Brief lock-free 1ms yield so persistent EAGAIN or zero-progress during write_rem > 0u
             * neither starves concurrent CloseBinder nor exhausts iter budget before deadline_us. */
            struct pollfd dummy{};
            (void)poll(&dummy, 0, 1);
        }
    }

    if (!got_reply && rc == -ETIMEDOUT) {
        timed_out = true;
    }

    if (timed_out && !got_reply) {
        if ((flags & kBinderFlagOneway) == 0u) {
            /* Mark this Linux tid dirty whenever a synchronous BC_TRANSACTION times out
             * before BR_REPLY arrives, so no subsequent sync cleanup transaction ever
             * reuses a thread whose kernel binder_thread->transaction_stack is non-NULL
             * or mis-reads a late BR_REPLY queued on this thread's todo list. */
            self->MarkTidDirty(static_cast<int>(syscall(SYS_gettid)));
        }
        pthread_mutex_lock(&self->mu_);
        ++self->diag_.transact_timeouts;
        self->session_invalidated_ = true;
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ || code == DIJUN_AIDL_TX_SESS_FLUSH) {
            /* P0-1b + b000039 Bug A3a: NEVER forcibly latch transport_dead_ or close the live
             * Linux binder fd on a single processCaptureRequest or flush timeout!
             * Closing the binder fd without sending DIJUN_AIDL_TX_SESS_CLOSE delivers
             * BR_DEAD_BINDER to an in-flight XrCamProvider and triggers unconditional
             * AidlCameraDeviceSession::serviceDied() abort() + vfs_coredump D-state.
             * Keep transport alive so CloseActiveSessionIo() can send bounded SESS_CLOSE
             * on a fresh isolated thread with transaction_stack == NULL. */
            self->reconnect_not_before_us_ = DefaultNowUs(nullptr) + 500000ULL;
        } else {
            self->SetTransportDeadLocked(true);
        }
        pthread_cond_broadcast(&self->frame_cv_);
        pthread_mutex_unlock(&self->mu_);
    }

    return rc;
}

int Os4AidlHalBackend::RunIsolatedSyncTransact(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    Os4AidlHalBackend *self,
    uint32_t timeout_ms,
    DeferredCbBatch *deferred_out)
{
    constexpr size_t kMaxCleanTidAttempts = 4u;
    IsolatedTxShared shared{};
    if (pthread_mutex_init(&shared.mu, nullptr) != 0) {
        return -ENOMEM;
    }
    if (pthread_cond_init(&shared.cv, nullptr) != 0) {
        pthread_mutex_destroy(&shared.mu);
        return -ENOMEM;
    }

    struct WorkerEntry {
        static void *Run(void *vp)
        {
            auto *a = static_cast<IsolatedTxArgs *>(vp);
            const int wtid = static_cast<int>(syscall(SYS_gettid));
            if (a->self->IsTidDirty(wtid)) {
                pthread_mutex_lock(&a->shared->mu);
                a->tid_collision = true;
                a->rc = -EDEADLK;
                a->done = true;
                pthread_cond_broadcast(&a->shared->cv);
                if (a->allow_park_on_collision) {
                    /* Keep colliding thread alive until replacement attempt gets a distinct
                     * OS tid, then exit cleanly so every spawned worker is joined before close(bfd). */
                    while (!a->shared->hold_done) {
                        pthread_cond_wait(&a->shared->cv, &a->shared->mu);
                    }
                }
                pthread_mutex_unlock(&a->shared->mu);
                return nullptr;
            }
            const int r = Os4AidlHalBackend::DefaultTransactCore(
                a->handle, a->code, a->flags, a->req, a->reply,
                a->self, a->timeout_ms,
                static_cast<Os4AidlHalBackend::DeferredCbBatch *>(a->deferred_out));
            pthread_mutex_lock(&a->shared->mu);
            a->rc = r;
            a->done = true;
            pthread_cond_broadcast(&a->shared->cv);
            pthread_mutex_unlock(&a->shared->mu);
            return nullptr;
        }
    };

    pthread_t threads[kMaxCleanTidAttempts]{};
    IsolatedTxArgs args[kMaxCleanTidAttempts]{};
    size_t spawned = 0u;
    int final_rc = -EDEADLK;

    for (size_t i = 0u; i < kMaxCleanTidAttempts; ++i) {
        args[i].self = self;
        args[i].shared = &shared;
        args[i].handle = handle;
        args[i].code = code;
        args[i].flags = flags;
        args[i].req = req;
        args[i].reply = reply;
        args[i].timeout_ms = timeout_ms;
        args[i].deferred_out = deferred_out;
        args[i].allow_park_on_collision = (i + 1u < kMaxCleanTidAttempts);
        args[i].tid_collision = false;
        args[i].done = false;
        args[i].rc = -EIO;

        __atomic_add_fetch(&self->active_isolated_workers_atomic_, 1u, __ATOMIC_ACQ_REL);
        const int perr = pthread_create(&threads[i], nullptr, &WorkerEntry::Run, &args[i]);
        if (perr != 0) {
            __atomic_sub_fetch(&self->active_isolated_workers_atomic_, 1u, __ATOMIC_ACQ_REL);
            /* Fail closed: NEVER fall back onto a potentially dirty caller tid! */
            final_rc = -perr;
            break;
        }
        ++spawned;

        pthread_mutex_lock(&shared.mu);
        while (!args[i].done) {
            pthread_cond_wait(&shared.cv, &shared.mu);
        }
        const bool collided = args[i].tid_collision;
        const int wrc = args[i].rc;
        pthread_mutex_unlock(&shared.mu);

        if (!collided) {
            final_rc = wrc;
            break;
        }
    }

    pthread_mutex_lock(&shared.mu);
    shared.hold_done = true;
    pthread_cond_broadcast(&shared.cv);
    pthread_mutex_unlock(&shared.mu);

    for (size_t j = 0u; j < spawned; ++j) {
        (void)pthread_join(threads[j], nullptr);
        __atomic_sub_fetch(&self->active_isolated_workers_atomic_, 1u, __ATOMIC_ACQ_REL);
    }
    pthread_cond_destroy(&shared.cv);
    pthread_mutex_destroy(&shared.mu);
    return final_rc;
}

int Os4AidlHalBackend::DefaultTransact(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    void *ctx)
{
    auto *self = static_cast<Os4AidlHalBackend *>(ctx);
    if (!self || !req || !reply || !reply->data) return -EINVAL;

    DeferredCbBatch fallback_deferred;
    DeferredCbBatch *deferred_target = self->active_transact_deferred_
                                           ? self->active_transact_deferred_
                                           : &fallback_deferred;

    pthread_mutex_lock(&self->mu_);
    if (self->transport_dead_ || self->IsLeasePeerBrokenLocked()) {
        self->SetTransportDeadLocked(true);
        ++self->diag_.dead_transport_fast_fails;
        pthread_mutex_unlock(&self->mu_);
        return -EPIPE;
    }
    uint32_t timeout_ms = self->ResolveTransactTimeoutMsLocked(code);
    const uint64_t tx_deadline_us = self->active_transact_deadline_us_;
    pthread_mutex_unlock(&self->mu_);

    if (tx_deadline_us > 0ULL) {
        const uint32_t dl_rem = remaining_deadline_ms(self->NowUs(), tx_deadline_us);
        if (dl_rem == 0u) {
            pthread_mutex_lock(&self->mu_);
            ++self->diag_.transact_timeouts;
            pthread_mutex_unlock(&self->mu_);
            return -ETIMEDOUT;
        }
        if (dl_rem < timeout_ms) {
            timeout_ms = dl_rem;
        }
    }

    const bool is_sync = ((flags & kBinderFlagOneway) == 0u);
    const bool is_cleanup = (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE);
    const int cur_tid = static_cast<int>(syscall(SYS_gettid));
    if (is_sync && (is_cleanup || self->IsTidDirty(cur_tid))) {
        DeferredCbBatch worker_deferred;
        const int rc = RunIsolatedSyncTransact(
            handle, code, flags, req, reply, self, timeout_ms, &worker_deferred);
        if (deferred_target == &fallback_deferred) {
            self->DispatchDeferredCallbacks(&worker_deferred);
        } else {
            deferred_target->MergeFrom(&worker_deferred);
        }
        return rc;
    }

    const int rc = DefaultTransactCore(
        handle, code, flags, req, reply, self, timeout_ms, deferred_target);
    if (deferred_target == &fallback_deferred) {
        self->DispatchDeferredCallbacks(&fallback_deferred);
    }
    return rc;
}

int Os4AidlHalBackend::DefaultPumpCallbacks(uint32_t timeout_ms, void *ctx)
{
    auto *self = static_cast<Os4AidlHalBackend *>(ctx);
    if (!self) return -EBADF;

    /* Clamp total wait <= 60s (prevents signed int wrap to -1 infinite poll!) and release
     * binder_rwlock_ between <= 20ms poll slices so concurrent DefaultCloseBinder / YieldForRouteB
     * (120ms budget) never stalls behind a long pump timeout. */
    constexpr uint32_t kMaxTotalWaitMs = 60000u;
    constexpr uint32_t kMaxPollSliceMs = 20u;
    const uint32_t clamped_wait_ms = (timeout_ms > kMaxTotalWaitMs) ? kMaxTotalWaitMs : timeout_ms;
    const uint64_t deadline_us = DefaultNowUs(nullptr) + static_cast<uint64_t>(clamped_wait_ms) * 1000ULL;

    DeferredCbBatch deferred;
    int rc = 0;
    for (;;) {
        bool got_data = false;
        {
            ScopedRwRdLock rd(&self->binder_rwlock_);
            int bfd = self->linux_binder_.fd;
            if (bfd < 0) return -EBADF;

            self->EnsureThreadInLooperLocked(bfd);

            int slice_ms = 0;
            if (clamped_wait_ms > 0u) {
                const uint64_t now_us = DefaultNowUs(nullptr);
                if (now_us < deadline_us) {
                    const uint64_t rem_ms = (deadline_us - now_us + 999ULL) / 1000ULL;
                    slice_ms = static_cast<int>((rem_ms > kMaxPollSliceMs) ? kMaxPollSliceMs : rem_ms);
                }
            }

            struct pollfd pfd{};
            pfd.fd = bfd;
            pfd.events = POLLIN;
            int pr = poll(&pfd, 1, slice_ms);
            if (pr < 0) return (errno == EINTR) ? 0 : -errno;
            if (pr > 0) {
                if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && !(pfd.revents & POLLIN)) {
                    return -EPIPE;
                }
                uint8_t rbuf[2048];
                AidlBinderWriteRead bwr{};
                bwr.read_size = sizeof(rbuf);
                bwr.read_buffer = reinterpret_cast<uintptr_t>(rbuf);
                if (binder_ioctl_call(bfd, kIoctlBinderWriteRead, &bwr) != 0) {
                    const int io_err = errno;
                    if (io_err == EINTR || io_err == EAGAIN) {
                        if (bwr.read_consumed == 0u) return 0;
                    } else {
                        return -io_err;
                    }
                }
                if (bwr.read_consumed > sizeof(rbuf)) {
                    return -EPROTO;
                }
                struct dijun_aidl_binder_wire_ops wops = {
                    &linux_wire_write_cmd,
                    &linux_wire_send_reply,
                    &linux_wire_free_buffer,
                    &linux_wire_acquire_handle,
                    &bfd,
                    &linux_wire_send_status_reply,
                };
                rc = self->ProcessBinderReadStreamInternal(
                    rbuf, static_cast<size_t>(bwr.read_consumed),
                    nullptr, nullptr, &wops, &deferred);
                got_data = true;
            }
        }
        if (got_data) break;
        if (clamped_wait_ms == 0u || DefaultNowUs(nullptr) >= deadline_us) break;
    }
    /* Release binder_rwlock_ strictly BEFORE cb_sink_ so reentrant Shutdown/ReleaseIdleLease/YieldForRouteB never self-deadlocks! */
    self->DispatchDeferredCallbacks(&deferred);
    return rc;
}

void Os4AidlHalBackend::RunCallbackLooperThread()
{
    bool entered_looper = false;
    while (__atomic_load_n(&cb_looper_stop_flag_, __ATOMIC_ACQUIRE) == 0) {
        DeferredCbBatch deferred;
        bool peer_dead = false;
        {
            ScopedRwRdLock rd(&binder_rwlock_);
            int bfd = linux_binder_.fd;
            const int wefd = cb_looper_wake_efd_;
            if (bfd < 0) {
                break;
            }
            if (!entered_looper) {
                EnsureThreadInLooperLocked(bfd);
                entered_looper = true;
            }
            struct pollfd pfds[3];
            nfds_t nf = 0u;
            int wefd_idx = -1;
            int lfd_idx = -1;
            pfds[nf].fd = bfd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            ++nf;
            if (wefd >= 0) {
                wefd_idx = static_cast<int>(nf);
                pfds[nf].fd = wefd;
                pfds[nf].events = POLLIN;
                pfds[nf].revents = 0;
                ++nf;
            }
            int lfd = -1;
            pthread_mutex_lock(&mu_);
            if (!custom_lease_ops_ && lease_sock_fd_ >= 0) {
                lfd = lease_sock_fd_;
            }
            pthread_mutex_unlock(&mu_);
            if (lfd >= 0) {
                /* events=0: wakes ONLY on POLLHUP|POLLERR|POLLNVAL (zero spurious wakeups on HEARTBEAT replies) */
                lfd_idx = static_cast<int>(nf);
                pfds[nf].fd = lfd;
                pfds[nf].events = 0;
                pfds[nf].revents = 0;
                ++nf;
            }
            int pr = poll(pfds, nf, 20);
            if (pr < 0) {
                if (errno == EINTR) continue;
                peer_dead = true;
            } else if (pr > 0) {
                if (wefd_idx >= 0 && (pfds[wefd_idx].revents & POLLIN) != 0) {
                    uint64_t drain = 0ULL;
                    (void)read(wefd, &drain, sizeof(drain));
                    if (__atomic_load_n(&cb_looper_stop_flag_, __ATOMIC_ACQUIRE) != 0) {
                        break;
                    }
                }
                if (lfd_idx >= 0 && (pfds[lfd_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    peer_dead = true;
                } else if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && !(pfds[0].revents & POLLIN)) {
                    peer_dead = true;
                } else if ((pfds[0].revents & POLLIN) != 0) {
                    uint8_t rbuf[2048];
                    AidlBinderWriteRead bwr{};
                    bwr.read_size = sizeof(rbuf);
                    bwr.read_buffer = reinterpret_cast<uintptr_t>(rbuf);
                    int io_rc = binder_ioctl_call(bfd, kIoctlBinderWriteRead, &bwr);
                    if (io_rc != 0) {
                        const int io_err = errno;
                        if (io_err != EINTR && io_err != EAGAIN) {
                            peer_dead = true;
                        }
                    }
                    if (!peer_dead && bwr.read_consumed > 0u && bwr.read_consumed <= sizeof(rbuf)) {
                        struct dijun_aidl_binder_wire_ops wops = {
                            &linux_wire_write_cmd,
                            &linux_wire_send_reply,
                            &linux_wire_free_buffer,
                            &linux_wire_acquire_handle,
                            &bfd,
                            &linux_wire_send_status_reply,
                        };
                        int prc = ProcessBinderReadStreamInternal(
                            rbuf, static_cast<size_t>(bwr.read_consumed),
                            nullptr, nullptr, &wops, &deferred);
                        if (is_transport_dead_err(prc)) {
                            peer_dead = true;
                        }
                    }
                }
            }
        }
        /* Strictly dispatch cb_sink_ OUTSIDE binder_rwlock_ and mu_ */
        DispatchDeferredCallbacks(&deferred);
        if (peer_dead) {
            pthread_mutex_lock(&mu_);
            SetTransportDeadLocked(true);
            pthread_cond_broadcast(&frame_cv_);
            pthread_mutex_unlock(&mu_);
            break;
        }
    }

    if (entered_looper) {
        ScopedRwRdLock rd(&binder_rwlock_);
        if (linux_binder_.fd >= 0) {
            const uint32_t exit_cmd = kBcExitLooper;
            (void)binder_write_raw_cmd(linux_binder_.fd, &exit_cmd, sizeof(exit_cmd));
        }
    }
    __atomic_store_n(&cb_looper_active_atomic_, 0, __ATOMIC_RELEASE);
}

#if defined(DIJUN_HOST_UNITTEST)
void Os4AidlHalBackend::SetHostBinderIoctlHook(HostBinderIoctlFn fn, void *ctx)
{
    pthread_mutex_lock(&g_host_binder_ioctl_mu);
    g_host_binder_ioctl_fn = fn;
    g_host_binder_ioctl_ctx = ctx;
    pthread_mutex_unlock(&g_host_binder_ioctl_mu);
}

void Os4AidlHalBackend::SetHostHfrEarlyExitHookForTest(HostHfrEarlyExitHookFn fn, void *ctx)
{
    pthread_mutex_lock(&g_host_hfr_early_exit_mu);
    g_host_hfr_early_exit_fn = fn;
    g_host_hfr_early_exit_ctx = ctx;
    pthread_mutex_unlock(&g_host_hfr_early_exit_mu);
}

int Os4AidlHalBackend::InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(
    uint32_t timeout_ms,
    uint64_t abs_deadline_us)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = 0;
    {
        ScopedTransactDeadline dl(&mu_, &active_transact_deadline_us_, abs_deadline_us);
        rc = FlushActiveSessionForRecoveryCoreIo(timeout_ms);
    }
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::AttachHostBinderFdForTest(int fd, bool register_current_tid_as_looper)
{
    DefaultCloseBinder(this);
    if (fd >= 0) {
        pthread_rwlock_wrlock(&binder_rwlock_);
        linux_binder_.fd = fd;
        if (register_current_tid_as_looper) {
            EnsureThreadInLooperLocked(fd);
        }
        pthread_rwlock_unlock(&binder_rwlock_);
    }
    pthread_mutex_lock(&mu_);
    binder_open_ = (fd >= 0);
    SetTransportDeadLocked(false);
    pthread_mutex_unlock(&mu_);
    return 0;
}

int Os4AidlHalBackend::InvokeDefaultPumpCallbacksForTest(uint32_t timeout_ms)
{
    return DefaultPumpCallbacks(timeout_ms, this);
}

void Os4AidlHalBackend::InvokeDefaultCloseBinderForTest()
{
    DefaultCloseBinder(this);
}

int Os4AidlHalBackend::InvokeDefaultTransactForTest(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply)
{
    return DefaultTransact(handle, code, flags, req, reply, this);
}

int Os4AidlHalBackend::InvokeDefaultTransactWithDeadlineForTest(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    uint64_t abs_deadline_us)
{
    DeferredCbBatch deferred;
    pthread_mutex_lock(&io_mu_);
    active_transact_deferred_ = &deferred;
    int rc = 0;
    {
        ScopedTransactDeadline dl(&mu_, &active_transact_deadline_us_, abs_deadline_us);
        rc = DefaultTransact(handle, code, flags, req, reply, this);
    }
    active_transact_deferred_ = nullptr;
    pthread_mutex_unlock(&io_mu_);
    DispatchDeferredCallbacks(&deferred);
    return rc;
}

int Os4AidlHalBackend::GetHostBinderFdForTest() const
{
    pthread_rwlock_rdlock(&binder_rwlock_);
    const int fd = linux_binder_.fd;
    pthread_rwlock_unlock(&binder_rwlock_);
    return fd;
}

int Os4AidlHalBackend::StartHostCallbackLooperForTest()
{
    StartCallbackLooperIo();
    return cb_looper_started_ ? 0 : -EIO;
}

void Os4AidlHalBackend::StopHostCallbackLooperForTest()
{
    StopCallbackLooperIo();
}

uint32_t Os4AidlHalBackend::ResolveTransactTimeoutMsForTest(uint32_t code, uint32_t override_ms) const
{
    pthread_mutex_lock(&mu_);
    const uint32_t saved = active_transact_timeout_override_ms_;
    const_cast<Os4AidlHalBackend *>(this)->active_transact_timeout_override_ms_ = override_ms;
    const uint32_t res = ResolveTransactTimeoutMsLocked(code);
    const_cast<Os4AidlHalBackend *>(this)->active_transact_timeout_override_ms_ = saved;
    pthread_mutex_unlock(&mu_);
    return res;
}

uint32_t Os4AidlHalBackend::GetActiveTransactTimeoutOverrideMsForTest() const
{
    pthread_mutex_lock(&mu_);
    const uint32_t v = active_transact_timeout_override_ms_;
    pthread_mutex_unlock(&mu_);
    return v;
}

uint64_t Os4AidlHalBackend::GetActiveTransactDeadlineUsForTest() const
{
    pthread_mutex_lock(&mu_);
    const uint64_t v = active_transact_deadline_us_;
    pthread_mutex_unlock(&mu_);
    return v;
}

uint32_t Os4AidlHalBackend::GetLastStreamCfgOpModeForTest() const
{
    pthread_mutex_lock(&mu_);
    const uint32_t v = last_stream_cfg_.valid ? last_stream_cfg_.ohos_op_mode : 0u;
    pthread_mutex_unlock(&mu_);
    return v;
}

void Os4AidlHalBackend::SetTransportDeadForTest(bool dead)
{
    pthread_mutex_lock(&mu_);
    SetTransportDeadLocked(dead);
    pthread_mutex_unlock(&mu_);
}

int Os4AidlHalBackend::InvokeRegisterDeathNotificationForTest(uint32_t handle, uint64_t cookie)
{
    return RegisterDeathNotificationIo(handle, cookie);
}

int Os4AidlHalBackend::InvokeClearDeathNotificationForTest(uint32_t handle, uint64_t cookie)
{
    return ClearDeathNotificationIo(handle, cookie);
}

void Os4AidlHalBackend::SetLeaseSockFdForTest(int fd)
{
    pthread_mutex_lock(&mu_);
    custom_lease_ops_ = false;
    lease_sock_fd_ = fd;
    pthread_mutex_unlock(&mu_);
}

bool Os4AidlHalBackend::IsTidDirtyForTest(int tid) const
{
    return IsTidDirty(tid);
}

void Os4AidlHalBackend::SetActiveSessionHandleForTest(uint32_t sh, bool invalidated)
{
    pthread_mutex_lock(&mu_);
    diag_.active_session_handle = sh;
    session_invalidated_ = invalidated;
    pthread_mutex_unlock(&mu_);
}

uint32_t Os4AidlHalBackend::GetActiveIsolatedWorkersForTest() const
{
    return __atomic_load_n(&active_isolated_workers_atomic_, __ATOMIC_ACQUIRE);
}

uint32_t Os4AidlHalBackend::GetActiveInflightCountForTest() const
{
    uint32_t cnt = 0u;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_INFLIGHT_FRAMES; ++i) {
        if (inflight_frames_[i].active) ++cnt;
    }
    pthread_mutex_unlock(&mu_);
    return cnt;
}

uint32_t Os4AidlHalBackend::GetCheckedOutHbmCountForTest(int32_t stream_id) const
{
    uint32_t cnt = 0u;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
        if (hbm_pool_[i].in_use && hbm_pool_[i].checked_out &&
            (stream_id == 0 || hbm_pool_[i].stream_id == stream_id)) {
            ++cnt;
        }
    }
    pthread_mutex_unlock(&mu_);
    return cnt;
}

int Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
    int src_fd,
    const void *pre_mapped_src,
    size_t pre_mapped_size,
    uint32_t src_bytes,
    uint32_t src_p0_off,
    uint32_t src_p0_stride,
    uint32_t src_p1_off,
    uint32_t src_p1_stride,
    int32_t src_fmt,
    int dst_fd,
    uint32_t dst_w,
    uint32_t dst_h,
    uint32_t dst_stride,
    uint32_t dst_bytes,
    int32_t dst_fmt,
    size_t *out_blob_jpeg_len,
    uint32_t src_w,
    uint32_t src_h)
{
    return copy_gralloc_slot_to_caller_fd(
        src_fd, pre_mapped_src, pre_mapped_size,
        src_bytes, src_p0_off, src_p0_stride, src_p1_off, src_p1_stride, src_fmt,
        dst_fd, dst_w, dst_h, dst_stride, dst_bytes, dst_fmt, out_blob_jpeg_len,
        true, src_w, src_h);
}
#endif

uint64_t Os4AidlHalBackend::DefaultNowUs(void *ctx)
{
    (void)ctx;
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

int Os4AidlHalBackend::DefaultLeaseRequest(
    const char *sock_path,
    const char *req_cmd,
    char *resp_buf,
    size_t resp_cap,
    uint32_t timeout_ms,
    void *ctx)
{
    (void)ctx;
    if (!sock_path || !sock_path[0] || !req_cmd || !req_cmd[0] || !resp_buf || resp_cap < 16u) {
        return -EINVAL;
    }
    if (!is_safe_abs_path(sock_path)) return -EINVAL;
    resp_buf[0] = '\0';

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const size_t slen = strlen(sock_path);
    if (slen >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, sock_path, slen + 1u);

    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    int rc = seqpacket_exchange_on_fd(fd, req_cmd, resp_buf, resp_cap, timeout_ms);
    close(fd);
    return rc;
}
