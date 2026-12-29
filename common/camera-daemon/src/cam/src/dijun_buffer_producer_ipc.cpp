/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_buffer_producer_ipc.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <string>

#ifndef DMA_BUF_SYNC_READ
#define DIJUN_DMA_BUF_SYNC_READ  (1ULL << 0)
#define DIJUN_DMA_BUF_SYNC_WRITE (1ULL << 1)
#define DIJUN_DMA_BUF_SYNC_START (0ULL << 2)
#define DIJUN_DMA_BUF_SYNC_END   (1ULL << 2)
struct dijun_dma_buf_sync {
    uint64_t flags;
};
#define DIJUN_DMA_BUF_IOCTL_SYNC _IOW('b', 0, struct dijun_dma_buf_sync)
#else
#define DIJUN_DMA_BUF_SYNC_READ  DMA_BUF_SYNC_READ
#define DIJUN_DMA_BUF_SYNC_WRITE DMA_BUF_SYNC_WRITE
#define DIJUN_DMA_BUF_SYNC_START DMA_BUF_SYNC_START
#define DIJUN_DMA_BUF_SYNC_END   DMA_BUF_SYNC_END
#define dijun_dma_buf_sync       dma_buf_sync
#define DIJUN_DMA_BUF_IOCTL_SYNC DMA_BUF_IOCTL_SYNC
#endif

#if !defined(DIJUN_HOST_UNITTEST)
/* 直接链接 `.115` libipc_single.z.so & libutils.z.so 二进制 ABI 符号 (std::__h) */
namespace OHOS {
class Parcel;
class MessageParcel;
class MessageOption;
class IRemoteObject;

/* AAPCS64 非平凡返回值包装：强制通过 x8 传入 sret 返回槽、x0 传入 this，匹配 OHOS::sptr<IRemoteObject> ABI */
struct OhosSptrReturn {
    void *ptr;
    OhosSptrReturn() : ptr(nullptr) {}
    OhosSptrReturn(const OhosSptrReturn &o) : ptr(o.ptr) {}
    ~OhosSptrReturn() {}
};

class PeerHolder {
public:
    OhosSptrReturn Remote();
};

extern "C" {
void _ZN4OHOS13MessageParcelC1Ev(void *self);
void _ZN4OHOS13MessageParcelD1Ev(void *self);
void _ZN4OHOS13MessageOptionC1Eii(void *self, int flags, int waitTime);

bool _ZN4OHOS13MessageParcel19WriteInterfaceTokenENSt3__h12basic_stringIDsNS1_11char_traitsIDsEENS1_9allocatorIDsEEEE(
    void *self, std::u16string name);
bool _ZN4OHOS6Parcel10WriteInt32Ei(void *self, int32_t value);
bool _ZN4OHOS6Parcel11WriteUint32Ej(void *self, uint32_t value);
bool _ZN4OHOS6Parcel10WriteInt64El(void *self, int64_t value);
bool _ZN4OHOS6Parcel11WriteUint64Em(void *self, uint64_t value);
bool _ZN4OHOS6Parcel9WriteBoolEb(void *self, bool value);
bool _ZN4OHOS6Parcel11WriteStringERKNSt3__h12basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
    void *self, const std::string &value);
bool _ZN4OHOS13MessageParcel19WriteFileDescriptorEi(void *self, int fd);

bool _ZN4OHOS6Parcel9ReadInt32ERi(void *self, int32_t &value);
bool _ZN4OHOS6Parcel10ReadUint32ERj(void *self, uint32_t &value);
bool _ZN4OHOS6Parcel9ReadInt64ERl(void *self, int64_t &value);
bool _ZN4OHOS6Parcel10ReadUint64ERm(void *self, uint64_t &value);
bool _ZN4OHOS6Parcel10ReadDoubleERd(void *self, double &value);
bool _ZN4OHOS6Parcel8ReadBoolERb(void *self, bool &value);
bool _ZN4OHOS6Parcel10ReadStringERNSt3__h12basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
    void *self, std::string &value);
int _ZN4OHOS13MessageParcel18ReadFileDescriptorEv(void *self);
bool _ZN4OHOS6Parcel16ReadUInt32VectorEPNSt3__h6vectorIjNS1_9allocatorIjEEEE(
    void *self, std::vector<uint32_t> *value);

void _ZN4OHOS7RefBase12DecStrongRefEPKv(void *rb_ptr, const void *id);
} // extern "C"
} // namespace OHOS
#endif

namespace OHOS {
namespace Camera {

namespace {

constexpr char16_t kBufProducerToken[] = u"surf.IBufferProducer";
constexpr size_t kBufProducerTokenLen = sizeof(kBufProducerToken) / sizeof(char16_t) - 1u;
constexpr int32_t kBufferExtraMagic = 0x4567;
/* MediaLibrary photoId 单调递增基准：使用 CLOCK_REALTIME 微秒时间戳并防碰撞 */
int64_t g_last_photo_image_id = 0;
#if !defined(DIJUN_HOST_UNITTEST)
constexpr uint32_t kPeerBeforeMagic = 0x5A5A5A5Au;
constexpr uint32_t kPeerAfterMagic  = 0xA5A5A5A5u;
#endif

void dma_sync(int fd, uint64_t flags)
{
    if (fd < 0) {
        return;
    }
    struct dijun_dma_buf_sync sync_arg{};
    sync_arg.flags = flags;
    (void)ioctl(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &sync_arg);
}

void wait_and_close_fence(int fence_fd)
{
    if (fence_fd < 0) {
        return;
    }
    struct pollfd pfd{};
    pfd.fd = fence_fd;
    pfd.events = POLLIN;
    (void)poll(&pfd, 1, 100);
    close(fence_fd);
}

static inline uint8_t clamp_u8(int32_t v)
{
    if (v < 0) return 0u;
    if (v > 255) return 255u;
    return static_cast<uint8_t>(v);
}

constexpr uint32_t kDmtaMagic = 0x444D5441u; /* 'DMTA' */
constexpr uint32_t kDmtaVersion = 4u;
constexpr uint32_t kDmtaMaxKeys = 32u;
constexpr size_t   kDmtaArenaSize = 4096u - (32u + kDmtaMaxKeys * 12u); /* 3680B */
constexpr size_t   kDmtaModTrailerSize = 64u;
constexpr uint32_t kDmtaFlagHasModTrailer = (1u << 1);

struct DmtaEntry {
    uint32_t key;
    uint16_t offset;
    uint16_t length;
    uint32_t flags;
};

struct DmtaPage {
    uint32_t  magic;
    uint32_t  version;
    uint32_t  writeLock;
    uint32_t  seq;
    uint32_t  count;
    uint32_t  arenaUsed;
    uint32_t  reserved0;
    uint32_t  reserved1;
    DmtaEntry entries[kDmtaMaxKeys];
    uint8_t   arena[kDmtaArenaSize];
};
static_assert(sizeof(DmtaPage) == 4096u, "MetadataPage must be 4096 bytes");

bool HasDmtaTailHeader(const uint8_t *base, size_t total_sz)
{
    if (!base || total_sz < 8192u || (total_sz & 4095u) != 0u) {
        return false;
    }
    const auto *p = reinterpret_cast<const DmtaPage *>(base + (total_sz - 4096u));
    return __atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) == kDmtaMagic &&
           __atomic_load_n(&p->version, __ATOMIC_RELAXED) == kDmtaVersion;
}

size_t EffectiveDmtaArenaSize(const DmtaPage *page)
{
    if (!page) {
        return 0u;
    }
    const uint32_t r0 = __atomic_load_n(&page->reserved0, __ATOMIC_ACQUIRE);
    return ((r0 & kDmtaFlagHasModTrailer) != 0u)
        ? (kDmtaArenaSize - kDmtaModTrailerSize)
        : kDmtaArenaSize;
}

bool UpsertDmtaKey(DmtaPage *page, uint32_t key, const void *val, uint16_t len)
{
    if (!page || !val || len == 0u) {
        return false;
    }
    const size_t arena_cap = EffectiveDmtaArenaSize(page);
    if (static_cast<size_t>(len) > arena_cap) {
        return false;
    }
    uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
    if (c > kDmtaMaxKeys) {
        return false;
    }
    uint32_t s = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
    if ((s & 1u) != 0u) {
        s = (s + 1u);
    }

    int found = -1;
    for (uint32_t i = 0; i < c; ++i) {
        if (page->entries[i].flags == 1u && page->entries[i].key == key) {
            found = static_cast<int>(i);
            break;
        }
    }

    if (found >= 0 && len <= page->entries[found].length &&
        static_cast<size_t>(page->entries[found].offset) <= arena_cap &&
        static_cast<size_t>(len) <= arena_cap - static_cast<size_t>(page->entries[found].offset)) {
        __atomic_store_n(&page->seq, s + 1u, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_ACQ_REL);
        memcpy(page->arena + page->entries[found].offset, val, len);
        page->entries[found].length = len;
        for (uint32_t j = 0; j < c; ++j) {
            if (j != static_cast<uint32_t>(found) && page->entries[j].key == key) {
                page->entries[j].flags = 0u;
                page->entries[j].offset = 0u;
                page->entries[j].length = 0u;
            }
        }
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&page->seq, s + 2u, __ATOMIC_RELEASE);
        return true;
    }

    /* Compact active entries into local buffers before publishing under seqlock.
     * Drops all duplicate entries of the target key (matching last-wins readers) and
     * preserves immutable 64B 'DMTM' trailer at arena[3616..3679] when kDmtaFlagHasModTrailer is set. */
    uint8_t scratch[kDmtaArenaSize]{};
    DmtaEntry new_entries[kDmtaMaxKeys]{};
    uint32_t used = 0u;
    for (uint32_t i = 0; i < c; ++i) {
        const DmtaEntry &e = page->entries[i];
        new_entries[i] = e;
        if (static_cast<int>(i) == found || e.key == key || e.flags != 1u || e.length == 0u ||
            static_cast<size_t>(e.offset) > arena_cap ||
            static_cast<size_t>(e.length) > arena_cap - static_cast<size_t>(e.offset) ||
            static_cast<size_t>(e.length) > arena_cap - static_cast<size_t>(used)) {
            new_entries[i].flags = 0u;
            new_entries[i].offset = 0u;
            new_entries[i].length = 0u;
            continue;
        }
        memcpy(scratch + used, page->arena + e.offset, e.length);
        new_entries[i].offset = static_cast<uint16_t>(used);
        used += e.length;
    }
    int dst_slot = found;
    if (dst_slot < 0) {
        for (uint32_t i = 0; i < c; ++i) {
            if (new_entries[i].flags == 0u) {
                dst_slot = static_cast<int>(i);
                break;
            }
        }
    }
    if ((dst_slot < 0 && c >= kDmtaMaxKeys) ||
        static_cast<size_t>(used) > arena_cap ||
        static_cast<size_t>(len) > arena_cap - static_cast<size_t>(used)) {
        return false;
    }

    __atomic_store_n(&page->seq, s + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_ACQ_REL);
    if (c > 0u) {
        memcpy(page->entries, new_entries, static_cast<size_t>(c) * sizeof(DmtaEntry));
    }
    if (arena_cap > 0u) {
        memcpy(page->arena, scratch, arena_cap);
    }
    memcpy(page->arena + used, val, len);
    const uint32_t wr_slot = (dst_slot >= 0) ? static_cast<uint32_t>(dst_slot) : c;
    page->entries[wr_slot].key = key;
    page->entries[wr_slot].offset = static_cast<uint16_t>(used);
    page->entries[wr_slot].length = len;
    page->entries[wr_slot].flags = 1u;
    if (dst_slot < 0) {
        page->count = c + 1u;
    }
    page->arenaUsed = used + len;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&page->seq, s + 2u, __ATOMIC_RELEASE);
    return true;
}

bool drain_extra_data(const DijunParcelOps &ops, void *reply)
{
    int32_t magic = 0;
    int32_t count = 0;
    if (!ops.read_i32(reply, &magic)) {
        return false;
    }
    if (!ops.read_i32(reply, &count)) {
        return false;
    }
    if (magic != kBufferExtraMagic || count < 0 || count > 256) {
        return (count == 0);
    }
    for (int32_t i = 0; i < count; ++i) {
        std::string key;
        int32_t type = -1;
        if (!ops.read_str(reply, &key) || !ops.read_i32(reply, &type)) {
            return false;
        }
        switch (type) {
        case 0: {
            int32_t v = 0;
            if (!ops.read_i32(reply, &v)) return false;
            break;
        }
        case 1: {
            int64_t v = 0;
            if (!ops.read_i64(reply, &v)) return false;
            break;
        }
        case 2: {
            double v = 0.0;
            if (!ops.read_dbl(reply, &v)) return false;
            break;
        }
        case 3: {
            std::string v;
            if (!ops.read_str(reply, &v)) return false;
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

#if !defined(DIJUN_HOST_UNITTEST)

/* MessageParcel 在 `.115` libipc_single.z.so 中实际为 0xe8 (232) 字节，此处留足 512 字节 */
struct RawOhosParcel {
    alignas(16) uint8_t bytes[512];
};

void *ohos_parcel_new(void *)
{
    auto *raw = new RawOhosParcel();
    memset(raw->bytes, 0, sizeof(raw->bytes));
    OHOS::_ZN4OHOS13MessageParcelC1Ev(raw->bytes);
    return raw;
}

void ohos_parcel_del(void *, void *p)
{
    if (!p) return;
    auto *raw = static_cast<RawOhosParcel *>(p);
    OHOS::_ZN4OHOS13MessageParcelD1Ev(raw->bytes);
    delete raw;
}

bool ohos_write_token(void *p, const char16_t *tok, size_t len)
{
    auto *raw = static_cast<RawOhosParcel *>(p);
    return OHOS::_ZN4OHOS13MessageParcel19WriteInterfaceTokenENSt3__h12basic_stringIDsNS1_11char_traitsIDsEENS1_9allocatorIDsEEEE(
        raw->bytes, std::u16string(tok, len));
}
bool ohos_write_i32(void *p, int32_t v) { return OHOS::_ZN4OHOS6Parcel10WriteInt32Ei(static_cast<RawOhosParcel *>(p)->bytes, v); }
bool ohos_write_u32(void *p, uint32_t v) { return OHOS::_ZN4OHOS6Parcel11WriteUint32Ej(static_cast<RawOhosParcel *>(p)->bytes, v); }
bool ohos_write_i64(void *p, int64_t v) { return OHOS::_ZN4OHOS6Parcel10WriteInt64El(static_cast<RawOhosParcel *>(p)->bytes, v); }
bool ohos_write_u64(void *p, uint64_t v) { return OHOS::_ZN4OHOS6Parcel11WriteUint64Em(static_cast<RawOhosParcel *>(p)->bytes, v); }
bool ohos_write_bool(void *p, bool v) { return OHOS::_ZN4OHOS6Parcel9WriteBoolEb(static_cast<RawOhosParcel *>(p)->bytes, v); }
bool ohos_write_str(void *p, const char *s)
{
    std::string val = s ? s : "";
    return OHOS::_ZN4OHOS6Parcel11WriteStringERKNSt3__h12basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        static_cast<RawOhosParcel *>(p)->bytes, val);
}
bool ohos_write_fd(void *p, int fd) { return OHOS::_ZN4OHOS13MessageParcel19WriteFileDescriptorEi(static_cast<RawOhosParcel *>(p)->bytes, fd); }
bool ohos_read_i32(void *p, int32_t *out) { return OHOS::_ZN4OHOS6Parcel9ReadInt32ERi(static_cast<RawOhosParcel *>(p)->bytes, *out); }
bool ohos_read_u32(void *p, uint32_t *out) { return OHOS::_ZN4OHOS6Parcel10ReadUint32ERj(static_cast<RawOhosParcel *>(p)->bytes, *out); }
bool ohos_read_i64(void *p, int64_t *out) { return OHOS::_ZN4OHOS6Parcel9ReadInt64ERl(static_cast<RawOhosParcel *>(p)->bytes, *out); }
bool ohos_read_u64(void *p, uint64_t *out) { return OHOS::_ZN4OHOS6Parcel10ReadUint64ERm(static_cast<RawOhosParcel *>(p)->bytes, *out); }
bool ohos_read_dbl(void *p, double *out) { return OHOS::_ZN4OHOS6Parcel10ReadDoubleERd(static_cast<RawOhosParcel *>(p)->bytes, *out); }
bool ohos_read_bool(void *p, bool *out) { return OHOS::_ZN4OHOS6Parcel8ReadBoolERb(static_cast<RawOhosParcel *>(p)->bytes, *out); }
bool ohos_read_str(void *p, std::string *out)
{
    return OHOS::_ZN4OHOS6Parcel10ReadStringERNSt3__h12basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        static_cast<RawOhosParcel *>(p)->bytes, *out);
}
int ohos_read_fd(void *p) { return OHOS::_ZN4OHOS13MessageParcel18ReadFileDescriptorEv(static_cast<RawOhosParcel *>(p)->bytes); }
bool ohos_read_u32_vec(void *p, std::vector<uint32_t> *out)
{
    return OHOS::_ZN4OHOS6Parcel16ReadUInt32VectorEPNSt3__h6vectorIjNS1_9allocatorIjEEEE(
        static_cast<RawOhosParcel *>(p)->bytes, out);
}

int32_t ohos_send_request(
    void *,
    void *remote_token,
    uint32_t code,
    const void *req_parcel,
    void *reply_parcel,
    bool async_flag,
    int32_t wait_time)
{
    if (!remote_token || !req_parcel || !reply_parcel) {
        return -1;
    }
    alignas(8) uint8_t opt_buf[32]{};
    OHOS::_ZN4OHOS13MessageOptionC1Eii(opt_buf, async_flag ? 1 : 0, wait_time);

    void **vtbl = *reinterpret_cast<void ***>(remote_token);
    if (!vtbl || !vtbl[1]) {
        return -1;
    }
    typedef int32_t (*SendRequestFn)(void *remote, uint32_t code, void *data, void *reply, void *opt);
    return reinterpret_cast<SendRequestFn>(vtbl[1])(
        remote_token,
        code,
        const_cast<uint8_t *>(static_cast<const RawOhosParcel *>(req_parcel)->bytes),
        static_cast<RawOhosParcel *>(reply_parcel)->bytes,
        opt_buf);
}

/* 对 `IRemoteObject*` 释放通过 `PeerHolder::Remote()` / `AsObject()` 取得的强引用。
   `libsurface.z.so:0x3a0ac` & `libbuffer_producer_sequenceable_1.0.z.so:0x22e8`
   已实证 `IRemoteObject` vtable[-4] (`-0x20`) 指向虚基类 `RefBase` 偏移。 */
void dec_remote_object_ref(void *remote_obj, const void *owner_addr)
{
    if (!remote_obj) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(remote_obj);
    if (!vtbl) {
        return;
    }
    const ptrdiff_t rb_off = reinterpret_cast<const ptrdiff_t *>(vtbl)[-4];
    if (rb_off < 0 || rb_off > 4096) {
        return;
    }
    auto *rb = reinterpret_cast<uint8_t *>(remote_obj) + rb_off;
    OHOS::_ZN4OHOS7RefBase12DecStrongRefEPKv(rb, owner_addr);
}

const DijunParcelOps kDefaultOhosParcelOps = {
    nullptr,
    ohos_send_request,
    ohos_parcel_new,
    ohos_parcel_del,
    ohos_write_token,
    ohos_write_i32,
    ohos_write_u32,
    ohos_write_i64,
    ohos_write_u64,
    ohos_write_bool,
    ohos_write_str,
    ohos_write_fd,
    ohos_read_i32,
    ohos_read_u32,
    ohos_read_i64,
    ohos_read_u64,
    ohos_read_dbl,
    ohos_read_bool,
    ohos_read_str,
    ohos_read_fd,
    ohos_read_u32_vec,
};

#endif // !DIJUN_HOST_UNITTEST

} // namespace

DijunBufferProducerClient::DijunBufferProducerClient()
    : remote_obj_(nullptr),
      owns_ohos_ref_(false),
      connected_(false),
      has_custom_ops_(false),
      closing_(0u),
      attached_(0u),
      ops_{},
      mmap_hit_count_(0u),
      mmap_miss_count_(0u)
{
    pthread_mutex_init(&lock_, nullptr);
#if !defined(DIJUN_HOST_UNITTEST)
    ops_ = kDefaultOhosParcelOps;
#endif
}

DijunBufferProducerClient::~DijunBufferProducerClient()
{
    Reset();
    pthread_mutex_destroy(&lock_);
}

void DijunBufferProducerClient::CloseSlotFds(struct DijunSurfaceBufferSlot &slot)
{
    if (slot.fd >= 0) {
        close(slot.fd);
        slot.fd = -1;
    }
    for (size_t i = 0; i < slot.extra_fds.size(); ++i) {
        if (slot.extra_fds[i] >= 0) {
            close(slot.extra_fds[i]);
            slot.extra_fds[i] = -1;
        }
    }
    slot.extra_fds.clear();
    slot.extra_ints.clear();
    slot.in_use = false;
}

void DijunBufferProducerClient::CloseSlotEntry(CachedSlotEntry &ent)
{
    if (ent.mapped_ptr && ent.mapped_size > 0u) {
        (void)munmap(ent.mapped_ptr, ent.mapped_size);
        ent.mapped_ptr = nullptr;
        ent.mapped_size = 0u;
    }
    ent.has_dmta = false;
    ent.dmta_probed = false;
    CloseSlotFds(ent.slot);
}

void DijunBufferProducerClient::ClearAllSlotsLocked()
{
    for (size_t i = 0; i < slots_.size(); ++i) {
        CloseSlotEntry(slots_[i]);
    }
    slots_.clear();
}

void DijunBufferProducerClient::Reset(bool async_disconnect)
{
    MarkClosing();
    void *drop_remote = nullptr;
    bool drop_owns = false;
    bool was_connected = false;
    DijunParcelOps saved_ops{};
    pthread_mutex_lock(&lock_);
    was_connected = connected_;
    saved_ops = ops_;
    ClearAllSlotsLocked();
    drop_remote = remote_obj_;
    drop_owns = owns_ohos_ref_;
#if !defined(DIJUN_HOST_UNITTEST)
    ops_ = kDefaultOhosParcelOps;
#else
    memset(&ops_, 0, sizeof(ops_));
#endif
    remote_obj_ = nullptr;
    owns_ohos_ref_ = false;
    connected_ = false;
    has_custom_ops_ = false;
    __atomic_store_n(&attached_, 0u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&lock_);

    /* Execute DIJUN_BP_DISCONNECT IPC completely outside `lock_` so re-entrant
     * callbacks from camera_service never invert lock order! */
    if (was_connected && drop_remote && saved_ops.send_request &&
        saved_ops.parcel_new && saved_ops.parcel_del && saved_ops.write_token) {
        void *data = saved_ops.parcel_new(saved_ops.ctx);
        void *reply = saved_ops.parcel_new(saved_ops.ctx);
        if (data && reply) {
            if (saved_ops.write_token(data, kBufProducerToken, kBufProducerTokenLen)) {
                int32_t rc = saved_ops.send_request(
                    saved_ops.ctx, drop_remote, DIJUN_BP_DISCONNECT, data, reply,
                    async_disconnect, async_disconnect ? 1 : 2);
                if (rc == 0 && !async_disconnect && saved_ops.read_i32) {
                    int32_t ret = 0;
                    uint32_t seq = 0;
                    (void)saved_ops.read_i32(reply, &ret);
                    if (saved_ops.read_u32) {
                        (void)saved_ops.read_u32(reply, &seq);
                    }
                }
            }
        }
        if (data) saved_ops.parcel_del(saved_ops.ctx, data);
        if (reply) saved_ops.parcel_del(saved_ops.ctx, reply);
    }
#if !defined(DIJUN_HOST_UNITTEST)
    if (drop_remote && drop_owns) {
        dec_remote_object_ref(drop_remote, &drop_remote);
    }
#else
    (void)drop_owns;
#endif
}

bool DijunBufferProducerClient::AttachFromSequenceable(OHOS::HDI::HdiBase *seq_obj)
{
    if (!seq_obj) {
        return false;
    }
#if defined(DIJUN_HOST_UNITTEST)
    (void)seq_obj;
    return false;
#else
    /* 1. BufferProducerSequenceable +0x10 指向 BufferClientProducer* */
    const uint8_t *seq_bytes = reinterpret_cast<const uint8_t *>(seq_obj);
    void *producer = *reinterpret_cast<void *const *>(seq_bytes + 0x10);
    if (!producer) {
        return false;
    }

    /* 2. 优先验证 BufferClientProducer +0x08 处的 PeerHolder 魔数并按 AAPCS64 sret 取 Remote() */
    void *extracted_remote = nullptr;
    uint8_t *prod_bytes = static_cast<uint8_t *>(producer);
    uint8_t *peer_holder = prod_bytes + 0x08;
    const uint32_t before_magic = *reinterpret_cast<const uint32_t *>(peer_holder + 0x00);
    const uint32_t after_magic  = *reinterpret_cast<const uint32_t *>(peer_holder + 0x10);
    if (before_magic == kPeerBeforeMagic && after_magic == kPeerAfterMagic) {
        OhosSptrReturn ret = reinterpret_cast<OHOS::PeerHolder *>(peer_holder)->Remote();
        extracted_remote = ret.ptr;
        ret.ptr = nullptr; /* 引用所有权直接移交至 remote_obj_ */
    } else {
        /* 备选：直接调用 IRemoteBroker::AsObject()（vtable slot 2 / +0x10，同样返回 sptr<IRemoteObject>） */
        void **vtbl = *reinterpret_cast<void ***>(producer);
        if (vtbl && vtbl[2]) {
            typedef OhosSptrReturn (*AsObjectFn)(void *self);
            OhosSptrReturn ret = reinterpret_cast<AsObjectFn>(vtbl[2])(producer);
            extracted_remote = ret.ptr;
            ret.ptr = nullptr;
        }
    }

    if (!extracted_remote) {
        return false;
    }

    pthread_mutex_lock(&lock_);
    ClearAllSlotsLocked();
    if (remote_obj_ && owns_ohos_ref_) {
        dec_remote_object_ref(remote_obj_, &remote_obj_);
    }
    remote_obj_ = extracted_remote;
    owns_ohos_ref_ = true;
    connected_ = false;
    has_custom_ops_ = false;
    __atomic_store_n(&closing_, 0u, __ATOMIC_RELEASE);
    ops_ = kDefaultOhosParcelOps;
    __atomic_store_n(&attached_,
                     (remote_obj_ != nullptr && ops_.send_request != nullptr &&
                      ops_.parcel_new != nullptr && ops_.parcel_del != nullptr) ? 1u : 0u,
                     __ATOMIC_RELEASE);
    pthread_mutex_unlock(&lock_);
    return true;
#endif
}

void DijunBufferProducerClient::AttachCustomTransport(void *remote_token, const struct DijunParcelOps *ops)
{
    pthread_mutex_lock(&lock_);
    ClearAllSlotsLocked();
#if !defined(DIJUN_HOST_UNITTEST)
    if (remote_obj_ && owns_ohos_ref_) {
        dec_remote_object_ref(remote_obj_, &remote_obj_);
    }
#endif
    remote_obj_ = remote_token;
    owns_ohos_ref_ = false;
    connected_ = false;
    __atomic_store_n(&closing_, 0u, __ATOMIC_RELEASE);
    if (ops) {
        ops_ = *ops;
        has_custom_ops_ = true;
    } else {
        has_custom_ops_ = false;
#if !defined(DIJUN_HOST_UNITTEST)
        ops_ = kDefaultOhosParcelOps;
#else
        memset(&ops_, 0, sizeof(ops_));
#endif
    }
    __atomic_store_n(&attached_,
                     (remote_obj_ != nullptr && ops_.send_request != nullptr &&
                      ops_.parcel_new != nullptr && ops_.parcel_del != nullptr) ? 1u : 0u,
                     __ATOMIC_RELEASE);
    pthread_mutex_unlock(&lock_);
}

bool DijunBufferProducerClient::IsAttached() const
{
    return __atomic_load_n(&attached_, __ATOMIC_ACQUIRE) != 0u &&
           __atomic_load_n(&closing_, __ATOMIC_ACQUIRE) == 0u;
}

size_t DijunBufferProducerClient::CachedSlotCount() const
{
    pthread_mutex_lock(&lock_);
    size_t n = slots_.size();
    pthread_mutex_unlock(&lock_);
    return n;
}

bool DijunBufferProducerClient::FindCachedSlotLocked(uint32_t seq, struct DijunSurfaceBufferSlot *out) const
{
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].slot.in_use && slots_[i].slot.sequence == seq) {
            if (out) {
                *out = slots_[i].slot;
            }
            return true;
        }
    }
    return false;
}

void DijunBufferProducerClient::UpsertCachedSlotLocked(const struct DijunSurfaceBufferSlot &slot)
{
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].slot.sequence == slot.sequence) {
            CloseSlotEntry(slots_[i]);
            slots_[i].slot = slot;
            slots_[i].slot.in_use = true;
            return;
        }
    }
    if (slots_.size() >= kMaxCachedSlots) {
        CloseSlotEntry(slots_[0]);
        slots_.erase(slots_.begin());
    }
    CachedSlotEntry ent{};
    ent.slot = slot;
    ent.slot.in_use = true;
    slots_.push_back(std::move(ent));
}

void DijunBufferProducerClient::EraseCachedSlotLocked(uint32_t seq)
{
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].slot.sequence == seq) {
            CloseSlotEntry(slots_[i]);
            slots_.erase(slots_.begin() + static_cast<ptrdiff_t>(i));
            return;
        }
    }
}

uint64_t DijunBufferProducerClient::CachedMmapHits() const
{
    pthread_mutex_lock(&lock_);
    uint64_t v = mmap_hit_count_;
    pthread_mutex_unlock(&lock_);
    return v;
}

uint64_t DijunBufferProducerClient::CachedMmapMisses() const
{
    pthread_mutex_lock(&lock_);
    uint64_t v = mmap_miss_count_;
    pthread_mutex_unlock(&lock_);
    return v;
}

int DijunBufferProducerClient::EnsureSlotMappedLocked(CachedSlotEntry &ent)
{
    if (ent.mapped_ptr && ent.mapped_size > 0u) {
        ++mmap_hit_count_;
        return 0;
    }
    if (ent.slot.fd < 0) {
        return -EINVAL;
    }
    struct stat st{};
    size_t file_sz = 0u;
    if (fstat(ent.slot.fd, &st) == 0 && st.st_size > 0) {
        file_sz = static_cast<size_t>(st.st_size);
    }
    size_t slot_sz = (ent.slot.size > 0) ? static_cast<size_t>(ent.slot.size) : 0u;
    /* Map full file_sz when it is page-aligned and >= slot_sz so a trailing 4096B 'DMTA'
     * MetadataPage appended past slot.size stays accessible on the exact same cached mapping. */
    size_t map_sz = (slot_sz > 0u) ? slot_sz : file_sz;
    if (file_sz > 0u) {
        if (file_sz < map_sz) {
            map_sz = file_sz;
        } else if (file_sz > map_sz && file_sz >= 8192u && (file_sz & 4095u) == 0u) {
            map_sz = file_sz;
        }
    }
    if (map_sz == 0u) {
        return -EINVAL;
    }
    void *mapped = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, ent.slot.fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    dma_sync(ent.slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
    ent.has_dmta = HasDmtaTailHeader(static_cast<const uint8_t *>(mapped), map_sz);
    dma_sync(ent.slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    ent.mapped_ptr = mapped;
    ent.mapped_size = map_sz;
    ent.dmta_probed = true;
    ++mmap_miss_count_;
    return 0;
}

int32_t DijunBufferProducerClient::EnsureConnectedLocked()
{
    if (!remote_obj_ || !ops_.send_request || !ops_.parcel_new || !ops_.parcel_del) {
        return -ENODEV;
    }
    if (connected_) {
        return 0;
    }

    void *data = ops_.parcel_new(ops_.ctx);
    void *reply = ops_.parcel_new(ops_.ctx);
    if (!data || !reply) {
        if (data) ops_.parcel_del(ops_.ctx, data);
        if (reply) ops_.parcel_del(ops_.ctx, reply);
        return -ENOMEM;
    }

    int32_t rc = -EPROTO;
    if (ops_.write_token(data, kBufProducerToken, kBufProducerTokenLen)) {
        rc = ops_.send_request(ops_.ctx, remote_obj_, DIJUN_BP_CONNECT, data, reply, false, 8);
        if (rc == 0) {
            int32_t surf_ret = 0;
            if (ops_.read_i32(reply, &surf_ret)) {
                rc = surf_ret;
            } else {
                rc = -EBADMSG;
            }
        }
    }
    ops_.parcel_del(ops_.ctx, data);
    ops_.parcel_del(ops_.ctx, reply);

    /* 若对端早已 Connect 过（部分 Surface 实现返回已连接错误码），同样允许后续 RequestBuffer */
    if (rc == 0) {
        connected_ = true;
    }
    return rc;
}

int32_t DijunBufferProducerClient::Connect()
{
    pthread_mutex_lock(&lock_);
    int32_t rc = EnsureConnectedLocked();
    pthread_mutex_unlock(&lock_);
    return rc;
}

static inline int32_t NormalizeRequestPixelFormat(int32_t fmt)
{
    switch (fmt) {
    case 6:    /* OHOS_CAMERA_FORMAT_YCBCR_P010 */
    case 7:    /* OH_NativeBuffer YCBCR_P010 / OHOS_CAMERA_FORMAT P010 */
    case 54:   /* HAL_PIXEL_FORMAT_YCBCR_P010 (0x36) / OMX 10-bit */
    case 2001: /* CAMERA_FORMAT_YCBCR_P010 */
    case DIJUN_PIXEL_FMT_YCBCR_P010:
        return DIJUN_PIXEL_FMT_YCBCR_P010;
    case 2002: /* CAMERA_FORMAT_YCRCB_P010 */
    case DIJUN_PIXEL_FMT_YCRCB_P010:
        return DIJUN_PIXEL_FMT_YCRCB_P010;
    case 3:    /* OHOS_CAMERA_FORMAT_YCRCB_420_SP */
    case 1003: /* CAMERA_FORMAT_YUV_420_SP (NV21) */
    case DIJUN_PIXEL_FMT_YCRCB_420_SP:
        return DIJUN_PIXEL_FMT_YCRCB_420_SP;
    case 4:    /* OHOS_CAMERA_FORMAT_YCBCR_420_SP */
    case 1004: /* CAMERA_FORMAT_YCBCR_420_SP (NV12) */
    case DIJUN_PIXEL_FMT_YCBCR_420_SP:
        return DIJUN_PIXEL_FMT_YCBCR_420_SP;
    case 5:    /* OHOS_CAMERA_FORMAT_JPEG */
    case 2000: /* CAMERA_FORMAT_JPEG */
    case DIJUN_PIXEL_FMT_BLOB:
        return DIJUN_PIXEL_FMT_BLOB;
    default:
        return fmt;
    }
}

int32_t DijunBufferProducerClient::RequestBuffer(
    const struct DijunSurfaceRequestCfg &cfg,
    struct DijunSurfaceBufferSlot *slot_out)
{
    if (!slot_out) {
        return -EINVAL;
    }
    slot_out->in_use = false;
    slot_out->sequence = 0;
    slot_out->fd = -1;
    slot_out->width = 0;
    slot_out->stride = 0;
    slot_out->height = 0;
    slot_out->size = 0;
    slot_out->format = 0;
    slot_out->usage = 0;
    slot_out->phy_addr = 0;
    slot_out->extra_fds.clear();
    slot_out->extra_ints.clear();

    if (__atomic_load_n(&closing_, __ATOMIC_ACQUIRE) != 0u) {
        return -ECANCELED;
    }

    pthread_mutex_lock(&lock_);
    if (__atomic_load_n(&closing_, __ATOMIC_ACQUIRE) != 0u) {
        pthread_mutex_unlock(&lock_);
        return -ECANCELED;
    }
    if (!remote_obj_ || !ops_.send_request || !ops_.parcel_new || !ops_.parcel_del) {
        pthread_mutex_unlock(&lock_);
        return -ENODEV;
    }
    if (!connected_) {
        (void)EnsureConnectedLocked();
    }

    void *data = ops_.parcel_new(ops_.ctx);
    void *reply = ops_.parcel_new(ops_.ctx);
    if (!data || !reply) {
        if (data) ops_.parcel_del(ops_.ctx, data);
        if (reply) ops_.parcel_del(ops_.ctx, reply);
        pthread_mutex_unlock(&lock_);
        return -ENOMEM;
    }

    const int32_t req_fmt = NormalizeRequestPixelFormat(cfg.format);
    bool ok = ops_.write_token(data, kBufProducerToken, kBufProducerTokenLen) &&
              ops_.write_i32(data, cfg.width) &&
              ops_.write_i32(data, cfg.height) &&
              ops_.write_i32(data, cfg.stride_alignment) &&
              ops_.write_i32(data, req_fmt) &&
              ops_.write_u64(data, cfg.usage) &&
              ops_.write_i32(data, cfg.timeout_ms) &&
              ops_.write_i32(data, cfg.color_gamut) &&
              ops_.write_i32(data, cfg.transform);

    int32_t rc = ok ? ops_.send_request(ops_.ctx, remote_obj_, DIJUN_BP_REQUEST_BUFFER, data, reply, false, 8) : -EPROTO;
    if (rc == 0) {
        int32_t ret_code = 0;
        if (!ops_.read_i32(reply, &ret_code)) {
            rc = -EBADMSG;
        } else if (ret_code != 0) {
            if (ret_code < -999 || ret_code > 999) {
                bool is_connected = true;
                if (ops_.read_bool(reply, &is_connected) && !is_connected) {
                    connected_ = false;
                }
            }
            rc = ret_code;
        } else {
            uint32_t seq = 0;
            bool has_buf = false;
            if (!ops_.read_u32(reply, &seq) || !ops_.read_bool(reply, &has_buf)) {
                rc = -EBADMSG;
            } else {
                bool slot_ok = true;
                struct DijunSurfaceBufferSlot new_slot{};
                new_slot.fd = -1;
                new_slot.sequence = seq;

                if (has_buf) {
                    uint32_t rfds = 0, rints = 0;
                    slot_ok = ops_.read_u32(reply, &rfds) &&
                              ops_.read_u32(reply, &rints) &&
                              rfds <= 32u && rints <= 128u &&
                              ops_.read_i32(reply, &new_slot.width) &&
                              ops_.read_i32(reply, &new_slot.stride) &&
                              ops_.read_i32(reply, &new_slot.height) &&
                              ops_.read_i32(reply, &new_slot.size) &&
                              ops_.read_i32(reply, &new_slot.format) &&
                              ops_.read_u64(reply, &new_slot.usage) &&
                              ops_.read_u64(reply, &new_slot.phy_addr);

                    bool has_main_fd = false;
                    if (slot_ok) {
                        slot_ok = ops_.read_bool(reply, &has_main_fd);
                    }
                    if (slot_ok && has_main_fd) {
                        new_slot.fd = ops_.read_fd(reply);
                    }
                    for (uint32_t i = 0; slot_ok && i < rfds; ++i) {
                        int efd = ops_.read_fd(reply);
                        new_slot.extra_fds.push_back(efd);
                    }
                    for (uint32_t i = 0; slot_ok && i < rints; ++i) {
                        int32_t iv = 0;
                        if (!ops_.read_i32(reply, &iv)) {
                            slot_ok = false;
                            break;
                        }
                        new_slot.extra_ints.push_back(iv);
                    }
                    if (slot_ok) {
                        bool is_allocating = false;
                        int32_t sb_gamut = 0, sb_xform = 0, sb_w = 0, sb_h = 0;
                        uint64_t updated_usage = 0;
                        /* `SurfaceBufferImpl::ReadFromMessageParcel` 5 个尾字段 +
                           `libsurface.z.so:0x3a484` 在 hasBuffer==true 后紧跟的 8B usage */
                        slot_ok = ops_.read_bool(reply, &is_allocating) &&
                                  ops_.read_i32(reply, &sb_gamut) &&
                                  ops_.read_i32(reply, &sb_xform) &&
                                  ops_.read_i32(reply, &sb_w) &&
                                  ops_.read_i32(reply, &sb_h) &&
                                  ops_.read_u64(reply, &updated_usage);
                        if (updated_usage != 0ULL) {
                            new_slot.usage = updated_usage;
                        }
                    }
                    if (slot_ok) {
                        UpsertCachedSlotLocked(new_slot);
                    } else {
                        CloseSlotFds(new_slot);
                    }
                } else {
                    slot_ok = FindCachedSlotLocked(seq, &new_slot);
                }

                /* 即使槽位查找失败，仍按契约继续解包 ExtraData/SyncFence/deletingBuffers 避免 FD 泄漏 */
                (void)drain_extra_data(ops_, reply);

                int32_t fence_flag = -1;
                if (ops_.read_i32(reply, &fence_flag) && fence_flag >= 0) {
                    int ffd = ops_.read_fd(reply);
                    wait_and_close_fence(ffd);
                }

                std::vector<uint32_t> deleting;
                if (ops_.read_u32_vec(reply, &deleting)) {
                    for (size_t di = 0; di < deleting.size(); ++di) {
                        EraseCachedSlotLocked(deleting[di]);
                    }
                }

                if (slot_ok && FindCachedSlotLocked(seq, slot_out)) {
                    connected_ = true;
                    rc = 0;
                } else if (!has_buf) {
                    /* Server reassigned an existing slot index whose fd wasn't cached here:
                     * cancel & reset cache/connection cleanly so next retry gets has_buf=true
                     * instead of leaking Requested slots into bq_rc=40601000 starvation. */
                    (void)CancelBufferLocked(seq);
                    (void)CleanCacheLocked(false);
                    (void)DisconnectLocked();
                    rc = -EAGAIN;
                } else {
                    rc = -EBADMSG;
                }
            }
        }
    }

    ops_.parcel_del(ops_.ctx, data);
    ops_.parcel_del(ops_.ctx, reply);
    pthread_mutex_unlock(&lock_);
    return rc;
}

int64_t DijunAllocateUniquePhotoImageId(int32_t capture_id)
{
    struct timespec ts{};
    int64_t rt_us = 1700000000000000LL;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && ts.tv_sec > 1000000000LL) {
        rt_us = static_cast<int64_t>(ts.tv_sec) * 1000000LL +
                static_cast<int64_t>(ts.tv_nsec / 1000L);
    } else if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        rt_us += static_cast<int64_t>(ts.tv_sec) * 1000000LL +
                 static_cast<int64_t>(ts.tv_nsec / 1000L);
    }
    const int64_t salt = (capture_id > 0) ? (static_cast<int64_t>(capture_id) & 0x3FFLL) : 1LL;
    int64_t prev = __atomic_load_n(&g_last_photo_image_id, __ATOMIC_RELAXED);
    for (;;) {
        int64_t cand = (rt_us > 0) ? (rt_us + salt) : 1000LL;
        if (cand <= prev) {
            cand = prev + 1LL;
        }
        if (cand <= 0) {
            cand = 1LL;
        }
        if (__atomic_compare_exchange_n(
                &g_last_photo_image_id, &prev, cand, true,
                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            return cand;
        }
    }
}

int32_t DijunBufferProducerClient::FlushBuffer(
    uint32_t sequence,
    int64_t timestamp_ns,
    int32_t damage_w,
    int32_t damage_h,
    int32_t jpeg_data_size,
    const struct DijunPhotoExtraMeta *photo_meta)
{
    pthread_mutex_lock(&lock_);
    if (!remote_obj_ || !ops_.send_request || !ops_.parcel_new || !ops_.parcel_del) {
        pthread_mutex_unlock(&lock_);
        return -ENODEV;
    }

    void *data = ops_.parcel_new(ops_.ctx);
    void *reply = ops_.parcel_new(ops_.ctx);
    if (!data || !reply) {
        if (data) ops_.parcel_del(ops_.ctx, data);
        if (reply) ops_.parcel_del(ops_.ctx, reply);
        pthread_mutex_unlock(&lock_);
        return -ENOMEM;
    }

    bool ok = ops_.write_token(data, kBufProducerToken, kBufProducerTokenLen) &&
              ops_.write_u32(data, sequence) &&
              ops_.write_i32(data, kBufferExtraMagic);

    if (ok) {
        if (photo_meta && photo_meta->valid) {
            const int32_t sz_val = (photo_meta->data_size > 0) ? photo_meta->data_size : jpeg_data_size;
            const int32_t stride_val =
                (photo_meta->data_stride > 0)
                    ? photo_meta->data_stride
                    : ((photo_meta->data_width > 0) ? ((photo_meta->data_width + 15) & ~15) : 0);
            const int64_t img_id =
                (photo_meta->image_id > 0)
                    ? photo_meta->image_id
                    : DijunAllocateUniquePhotoImageId(photo_meta->capture_id);
            /* MediaLibrary 与 CameraServerPhotoProxy::GetServerPhotoProxyInfo 需要唯一非零 i64 imageId */
            const int32_t img_count = (photo_meta->image_count > 0) ? photo_meta->image_count : 1;
            const int32_t rot_val = ((photo_meta->data_rotation % 360) + 360) % 360;
            ok = ops_.write_i32(data, 12) &&
                 ops_.write_str(data, "captureId") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, photo_meta->capture_id) &&
                 ops_.write_str(data, "imageId") &&
                 ops_.write_i32(data, 1) && /* ExtraDataType int64 */
                 ops_.write_i64(data, img_id) &&
                 ops_.write_str(data, "burstSequenceId") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, -1) &&
                 ops_.write_str(data, "dataSize") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, sz_val) &&
                 ops_.write_str(data, "dataWidth") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, photo_meta->data_width) &&
                 ops_.write_str(data, "dataHeight") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, photo_meta->data_height) &&
                 ops_.write_str(data, "dataStride") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, stride_val) &&
                 ops_.write_str(data, "isDegradedImage") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, photo_meta->is_degraded) &&
                 ops_.write_str(data, "deferredProcessingType") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, photo_meta->deferred_processing_type) &&
                 ops_.write_str(data, "deferredImageFormat") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, photo_meta->deferred_image_format) &&
                 ops_.write_str(data, "imageCount") &&
                 ops_.write_i32(data, 0) &&
                 ops_.write_i32(data, img_count) &&
                 ops_.write_str(data, "dataRotation") &&
                 ops_.write_i32(data, 0) && /* ExtraDataType int32 */
                 ops_.write_i32(data, rot_val);
        } else if (jpeg_data_size > 0) {
            ok = ops_.write_i32(data, 1) &&
                 ops_.write_str(data, "dataSize") &&
                 ops_.write_i32(data, 0) && /* ExtraDataType int32 */
                 ops_.write_i32(data, jpeg_data_size);
        } else {
            ok = ops_.write_i32(data, 0);
        }
    }

    /* SyncFence: INVALID_FD = -1；FlushConfig: 1 个全画面 damage rect + timestamp */
    ok = ok &&
         ops_.write_i32(data, -1) &&
         ops_.write_u32(data, 1u) &&
         ops_.write_i32(data, 0) &&
         ops_.write_i32(data, 0) &&
         ops_.write_i32(data, damage_w) &&
         ops_.write_i32(data, damage_h) &&
         ops_.write_i64(data, timestamp_ns) &&
         ops_.write_i64(data, timestamp_ns);

    int32_t rc = ok ? ops_.send_request(ops_.ctx, remote_obj_, DIJUN_BP_FLUSH_BUFFER, data, reply, false, 8) : -EPROTO;
    if (rc == 0) {
        int32_t flush_ret = 0;
        rc = ops_.read_i32(reply, &flush_ret) ? flush_ret : -EBADMSG;
    }

    ops_.parcel_del(ops_.ctx, data);
    ops_.parcel_del(ops_.ctx, reply);
    pthread_mutex_unlock(&lock_);
    return rc;
}

int32_t DijunBufferProducerClient::CancelBufferLocked(uint32_t sequence)
{
    if (!remote_obj_ || !ops_.send_request || !ops_.parcel_new || !ops_.parcel_del) {
        return -ENODEV;
    }

    void *data = ops_.parcel_new(ops_.ctx);
    void *reply = ops_.parcel_new(ops_.ctx);
    if (!data || !reply) {
        if (data) ops_.parcel_del(ops_.ctx, data);
        if (reply) ops_.parcel_del(ops_.ctx, reply);
        return -ENOMEM;
    }

    bool ok = ops_.write_token(data, kBufProducerToken, kBufProducerTokenLen) &&
              ops_.write_u32(data, sequence) &&
              ops_.write_i32(data, kBufferExtraMagic) &&
              ops_.write_i32(data, 0);

    int32_t rc = ok ? ops_.send_request(ops_.ctx, remote_obj_, DIJUN_BP_CANCEL_BUFFER, data, reply, false, 8) : -EPROTO;
    if (rc == 0) {
        int32_t cancel_ret = 0;
        rc = ops_.read_i32(reply, &cancel_ret) ? cancel_ret : -EBADMSG;
    }

    ops_.parcel_del(ops_.ctx, data);
    ops_.parcel_del(ops_.ctx, reply);
    return rc;
}

int32_t DijunBufferProducerClient::CancelBuffer(uint32_t sequence)
{
    pthread_mutex_lock(&lock_);
    int32_t rc = CancelBufferLocked(sequence);
    pthread_mutex_unlock(&lock_);
    return rc;
}

int32_t DijunBufferProducerClient::CleanCacheLocked(bool release_buffer)
{
    if (!remote_obj_ || !ops_.send_request || !ops_.parcel_new || !ops_.parcel_del) {
        return -ENODEV;
    }

    void *data = ops_.parcel_new(ops_.ctx);
    void *reply = ops_.parcel_new(ops_.ctx);
    if (!data || !reply) {
        if (data) ops_.parcel_del(ops_.ctx, data);
        if (reply) ops_.parcel_del(ops_.ctx, reply);
        return -ENOMEM;
    }

    bool ok = ops_.write_token(data, kBufProducerToken, kBufProducerTokenLen) &&
              ops_.write_bool(data, release_buffer);

    int32_t rc = ok ? ops_.send_request(ops_.ctx, remote_obj_, DIJUN_BP_CLEAN_CACHE, data, reply, false, 8) : -EPROTO;
    if (rc == 0) {
        int32_t ret = 0;
        uint32_t seq = 0;
        rc = ops_.read_i32(reply, &ret) ? ret : -EBADMSG;
        if (ops_.read_u32) {
            (void)ops_.read_u32(reply, &seq);
        }
    }

    ops_.parcel_del(ops_.ctx, data);
    ops_.parcel_del(ops_.ctx, reply);
    ClearAllSlotsLocked();
    return rc;
}

int32_t DijunBufferProducerClient::CleanCache(bool release_buffer)
{
    pthread_mutex_lock(&lock_);
    int32_t rc = CleanCacheLocked(release_buffer);
    pthread_mutex_unlock(&lock_);
    return rc;
}

int32_t DijunBufferProducerClient::DisconnectLocked(bool async_disconnect)
{
    if (!remote_obj_ || !ops_.send_request || !ops_.parcel_new || !ops_.parcel_del) {
        connected_ = false;
        ClearAllSlotsLocked();
        return -ENODEV;
    }

    void *data = ops_.parcel_new(ops_.ctx);
    void *reply = ops_.parcel_new(ops_.ctx);
    if (!data || !reply) {
        if (data) ops_.parcel_del(ops_.ctx, data);
        if (reply) ops_.parcel_del(ops_.ctx, reply);
        connected_ = false;
        ClearAllSlotsLocked();
        return -ENOMEM;
    }

    bool ok = ops_.write_token(data, kBufProducerToken, kBufProducerTokenLen);
    int32_t rc = ok
        ? ops_.send_request(
              ops_.ctx, remote_obj_, DIJUN_BP_DISCONNECT, data, reply,
              async_disconnect, async_disconnect ? 1 : 2)
        : -EPROTO;
    if (rc == 0 && !async_disconnect) {
        int32_t ret = 0;
        uint32_t seq = 0;
        rc = ops_.read_i32(reply, &ret) ? ret : -EBADMSG;
        if (ops_.read_u32) {
            (void)ops_.read_u32(reply, &seq);
        }
    }

    ops_.parcel_del(ops_.ctx, data);
    ops_.parcel_del(ops_.ctx, reply);
    connected_ = false;
    ClearAllSlotsLocked();
    return rc;
}

int32_t DijunBufferProducerClient::Disconnect()
{
    pthread_mutex_lock(&lock_);
    int32_t rc = DisconnectLocked();
    pthread_mutex_unlock(&lock_);
    return rc;
}

static inline void SwapUvPairsFast(uint8_t *dst, const uint8_t *src, uint32_t uv_bytes)
{
    uint32_t x = 0u;
    for (; x + 8u <= uv_bytes; x += 8u) {
        uint64_t v = 0ULL;
        memcpy(&v, src + x, sizeof(v));
        v = ((v & 0x00FF00FF00FF00FFULL) << 8) | ((v >> 8) & 0x00FF00FF00FF00FFULL);
        memcpy(dst + x, &v, sizeof(v));
    }
    for (; x + 1u < uv_bytes; x += 2u) {
        dst[x] = src[x + 1u];
        dst[x + 1u] = src[x];
    }
}

static inline void SwapP010UvPairsFast(uint8_t *dst, const uint8_t *src, uint32_t uv_pairs)
{
    uint32_t px = 0u;
    for (; px + 2u <= uv_pairs; px += 2u) {
        const size_t off = static_cast<size_t>(px) * 4u;
        uint64_t v = 0ULL;
        memcpy(&v, src + off, sizeof(v));
        v = ((v & 0x0000FFFF0000FFFFULL) << 16) | ((v >> 16) & 0x0000FFFF0000FFFFULL);
        memcpy(dst + off, &v, sizeof(v));
    }
    for (; px < uv_pairs; ++px) {
        const size_t off = static_cast<size_t>(px) * 4u;
        uint32_t v = 0u;
        memcpy(&v, src + off, sizeof(v));
        v = (v << 16) | (v >> 16);
        memcpy(dst + off, &v, sizeof(v));
    }
}

static void WriteNv12PixelsToMapped(
    uint8_t *dst,
    size_t payload_limit,
    const struct DijunSurfaceBufferSlot &slot,
    const uint8_t *nv12_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride,
    int32_t override_format)
{
    const int32_t fmt = NormalizeRequestPixelFormat((slot.format > 0) ? slot.format : override_format);
    const uint32_t dst_w = (slot.width > 0) ? static_cast<uint32_t>(slot.width) : src_w;
    const uint32_t dst_h = (slot.height > 0) ? static_cast<uint32_t>(slot.height) : src_h;
    const uint32_t copy_w = (dst_w < src_w) ? dst_w : src_w;
    const uint32_t copy_h = ((dst_h < src_h) ? dst_h : src_h) & ~1u;
    const uint32_t s_stride = (src_stride >= src_w) ? src_stride : src_w;
    const uint8_t *src_uv = nv12_src + static_cast<size_t>(s_stride) * src_h;

    if (fmt == DIJUN_PIXEL_FMT_RGBA_8888 || fmt == DIJUN_PIXEL_FMT_BGRA_8888) {
        uint32_t d_stride = (slot.stride > 0) ? static_cast<uint32_t>(slot.stride) : (dst_w * 4u);
        if (d_stride < dst_w * 4u && static_cast<size_t>(dst_w) * 4u * dst_h <= payload_limit) {
            d_stride = dst_w * 4u;
        }
        const bool is_bgra = (fmt == DIJUN_PIXEL_FMT_BGRA_8888);
        const uint32_t max_uv_x = (src_w >= 2u) ? ((src_w - 2u) & ~1u) : 0u;
        for (uint32_t y = 0; y < copy_h; ++y) {
            size_t row_off = static_cast<size_t>(y) * d_stride;
            if (row_off + static_cast<size_t>(copy_w) * 4u > payload_limit) {
                break;
            }
            const uint8_t *y_row = nv12_src + static_cast<size_t>(y) * s_stride;
            const uint8_t *uv_row = src_uv + static_cast<size_t>(y >> 1) * s_stride;
            uint8_t *d_row = dst + row_off;
            for (uint32_t x = 0; x < copy_w; ++x) {
                const uint32_t uv_x = ((x & ~1u) > max_uv_x) ? max_uv_x : (x & ~1u);
                const int32_t Y = static_cast<int32_t>(y_row[x]) - 16;
                const int32_t U = static_cast<int32_t>(uv_row[uv_x]) - 128;
                const int32_t V = static_cast<int32_t>(uv_row[uv_x + 1u]) - 128;
                const int32_t C = (Y < 0) ? 0 : (298 * Y);
                const uint8_t R = clamp_u8((C + 409 * V + 128) >> 8);
                const uint8_t G = clamp_u8((C - 100 * U - 208 * V + 128) >> 8);
                const uint8_t B = clamp_u8((C + 516 * U + 128) >> 8);
                d_row[x * 4u + 0u] = is_bgra ? B : R;
                d_row[x * 4u + 1u] = G;
                d_row[x * 4u + 2u] = is_bgra ? R : B;
                d_row[x * 4u + 3u] = 0xFFu;
            }
        }
    } else if (fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || fmt == DIJUN_PIXEL_FMT_YCRCB_P010) {
        /* P010 10-bit (小端 uint16, 有效位在高 10 bit): Y 平面 dst_w*2 B/行, UV 半高度交织 */
        uint32_t d_stride = (slot.stride > 0) ? static_cast<uint32_t>(slot.stride) : (dst_w * 2u);
        if (d_stride < dst_w * 2u && static_cast<size_t>(dst_w) * 2u * dst_h <= payload_limit) {
            d_stride = dst_w * 2u;
        }
        const bool swap_uv = (fmt == DIJUN_PIXEL_FMT_YCRCB_P010);
        for (uint32_t y = 0; y < copy_h; ++y) {
            const size_t row_off = static_cast<size_t>(y) * d_stride;
            if (row_off + static_cast<size_t>(copy_w) * 2u > payload_limit) {
                break;
            }
            const uint8_t *s_row = nv12_src + static_cast<size_t>(y) * s_stride;
            uint8_t *d_row = dst + row_off;
            for (uint32_t x = 0; x < copy_w; ++x) {
                d_row[static_cast<size_t>(x) * 2u] = 0u;
                d_row[static_cast<size_t>(x) * 2u + 1u] = s_row[x];
            }
        }
        const uint32_t plane_h = (slot.height > 0) ? static_cast<uint32_t>(slot.height) : dst_h;
        const size_t dst_uv_base = static_cast<size_t>(d_stride) * static_cast<size_t>(plane_h);
        const uint32_t uv_h = copy_h >> 1;
        const uint32_t uv_w = copy_w & ~1u;
        for (uint32_t y = 0; y < uv_h; ++y) {
            const size_t row_off = dst_uv_base + static_cast<size_t>(y) * d_stride;
            if (row_off + static_cast<size_t>(uv_w) * 2u > payload_limit) {
                break;
            }
            const uint8_t *s_uv = src_uv + static_cast<size_t>(y) * s_stride;
            uint8_t *d_uv = dst + row_off;
            if (!swap_uv) {
                for (uint32_t x = 0; x < uv_w; ++x) {
                    d_uv[static_cast<size_t>(x) * 2u] = 0u;
                    d_uv[static_cast<size_t>(x) * 2u + 1u] = s_uv[x];
                }
            } else {
                for (uint32_t x = 0; x < uv_w; x += 2u) {
                    const size_t off = static_cast<size_t>(x) * 2u;
                    d_uv[off] = 0u;
                    d_uv[off + 1u] = s_uv[x + 1u];
                    d_uv[off + 2u] = 0u;
                    d_uv[off + 3u] = s_uv[x];
                }
            }
        }
    } else {
        /* NV12 (24) 或 NV21 (25, 交换 U/V) */
        uint32_t d_stride = (slot.stride > 0) ? static_cast<uint32_t>(slot.stride) : dst_w;
        if (d_stride < dst_w) {
            d_stride = dst_w;
        }
        const bool swap_uv = (fmt != DIJUN_PIXEL_FMT_YCBCR_420_SP);
        if (d_stride == s_stride && copy_w == d_stride &&
            static_cast<size_t>(d_stride) * static_cast<size_t>(copy_h) <= payload_limit) {
            /* Contiguous Y-plane fast memcpy when strides match */
            memcpy(dst, nv12_src, static_cast<size_t>(d_stride) * static_cast<size_t>(copy_h));
        } else {
            for (uint32_t y = 0; y < copy_h; ++y) {
                size_t row_off = static_cast<size_t>(y) * d_stride;
                if (row_off + copy_w > payload_limit) {
                    break;
                }
                const uint8_t *s_row = nv12_src + static_cast<size_t>(y) * s_stride;
                uint8_t *d_row = dst + row_off;
                memcpy(d_row, s_row, copy_w);
                /* R7: 填充 d_stride > copy_w 右侧步幅空洞，避免编码器 2048-stride 采样绿边，严格守住 payload_limit */
                if (d_stride > copy_w && copy_w > 0u) {
                    size_t avail_row = payload_limit - row_off;
                    size_t fill_end = (d_stride < avail_row) ? static_cast<size_t>(d_stride) : avail_row;
                    if (fill_end > copy_w) {
                        memset(d_row + copy_w, d_row[copy_w - 1u], fill_end - copy_w);
                    }
                }
            }
        }
        const uint32_t plane_h = (slot.height > 0) ? static_cast<uint32_t>(slot.height) : dst_h;
        const size_t dst_uv_base = static_cast<size_t>(d_stride) * static_cast<size_t>(plane_h);
        const uint32_t uv_h = copy_h >> 1;
        const uint32_t uv_w = copy_w & ~1u;
        if (!swap_uv && d_stride == s_stride && uv_w == d_stride &&
            dst_uv_base + static_cast<size_t>(d_stride) * static_cast<size_t>(uv_h) <= payload_limit) {
            memcpy(dst + dst_uv_base, src_uv, static_cast<size_t>(d_stride) * static_cast<size_t>(uv_h));
        } else {
            for (uint32_t y = 0; y < uv_h; ++y) {
                size_t row_off = dst_uv_base + static_cast<size_t>(y) * d_stride;
                if (row_off + uv_w > payload_limit) {
                    break;
                }
                const uint8_t *s_uv = src_uv + static_cast<size_t>(y) * s_stride;
                uint8_t *d_uv = dst + row_off;
                if (!swap_uv) {
                    memcpy(d_uv, s_uv, uv_w);
                } else {
                    SwapUvPairsFast(d_uv, s_uv, uv_w);
                }
                if (d_stride > uv_w && uv_w >= 2u) {
                    size_t avail_row = payload_limit - row_off;
                    size_t fill_end = (d_stride < avail_row) ? static_cast<size_t>(d_stride) : avail_row;
                    for (size_t x = uv_w; x + 1u < fill_end; x += 2u) {
                        d_uv[x] = d_uv[uv_w - 2u];
                        d_uv[x + 1u] = d_uv[uv_w - 1u];
                    }
                }
            }
        }
    }
}

int DijunBufferProducerClient::WriteNv12FrameToSlot(
    const struct DijunSurfaceBufferSlot &slot,
    const uint8_t *nv12_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride,
    int32_t override_format)
{
    if (slot.fd < 0 || !nv12_src || src_w < 2u || src_h < 2u) {
        return -EINVAL;
    }

    struct stat st{};
    size_t file_sz = 0;
    if (fstat(slot.fd, &st) == 0 && st.st_size > 0) {
        file_sz = static_cast<size_t>(st.st_size);
    }
    size_t map_sz = (slot.size > 0) ? static_cast<size_t>(slot.size) : file_sz;
    if (file_sz > 0 && map_sz > file_sz) {
        map_sz = file_sz;
    }
    if (map_sz == 0) {
        return -EINVAL;
    }

    void *mapped = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, slot.fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }

    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ | DIJUN_DMA_BUF_SYNC_WRITE);

    uint8_t *dst = static_cast<uint8_t *>(mapped);
    /* Preserve tail 4096B MetadataPage ('DMTA') so pixel writes can never clobber ColorSpace metadata */
    const size_t payload_limit = HasDmtaTailHeader(dst, map_sz) ? (map_sz - 4096u) : map_sz;
    WriteNv12PixelsToMapped(dst, payload_limit, slot, nv12_src, src_w, src_h, src_stride, override_format);

    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    munmap(mapped, map_sz);
    return 0;
}

static inline uint8_t p010_le16_hi8(const uint8_t *p)
{
    const uint16_t v = static_cast<uint16_t>(p[0]) |
                       static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
    return static_cast<uint8_t>(v >> 8);
}

static inline void pad_nv12_y_tail(uint8_t *d_row, uint32_t valid_w, size_t d_stride, size_t avail_row)
{
    if (d_stride <= valid_w || valid_w == 0u) {
        return;
    }
    const size_t fill_end = (d_stride < avail_row) ? d_stride : avail_row;
    if (fill_end > valid_w) {
        memset(d_row + valid_w, d_row[valid_w - 1u], fill_end - valid_w);
    }
}

static inline void pad_nv12_uv_tail(uint8_t *d_uv, uint32_t valid_uv_bytes, size_t d_stride, size_t avail_row)
{
    if (d_stride <= valid_uv_bytes || valid_uv_bytes < 2u) {
        return;
    }
    const size_t fill_end = (d_stride < avail_row) ? d_stride : avail_row;
    const uint8_t last_c0 = d_uv[valid_uv_bytes - 2u];
    const uint8_t last_c1 = d_uv[valid_uv_bytes - 1u];
    size_t x = valid_uv_bytes;
    for (; x + 1u < fill_end; x += 2u) {
        d_uv[x] = last_c0;
        d_uv[x + 1u] = last_c1;
    }
    if (x < fill_end) {
        d_uv[x] = last_c0;
    }
}

bool DijunBufferProducerClient::ConvertP010ToNv12(
    const uint8_t *p010_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride_bytes,
    uint8_t *nv12_dst,
    uint32_t dst_w,
    uint32_t dst_h,
    uint32_t dst_stride_bytes,
    bool src_is_vu,
    size_t src_buf_bytes,
    size_t dst_buf_bytes)
{
    if (!p010_src || !nv12_dst || src_w < 2u || src_h < 2u || dst_w < 2u || dst_h < 2u ||
        src_h > 0x3FFFFFFFu || dst_w > 0x3FFFFFFFu || dst_h > 0x3FFFFFFFu) {
        return false;
    }
    const uint64_t min_src_stride = static_cast<uint64_t>(src_w) * 2ULL;
    if (min_src_stride > 0x7FFFFFFFULL) {
        return false;
    }
    const uint32_t s_st = (src_stride_bytes == 0u) ? static_cast<uint32_t>(min_src_stride) : src_stride_bytes;
    if (static_cast<uint64_t>(s_st) < min_src_stride) {
        return false;
    }
    const uint32_t d_st = (dst_stride_bytes == 0u) ? dst_w : dst_stride_bytes;
    if (d_st < dst_w) {
        return false;
    }

    const uint32_t suv_h = src_h >> 1;
    const uint32_t duv_h = dst_h >> 1;
    const uint32_t suv_pairs = src_w >> 1;
    const uint32_t duv_pairs = dst_w >> 1;
    const uint32_t duv_bytes = duv_pairs * 2u;

    const uint64_t src_y_bytes = static_cast<uint64_t>(s_st) * static_cast<uint64_t>(src_h);
    const uint64_t src_uv_min_bytes = (suv_h > 0u)
        ? (static_cast<uint64_t>(s_st) * static_cast<uint64_t>(suv_h - 1u) + static_cast<uint64_t>(suv_pairs) * 4ULL)
        : 0ULL;
    const uint64_t dst_y_bytes = static_cast<uint64_t>(d_st) * static_cast<uint64_t>(dst_h);
    const uint64_t dst_uv_bytes = static_cast<uint64_t>(d_st) * static_cast<uint64_t>(duv_h);
    if (src_y_bytes > static_cast<uint64_t>(SIZE_MAX) - src_uv_min_bytes ||
        dst_y_bytes > static_cast<uint64_t>(SIZE_MAX) - dst_uv_bytes) {
        return false;
    }
    if (src_buf_bytes > 0u && static_cast<uint64_t>(src_buf_bytes) < src_y_bytes + src_uv_min_bytes) {
        return false;
    }
    if (dst_buf_bytes > 0u && static_cast<uint64_t>(dst_buf_bytes) < dst_y_bytes + dst_uv_bytes) {
        return false;
    }

    const uint8_t *src_uv = p010_src + static_cast<size_t>(src_y_bytes);
    uint8_t *dst_uv = nv12_dst + static_cast<size_t>(dst_y_bytes);

    if (src_w == dst_w && src_h == dst_h) {
        for (uint32_t y = 0u; y < dst_h; ++y) {
            const uint8_t *s_row = p010_src + static_cast<size_t>(y) * s_st;
            uint8_t *d_row = nv12_dst + static_cast<size_t>(y) * d_st;
            for (uint32_t x = 0u; x < dst_w; ++x) {
                d_row[x] = p010_le16_hi8(s_row + static_cast<size_t>(x) * 2u);
            }
            pad_nv12_y_tail(d_row, dst_w, d_st, d_st);
        }
        for (uint32_t y = 0u; y < duv_h; ++y) {
            const uint8_t *s_row = src_uv + static_cast<size_t>(y) * s_st;
            uint8_t *d_row = dst_uv + static_cast<size_t>(y) * d_st;
            if (!src_is_vu) {
                for (uint32_t px = 0u; px < duv_pairs; ++px) {
                    const size_t sb = static_cast<size_t>(px) * 4u;
                    d_row[px * 2u] = p010_le16_hi8(s_row + sb);
                    d_row[px * 2u + 1u] = p010_le16_hi8(s_row + sb + 2u);
                }
            } else {
                for (uint32_t px = 0u; px < duv_pairs; ++px) {
                    const size_t sb = static_cast<size_t>(px) * 4u;
                    d_row[px * 2u] = p010_le16_hi8(s_row + sb + 2u);
                    d_row[px * 2u + 1u] = p010_le16_hi8(s_row + sb);
                }
            }
            pad_nv12_uv_tail(d_row, duv_bytes, d_st, d_st);
        }
        return true;
    }

    const uint32_t sw_even = src_w & ~1u;
    const uint32_t sh_even = src_h & ~1u;
    const uint32_t dw_even = dst_w & ~1u;
    const uint32_t dh_even = dst_h & ~1u;
    uint32_t roi_x = 0u, roi_y = 0u, roi_w = sw_even, roi_h = sh_even;
    const uint64_t lhs = static_cast<uint64_t>(sw_even) * static_cast<uint64_t>(dh_even);
    const uint64_t rhs = static_cast<uint64_t>(dw_even) * static_cast<uint64_t>(sh_even);
    if (lhs > rhs + static_cast<uint64_t>(dh_even) * 2ULL) {
        roi_w = static_cast<uint32_t>(rhs / dh_even) & ~1u;
        if (roi_w < 2u) roi_w = 2u;
        if (roi_w > sw_even) roi_w = sw_even;
        roi_x = ((sw_even - roi_w) >> 1) & ~1u;
    } else if (rhs > lhs + static_cast<uint64_t>(dw_even) * 2ULL) {
        roi_h = static_cast<uint32_t>(lhs / dw_even) & ~1u;
        if (roi_h < 2u) roi_h = 2u;
        if (roi_h > sh_even) roi_h = sh_even;
        roi_y = ((sh_even - roi_h) >> 1) & ~1u;
    }

    /* Fast path: exact 2x fused downsample + P010 -> NV12 (e.g. 3840x2160 -> 1920x1080) */
    if (roi_x == 0u && roi_y == 0u &&
        static_cast<uint64_t>(src_w) == static_cast<uint64_t>(dst_w) * 2ULL &&
        static_cast<uint64_t>(src_h) == static_cast<uint64_t>(dst_h) * 2ULL) {
        for (uint32_t y = 0u; y < dst_h; ++y) {
            const uint8_t *s_row = p010_src + (static_cast<size_t>(y) * 2u) * s_st;
            uint8_t *d_row = nv12_dst + static_cast<size_t>(y) * d_st;
            for (uint32_t x = 0u; x < dst_w; ++x) {
                d_row[x] = p010_le16_hi8(s_row + static_cast<size_t>(x) * 4u);
            }
            pad_nv12_y_tail(d_row, dst_w, d_st, d_st);
        }
        for (uint32_t y = 0u; y < duv_h; ++y) {
            const uint8_t *s_row = src_uv + (static_cast<size_t>(y) * 2u) * s_st;
            uint8_t *d_row = dst_uv + static_cast<size_t>(y) * d_st;
            for (uint32_t px = 0u; px < duv_pairs; ++px) {
                const size_t sb = static_cast<size_t>(px) * 8u;
                const uint8_t c0 = p010_le16_hi8(s_row + sb);
                const uint8_t c1 = p010_le16_hi8(s_row + sb + 2u);
                d_row[px * 2u] = src_is_vu ? c1 : c0;
                d_row[px * 2u + 1u] = src_is_vu ? c0 : c1;
            }
            pad_nv12_uv_tail(d_row, duv_bytes, d_st, d_st);
        }
        return true;
    }

    std::vector<uint32_t> x_map(dst_w);
    for (uint32_t x = 0u; x < dst_w; ++x) {
        uint32_t sx = roi_x + static_cast<uint32_t>((static_cast<uint64_t>(x) * roi_w) / dst_w);
        if (sx >= src_w) sx = src_w - 1u;
        x_map[x] = sx;
    }
    for (uint32_t y = 0u; y < dst_h; ++y) {
        uint32_t sy = roi_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_h) / dst_h);
        if (sy >= src_h) sy = src_h - 1u;
        const uint8_t *s_row = p010_src + static_cast<size_t>(sy) * s_st;
        uint8_t *d_row = nv12_dst + static_cast<size_t>(y) * d_st;
        for (uint32_t x = 0u; x < dst_w; ++x) {
            d_row[x] = p010_le16_hi8(s_row + static_cast<size_t>(x_map[x]) * 2u);
        }
        pad_nv12_y_tail(d_row, dst_w, d_st, d_st);
    }

    const uint32_t roi_uv_y = roi_y >> 1;
    const uint32_t roi_uv_h = roi_h >> 1;
    const uint32_t roi_uv_xp = roi_x >> 1;
    const uint32_t roi_uv_pairs = roi_w >> 1;
    for (uint32_t px = 0u; px < duv_pairs; ++px) {
        uint32_t sxp = roi_uv_xp + static_cast<uint32_t>((static_cast<uint64_t>(px) * roi_uv_pairs) / duv_pairs);
        if (sxp >= suv_pairs) sxp = suv_pairs - 1u;
        x_map[px] = sxp;
    }
    for (uint32_t y = 0u; y < duv_h; ++y) {
        uint32_t sy = roi_uv_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_uv_h) / duv_h);
        if (sy >= suv_h) sy = suv_h - 1u;
        const uint8_t *s_row = src_uv + static_cast<size_t>(sy) * s_st;
        uint8_t *d_row = dst_uv + static_cast<size_t>(y) * d_st;
        for (uint32_t px = 0u; px < duv_pairs; ++px) {
            const size_t sb = static_cast<size_t>(x_map[px]) * 4u;
            const uint8_t c0 = p010_le16_hi8(s_row + sb);
            const uint8_t c1 = p010_le16_hi8(s_row + sb + 2u);
            d_row[px * 2u] = src_is_vu ? c1 : c0;
            d_row[px * 2u + 1u] = src_is_vu ? c0 : c1;
        }
        pad_nv12_uv_tail(d_row, duv_bytes, d_st, d_st);
    }
    return true;
}

static void WriteP010PixelsToMapped(
    uint8_t *dst,
    size_t payload_limit,
    const struct DijunSurfaceBufferSlot &slot,
    const uint8_t *p010_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride_bytes,
    int32_t override_format,
    bool src_is_vu)
{
    const int32_t fmt = NormalizeRequestPixelFormat((slot.format > 0) ? slot.format : override_format);
    const uint32_t dst_w = (slot.width > 0) ? static_cast<uint32_t>(slot.width) : src_w;
    const uint32_t dst_h = (slot.height > 0) ? static_cast<uint32_t>(slot.height) : src_h;
    const uint32_t copy_w = (dst_w < src_w) ? dst_w : src_w;
    const uint32_t copy_h = ((dst_h < src_h) ? dst_h : src_h) & ~1u;
    const uint32_t s_stride_b = (src_stride_bytes >= src_w * 2u) ? src_stride_bytes : (src_w * 2u);
    const uint8_t *src_uv = p010_src + static_cast<size_t>(s_stride_b) * src_h;

    if (fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || fmt == DIJUN_PIXEL_FMT_YCRCB_P010) {
        uint32_t d_stride = (slot.stride > 0) ? static_cast<uint32_t>(slot.stride) : (dst_w * 2u);
        if (d_stride < dst_w * 2u && static_cast<size_t>(dst_w) * 2u * dst_h <= payload_limit) {
            d_stride = dst_w * 2u;
        }
        const size_t copy_row_b = static_cast<size_t>(copy_w) * 2u;
        if (d_stride == s_stride_b && copy_row_b == d_stride &&
            static_cast<size_t>(d_stride) * static_cast<size_t>(copy_h) <= payload_limit) {
            memcpy(dst, p010_src, static_cast<size_t>(d_stride) * static_cast<size_t>(copy_h));
        } else {
            for (uint32_t y = 0; y < copy_h; ++y) {
                const size_t row_off = static_cast<size_t>(y) * d_stride;
                if (row_off + copy_row_b > payload_limit) {
                    break;
                }
                const uint8_t *s_row = p010_src + static_cast<size_t>(y) * s_stride_b;
                uint8_t *d_row = dst + row_off;
                memcpy(d_row, s_row, copy_row_b);
                if (d_stride > copy_row_b && copy_w > 0u) {
                    uint16_t last_y = 0u;
                    memcpy(&last_y, d_row + copy_row_b - 2u, 2u);
                    const size_t avail_row = payload_limit - row_off;
                    const size_t fill_end = (d_stride < avail_row) ? static_cast<size_t>(d_stride) : avail_row;
                    for (size_t xb = copy_row_b; xb + 1u < fill_end; xb += 2u) {
                        memcpy(d_row + xb, &last_y, 2u);
                    }
                }
            }
        }
        const uint32_t plane_h = (slot.height > 0) ? static_cast<uint32_t>(slot.height) : dst_h;
        const size_t dst_uv_base = static_cast<size_t>(d_stride) * static_cast<size_t>(plane_h);
        const uint32_t uv_h = copy_h >> 1;
        const uint32_t uv_pairs = copy_w >> 1;
        const size_t uv_row_b = static_cast<size_t>(uv_pairs) * 4u;
        const bool swap_uv = ((fmt == DIJUN_PIXEL_FMT_YCRCB_P010) != src_is_vu);
        if (!swap_uv && d_stride == s_stride_b && uv_row_b == d_stride &&
            dst_uv_base + static_cast<size_t>(d_stride) * static_cast<size_t>(uv_h) <= payload_limit) {
            memcpy(dst + dst_uv_base, src_uv, static_cast<size_t>(d_stride) * static_cast<size_t>(uv_h));
        } else {
            for (uint32_t y = 0; y < uv_h; ++y) {
                const size_t row_off = dst_uv_base + static_cast<size_t>(y) * d_stride;
                if (row_off + uv_row_b > payload_limit) {
                    break;
                }
                const uint8_t *s_uv = src_uv + static_cast<size_t>(y) * s_stride_b;
                uint8_t *d_uv = dst + row_off;
                if (!swap_uv) {
                    memcpy(d_uv, s_uv, uv_row_b);
                } else {
                    SwapP010UvPairsFast(d_uv, s_uv, uv_pairs);
                }
                if (d_stride > uv_row_b && uv_pairs > 0u) {
                    uint32_t last_pair = 0u;
                    memcpy(&last_pair, d_uv + uv_row_b - 4u, 4u);
                    const size_t avail_row = payload_limit - row_off;
                    const size_t fill_end = (d_stride < avail_row) ? static_cast<size_t>(d_stride) : avail_row;
                    for (size_t xb = uv_row_b; xb + 3u < fill_end; xb += 4u) {
                        memcpy(d_uv + xb, &last_pair, 4u);
                    }
                }
            }
        }
    } else if (fmt == DIJUN_PIXEL_FMT_RGBA_8888 || fmt == DIJUN_PIXEL_FMT_BGRA_8888) {
        uint32_t d_stride = (slot.stride > 0) ? static_cast<uint32_t>(slot.stride) : (dst_w * 4u);
        if (d_stride < dst_w * 4u && static_cast<size_t>(dst_w) * 4u * dst_h <= payload_limit) {
            d_stride = dst_w * 4u;
        }
        const bool is_bgra = (fmt == DIJUN_PIXEL_FMT_BGRA_8888);
        for (uint32_t y = 0; y < copy_h; ++y) {
            const size_t row_off = static_cast<size_t>(y) * d_stride;
            if (row_off + static_cast<size_t>(copy_w) * 4u > payload_limit) {
                break;
            }
            const uint8_t *y_row = p010_src + static_cast<size_t>(y) * s_stride_b;
            const uint8_t *uv_row = src_uv + static_cast<size_t>(y >> 1) * s_stride_b;
            uint8_t *d_row = dst + row_off;
            const uint32_t max_uv_x = (src_w >= 2u) ? ((src_w - 2u) & ~1u) : 0u;
            for (uint32_t x = 0; x < copy_w; ++x) {
                const uint32_t ux = ((x & ~1u) > max_uv_x) ? max_uv_x : (x & ~1u);
                const size_t uv_b = static_cast<size_t>(ux) * 2u;
                const int32_t Y = static_cast<int32_t>(p010_le16_hi8(y_row + static_cast<size_t>(x) * 2u)) - 16;
                const int32_t c0 = static_cast<int32_t>(p010_le16_hi8(uv_row + uv_b)) - 128;
                const int32_t c1 = static_cast<int32_t>(p010_le16_hi8(uv_row + uv_b + 2u)) - 128;
                const int32_t U = src_is_vu ? c1 : c0;
                const int32_t V = src_is_vu ? c0 : c1;
                const int32_t C = (Y < 0) ? 0 : (298 * Y);
                const uint8_t R = clamp_u8((C + 409 * V + 128) >> 8);
                const uint8_t G = clamp_u8((C - 100 * U - 208 * V + 128) >> 8);
                const uint8_t B = clamp_u8((C + 516 * U + 128) >> 8);
                d_row[x * 4u + 0u] = is_bgra ? B : R;
                d_row[x * 4u + 1u] = G;
                d_row[x * 4u + 2u] = is_bgra ? R : B;
                d_row[x * 4u + 3u] = 0xFFu;
            }
        }
    } else {
        /* Consumer negotiated 8-bit NV12 (24) / NV21 (25): cleanly downshift P010 [15:8] */
        uint32_t d_stride = (slot.stride > 0) ? static_cast<uint32_t>(slot.stride) : dst_w;
        if (d_stride < dst_w) {
            d_stride = dst_w;
        }
        const bool swap_uv = ((fmt != DIJUN_PIXEL_FMT_YCBCR_420_SP) != src_is_vu);
        for (uint32_t y = 0; y < copy_h; ++y) {
            const size_t row_off = static_cast<size_t>(y) * d_stride;
            if (row_off + copy_w > payload_limit) {
                break;
            }
            const uint8_t *s_row = p010_src + static_cast<size_t>(y) * s_stride_b;
            uint8_t *d_row = dst + row_off;
            for (uint32_t x = 0; x < copy_w; ++x) {
                d_row[x] = p010_le16_hi8(s_row + static_cast<size_t>(x) * 2u);
            }
            pad_nv12_y_tail(d_row, copy_w, d_stride, payload_limit - row_off);
        }
        const uint32_t plane_h = (slot.height > 0) ? static_cast<uint32_t>(slot.height) : dst_h;
        const size_t dst_uv_base = static_cast<size_t>(d_stride) * static_cast<size_t>(plane_h);
        const uint32_t uv_h = copy_h >> 1;
        const uint32_t uv_w = copy_w & ~1u;
        for (uint32_t y = 0; y < uv_h; ++y) {
            const size_t row_off = dst_uv_base + static_cast<size_t>(y) * d_stride;
            if (row_off + uv_w > payload_limit) {
                break;
            }
            const uint8_t *s_uv = src_uv + static_cast<size_t>(y) * s_stride_b;
            uint8_t *d_uv = dst + row_off;
            if (!swap_uv) {
                for (uint32_t x = 0; x < uv_w; ++x) {
                    d_uv[x] = p010_le16_hi8(s_uv + static_cast<size_t>(x) * 2u);
                }
            } else {
                for (uint32_t x = 0; x + 1u < uv_w; x += 2u) {
                    const size_t sb = static_cast<size_t>(x) * 2u;
                    d_uv[x] = p010_le16_hi8(s_uv + sb + 2u);
                    d_uv[x + 1u] = p010_le16_hi8(s_uv + sb);
                }
            }
            pad_nv12_uv_tail(d_uv, uv_w, d_stride, payload_limit - row_off);
        }
    }
}

int DijunBufferProducerClient::WriteP010FrameToSlot(
    const struct DijunSurfaceBufferSlot &slot,
    const uint8_t *p010_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride_bytes,
    int32_t override_format,
    bool src_is_vu)
{
    if (slot.fd < 0 || !p010_src || src_w < 2u || src_h < 2u ||
        src_w > 0x1FFFFFFFu || src_h > 0x1FFFFFFFu) {
        return -EINVAL;
    }

    struct stat st{};
    size_t file_sz = 0;
    if (fstat(slot.fd, &st) == 0 && st.st_size > 0) {
        file_sz = static_cast<size_t>(st.st_size);
    }
    size_t map_sz = (slot.size > 0) ? static_cast<size_t>(slot.size) : file_sz;
    if (file_sz > 0 && map_sz > file_sz) {
        map_sz = file_sz;
    }
    if (map_sz == 0) {
        return -EINVAL;
    }

    void *mapped = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, slot.fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }

    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ | DIJUN_DMA_BUF_SYNC_WRITE);

    uint8_t *dst = static_cast<uint8_t *>(mapped);
    const size_t payload_limit = HasDmtaTailHeader(dst, map_sz) ? (map_sz - 4096u) : map_sz;
    WriteP010PixelsToMapped(dst, payload_limit, slot, p010_src, src_w, src_h, src_stride_bytes, override_format, src_is_vu);

    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    munmap(mapped, map_sz);
    return 0;
}

int DijunBufferProducerClient::WriteBlobToSlot(
    const struct DijunSurfaceBufferSlot &slot,
    const uint8_t *data,
    size_t len)
{
    if (slot.fd < 0 || !data || len == 0) {
        return -EINVAL;
    }
    struct stat st{};
    size_t file_sz = 0;
    if (fstat(slot.fd, &st) == 0 && st.st_size > 0) {
        file_sz = static_cast<size_t>(st.st_size);
    }
    size_t map_sz = (slot.size > 0) ? static_cast<size_t>(slot.size) : file_sz;
    if (file_sz > 0 && map_sz > file_sz) {
        map_sz = file_sz;
    }
    if (map_sz < len) {
        return -ENOSPC;
    }

    void *mapped = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, slot.fd, 0);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ | DIJUN_DMA_BUF_SYNC_WRITE);
    const size_t payload_limit = HasDmtaTailHeader(static_cast<const uint8_t *>(mapped), map_sz) ? (map_sz - 4096u) : map_sz;
    if (payload_limit < len) {
        dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        munmap(mapped, map_sz);
        return -ENOSPC;
    }
    memcpy(mapped, data, len);
    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    munmap(mapped, map_sz);
    return 0;
}

static bool WriteDmtaColorSpaceToPage(
    DmtaPage *page,
    int32_t slot_format,
    int32_t color_gamut,
    int32_t dataspace_hint)
{
    if (!page ||
        __atomic_load_n(&page->magic, __ATOMIC_ACQUIRE) != kDmtaMagic ||
        __atomic_load_n(&page->version, __ATOMIC_RELAXED) != kDmtaVersion) {
        return false;
    }

    /* Map OHOS GraphicColorGamut / dataspace -> CM_ColorSpaceInfo + CM_ColorSpaceType + HDR Vivid DMTA v4 */
    struct {
        int32_t primaries;
        int32_t transfunc;
        int32_t matrix;
        int32_t range;
    } cs_info = {1, 2, 3, 1}; /* CM_SRGB_FULL */
    uint32_t cs_type = 0x00230201u; /* 2294273 */
    uint32_t hdr_meta_type = 0u;    /* CM_HDR_METADATA_NONE */
    const int32_t norm_slot_fmt = NormalizeRequestPixelFormat(slot_format);
    const bool is_p010_slot =
        (norm_slot_fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || norm_slot_fmt == DIJUN_PIXEL_FMT_YCRCB_P010);

    if (dataspace_hint == 0x00440404) {
        /* .115 CM_ColorSpaceInfo: COLORPRIMARIES_BT2020(4), TRANSFUNC_PQ(4), MATRIX_BT2020(4), RANGE_LIMITED(2) */
        cs_info = {4, 4, 4, 2};
        cs_type = 0x00440404u;  /* 4457476 = CM_BT2020_PQ_LIMIT */
        hdr_meta_type = 2u;     /* CM_VIDEO_HDR_VIVID */
    } else if (dataspace_hint == 0x00240404) {
        cs_info = {4, 4, 4, 1};
        cs_type = 0x00240404u;  /* 2360324 = CM_BT2020_PQ_FULL */
        hdr_meta_type = 2u;     /* CM_VIDEO_HDR_VIVID */
    } else if (is_p010_slot || dataspace_hint == 0x00440504 || dataspace_hint == 0x00440304 || color_gamut == 10) {
        /* .115 CM_ColorSpaceInfo: COLORPRIMARIES_BT2020(4), TRANSFUNC_HLG(5), MATRIX_BT2020(4), RANGE_LIMITED(2) */
        cs_info = {4, 5, 4, 2};
        cs_type = 0x00440504u;  /* 4457732 = CM_BT2020_HLG_LIMIT */
        hdr_meta_type = 2u;     /* CM_VIDEO_HDR_VIVID */
    } else if (dataspace_hint == 0x00430206) {
        /* .115 libcamera_framework.z.so@0xdbeb4 [17]: COLORPRIMARIES_P3_D65 == 6 -> 0x00430206 (4391430) */
        cs_info = {6, 2, 3, 2}; /* CM_P3_LIMIT */
        cs_type = 0x00430206u;  /* 4391430 */
    } else if (dataspace_hint == 0x00230206 || color_gamut == 7 || color_gamut == 8) {
        /* .115 libcamera_framework.z.so@0xdbeb4 [12]: COLORPRIMARIES_P3_D65 == 6 -> 0x00230206 (2294278)
         * Fixes W49G-T3 P0 QuickThumbnail reject (primaries=3 produced invalid 0x00230203 = 2294275) */
        cs_info = {6, 2, 3, 1}; /* CM_P3_FULL */
        cs_type = 0x00230206u;  /* 2294278 */
    } else if (dataspace_hint == 0x00430201) {
        cs_info = {1, 2, 3, 2}; /* CM_SRGB_LIMIT */
        cs_type = 0x00430201u;  /* 4391425 */
    } else if (dataspace_hint == 0x00410101 ||
               (color_gamut == 6 && dataspace_hint != 0x00210101 &&
                (norm_slot_fmt == DIJUN_PIXEL_FMT_YCBCR_420_SP || norm_slot_fmt == DIJUN_PIXEL_FMT_YCRCB_420_SP))) {
        cs_info = {1, 1, 1, 2}; /* CM_BT709_LIMIT */
        cs_type = 0x00410101u;  /* 4260097 */
    } else if (dataspace_hint == 0x00210101 || color_gamut == 6) {
        cs_info = {1, 1, 1, 1}; /* CM_BT709_FULL */
        cs_type = 0x00210101u;  /* 2162945 */
    }

    bool locked = false;
    for (int sp = 0; sp < 256; ++sp) {
        uint32_t expected = 0u;
        if (__atomic_compare_exchange_n(&page->writeLock, &expected, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            locked = true;
            break;
        }
    }

    (void)UpsertDmtaKey(page, 1u /* ATTRKEY_COLORSPACE_INFO */, &cs_info, sizeof(cs_info));
    (void)UpsertDmtaKey(page, 2u /* ATTRKEY_COLORSPACE_TYPE */, &cs_type, sizeof(cs_type));
    (void)UpsertDmtaKey(page, 3u /* ATTRKEY_HDR_METADATA_TYPE */, &hdr_meta_type, sizeof(hdr_meta_type));
    if (hdr_meta_type == 2u) {
        /* ITU-T T.35 CUVA 005.1 HDR Vivid dynamic metadata payload (country=0x26 CN, provider=0x0004 CUVA) */
        static const uint8_t kCuvaHdrVividMeta[20] = {
            0x26u, 0x00u, 0x04u, 0x00u, 0x05u, 0x01u, 0x00u, 0x80u,
            0x20u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x01u, 0x90u,
            0x00u, 0x40u, 0x00u, 0x00u,
        };
        (void)UpsertDmtaKey(page, 5u /* ATTRKEY_HDR_DYNAMIC_METADATA */, kCuvaHdrVividMeta, sizeof(kCuvaHdrVividMeta));
    }

    if (locked) {
        __atomic_store_n(&page->writeLock, 0u, __ATOMIC_RELEASE);
    }
    return true;
}

int DijunBufferProducerClient::WriteColorSpaceMetaToSlot(
    const struct DijunSurfaceBufferSlot &slot,
    int32_t color_gamut,
    int32_t dataspace_hint)
{
    if (slot.fd < 0) {
        return -EINVAL;
    }
    struct stat st{};
    size_t file_sz = 0;
    if (fstat(slot.fd, &st) == 0 && st.st_size > 0) {
        file_sz = static_cast<size_t>(st.st_size);
    }
    size_t tot = (file_sz >= 8192u && (file_sz & 4095u) == 0u)
                     ? file_sz
                     : ((slot.size >= 8192 && (slot.size & 4095) == 0) ? static_cast<size_t>(slot.size) : 0u);
    if (tot == 0u) {
        return 0; /* Slot without aligned tail MetadataPage */
    }

    const off_t tail_off = static_cast<off_t>(tot - 4096u);
    void *mapped = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, slot.fd, tail_off);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ | DIJUN_DMA_BUF_SYNC_WRITE);

    auto *page = static_cast<DmtaPage *>(mapped);
    if (!WriteDmtaColorSpaceToPage(page, slot.format, color_gamut, dataspace_hint)) {
        dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        munmap(mapped, 4096u);
        return 0;
    }

    dma_sync(slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    munmap(mapped, 4096u);
    return 0;
}

int DijunBufferProducerClient::WriteCachedNv12FrameAndMeta(
    uint32_t seq,
    const uint8_t *nv12_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride,
    int32_t override_format,
    int32_t color_gamut,
    int32_t dataspace_hint)
{
    if (!nv12_src || src_w < 2u || src_h < 2u) {
        return -EINVAL;
    }
    pthread_mutex_lock(&lock_);
    CachedSlotEntry *ent = nullptr;
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].slot.in_use && slots_[i].slot.sequence == seq) {
            ent = &slots_[i];
            break;
        }
    }
    if (!ent || ent->slot.fd < 0) {
        pthread_mutex_unlock(&lock_);
        return -EAGAIN;
    }
    int mrc = EnsureSlotMappedLocked(*ent);
    if (mrc != 0) {
        pthread_mutex_unlock(&lock_);
        return mrc;
    }
    uint8_t *dst = static_cast<uint8_t *>(ent->mapped_ptr);
    size_t payload_limit = ent->has_dmta ? (ent->mapped_size - 4096u) : ent->mapped_size;
    if (ent->slot.size > 0 && static_cast<size_t>(ent->slot.size) < payload_limit) {
        payload_limit = static_cast<size_t>(ent->slot.size);
    }
    dma_sync(ent->slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ | DIJUN_DMA_BUF_SYNC_WRITE);
    WriteNv12PixelsToMapped(dst, payload_limit, ent->slot, nv12_src, src_w, src_h, src_stride, override_format);
    if (ent->has_dmta && ent->mapped_size >= 8192u) {
        auto *page = reinterpret_cast<DmtaPage *>(dst + (ent->mapped_size - 4096u));
        (void)WriteDmtaColorSpaceToPage(page, ent->slot.format, color_gamut, dataspace_hint);
    }
    dma_sync(ent->slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    pthread_mutex_unlock(&lock_);
    return 0;
}

int DijunBufferProducerClient::WriteCachedP010FrameAndMeta(
    uint32_t seq,
    const uint8_t *p010_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride_bytes,
    int32_t override_format,
    bool src_is_vu,
    int32_t color_gamut,
    int32_t dataspace_hint)
{
    if (!p010_src || src_w < 2u || src_h < 2u || src_w > 0x1FFFFFFFu || src_h > 0x1FFFFFFFu) {
        return -EINVAL;
    }
    pthread_mutex_lock(&lock_);
    CachedSlotEntry *ent = nullptr;
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].slot.in_use && slots_[i].slot.sequence == seq) {
            ent = &slots_[i];
            break;
        }
    }
    if (!ent || ent->slot.fd < 0) {
        pthread_mutex_unlock(&lock_);
        return -EAGAIN;
    }
    int mrc = EnsureSlotMappedLocked(*ent);
    if (mrc != 0) {
        pthread_mutex_unlock(&lock_);
        return mrc;
    }
    uint8_t *dst = static_cast<uint8_t *>(ent->mapped_ptr);
    size_t payload_limit = ent->has_dmta ? (ent->mapped_size - 4096u) : ent->mapped_size;
    if (ent->slot.size > 0 && static_cast<size_t>(ent->slot.size) < payload_limit) {
        payload_limit = static_cast<size_t>(ent->slot.size);
    }
    dma_sync(ent->slot.fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ | DIJUN_DMA_BUF_SYNC_WRITE);
    WriteP010PixelsToMapped(
        dst, payload_limit, ent->slot, p010_src, src_w, src_h, src_stride_bytes, override_format, src_is_vu);
    if (ent->has_dmta && ent->mapped_size >= 8192u) {
        auto *page = reinterpret_cast<DmtaPage *>(dst + (ent->mapped_size - 4096u));
        (void)WriteDmtaColorSpaceToPage(page, ent->slot.format, color_gamut, dataspace_hint);
    }
    dma_sync(ent->slot.fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    pthread_mutex_unlock(&lock_);
    return 0;
}

int32_t DijunBufferProducerClient::SubmitNv12Frame(
    const struct DijunSurfaceRequestCfg &cfg,
    const uint8_t *nv12_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride,
    int64_t timestamp_ns,
    int32_t *out_flush_format,
    const struct DijunPhotoExtraMeta *photo_meta)
{
    /* b000044 B44-2 (P1-3): 1D BLOB (eff_fmt=38) surfaces MUST go through SubmitBlobBytes()
     * (height=1, align=4096); 2D RequestBuffer with PIXEL_FMT_BLOB causes IAllocator -5. */
    if (cfg.format == DIJUN_PIXEL_FMT_BLOB) {
        return -EINVAL;
    }
    struct DijunSurfaceBufferSlot slot{};
    slot.fd = -1;
    int32_t rc = RequestBuffer(cfg, &slot);
    if (rc != 0) {
        /* 断线或触发 -EAGAIN 槽位缓存重建时重新 Connect 并重试一次 */
        pthread_mutex_lock(&lock_);
        const bool is_conn = connected_;
        pthread_mutex_unlock(&lock_);
        if (!is_conn || rc == -EAGAIN) {
            (void)Connect();
            rc = RequestBuffer(cfg, &slot);
        }
        if (rc != 0) {
            return rc;
        }
    }

    const int32_t eff_fmt = NormalizeRequestPixelFormat((slot.format > 0) ? slot.format : cfg.format);
    if (out_flush_format) {
        *out_flush_format = eff_fmt;
    }

    const int32_t cs_hint = (photo_meta && photo_meta->color_space_dataspace != 0) ? photo_meta->color_space_dataspace : 0;
    int wrc = WriteCachedNv12FrameAndMeta(
        slot.sequence, nv12_src, src_w, src_h, src_stride, cfg.format, cfg.color_gamut, cs_hint);
    if (wrc != 0) {
        (void)CancelBuffer(slot.sequence);
        return wrc;
    }

    const int32_t dw = (slot.width > 0) ? slot.width : static_cast<int32_t>(src_w);
    const int32_t dh = (slot.height > 0) ? slot.height : static_cast<int32_t>(src_h);
    DijunPhotoExtraMeta eff_meta{};
    const DijunPhotoExtraMeta *flush_meta = nullptr;
    if (photo_meta && photo_meta->valid) {
        eff_meta = *photo_meta;
        const bool is_p010 = (eff_fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || eff_fmt == DIJUN_PIXEL_FMT_YCRCB_P010);
        const int32_t min_byte_stride = is_p010 ? (dw * 2) : dw;
        const int32_t actual_stride =
            (slot.stride >= min_byte_stride)
                ? slot.stride
                : ((eff_meta.data_stride > 0) ? eff_meta.data_stride : min_byte_stride);
        eff_meta.data_stride = actual_stride;
        if (eff_meta.data_width <= 0) {
            eff_meta.data_width = dw;
        }
        if (eff_meta.data_height <= 0) {
            eff_meta.data_height = dh;
        }
        const int64_t padded_yuv_bytes =
            (static_cast<int64_t>(actual_stride) * static_cast<int64_t>(dh) * 3LL) / 2LL;
        if (eff_meta.data_size <= 0 ||
            (actual_stride > dw && padded_yuv_bytes > 0 &&
             (slot.size <= 0 || static_cast<int64_t>(slot.size) >= padded_yuv_bytes))) {
            eff_meta.data_size = static_cast<int32_t>(padded_yuv_bytes);
        }
        flush_meta = &eff_meta;
    }
    const int32_t frc = FlushBuffer(slot.sequence, timestamp_ns, dw, dh, 0, flush_meta);
    if (frc != 0) {
        (void)CancelBuffer(slot.sequence);
    }
    return frc;
}

int32_t DijunBufferProducerClient::SubmitP010Frame(
    const struct DijunSurfaceRequestCfg &cfg,
    const uint8_t *p010_src,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t src_stride_bytes,
    int64_t timestamp_ns,
    int32_t *out_flush_format,
    bool src_is_vu,
    const struct DijunPhotoExtraMeta *photo_meta)
{
    struct DijunSurfaceRequestCfg req_cfg = cfg;
    req_cfg.format = NormalizeRequestPixelFormat(cfg.format);
    if (req_cfg.format <= 0) {
        req_cfg.format = DIJUN_PIXEL_FMT_YCBCR_P010;
    }
    if (req_cfg.stride_alignment <= 0) {
        req_cfg.stride_alignment = 128;
    }

    struct DijunSurfaceBufferSlot slot{};
    slot.fd = -1;
    int32_t rc = RequestBuffer(req_cfg, &slot);
    if (rc != 0) {
        pthread_mutex_lock(&lock_);
        const bool is_conn = connected_;
        pthread_mutex_unlock(&lock_);
        if (!is_conn || rc == -EAGAIN) {
            (void)Connect();
            rc = RequestBuffer(req_cfg, &slot);
        }
        if (rc != 0) {
            return rc;
        }
    }

    const int32_t eff_fmt = NormalizeRequestPixelFormat((slot.format > 0) ? slot.format : req_cfg.format);
    if (out_flush_format) {
        *out_flush_format = eff_fmt;
    }

    const bool eff_is_p010 = (eff_fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || eff_fmt == DIJUN_PIXEL_FMT_YCRCB_P010);
    const int32_t cs_hint =
        (photo_meta && photo_meta->color_space_dataspace != 0)
            ? photo_meta->color_space_dataspace
            : ((eff_is_p010 || req_cfg.color_gamut == 10) ? 0x00440504 : 0); /* CM_BT2020_HLG_LIMIT */
    const int32_t eff_gamut = req_cfg.color_gamut ? req_cfg.color_gamut : (eff_is_p010 ? 10 : 4);
    int wrc = WriteCachedP010FrameAndMeta(
        slot.sequence, p010_src, src_w, src_h, src_stride_bytes, req_cfg.format, src_is_vu, eff_gamut, cs_hint);
    if (wrc != 0) {
        (void)CancelBuffer(slot.sequence);
        return wrc;
    }

    const int32_t dw = (slot.width > 0) ? slot.width : static_cast<int32_t>(src_w);
    const int32_t dh = (slot.height > 0) ? slot.height : static_cast<int32_t>(src_h);
    DijunPhotoExtraMeta eff_meta{};
    const DijunPhotoExtraMeta *flush_meta = nullptr;
    if (photo_meta && photo_meta->valid) {
        eff_meta = *photo_meta;
        const bool is_p010 = (eff_fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || eff_fmt == DIJUN_PIXEL_FMT_YCRCB_P010);
        const int32_t min_byte_stride = is_p010 ? (dw * 2) : dw;
        const int32_t actual_stride =
            (slot.stride >= min_byte_stride)
                ? slot.stride
                : ((eff_meta.data_stride > 0) ? eff_meta.data_stride : min_byte_stride);
        eff_meta.data_stride = actual_stride;
        if (eff_meta.data_width <= 0) eff_meta.data_width = dw;
        if (eff_meta.data_height <= 0) eff_meta.data_height = dh;
        const int64_t padded_bytes =
            (static_cast<int64_t>(actual_stride) * static_cast<int64_t>(dh) * 3LL) / 2LL;
        if (eff_meta.data_size <= 0 && padded_bytes > 0) {
            eff_meta.data_size = static_cast<int32_t>(padded_bytes);
        }
        flush_meta = &eff_meta;
    }
    const int32_t frc = FlushBuffer(slot.sequence, timestamp_ns, dw, dh, 0, flush_meta);
    if (frc != 0) {
        (void)CancelBuffer(slot.sequence);
    }
    return frc;
}

int32_t DijunComputeBlobCapacityBytes(
    size_t blob_len,
    uint32_t img_w,
    uint32_t img_h,
    size_t min_cap_hint)
{
    constexpr uint64_t kMaxBlobCap = 64ULL * 1024ULL * 1024ULL;
    constexpr uint64_t kBucketAlign = 256ULL * 1024ULL;
    constexpr uint64_t kFallbackAlign = 65536ULL;

    uint64_t need = static_cast<uint64_t>(blob_len) + 16384ULL;
    if (min_cap_hint > need) {
        need = static_cast<uint64_t>(min_cap_hint);
    }
    uint64_t aligned_need = (need + kFallbackAlign - 1ULL) & ~(kFallbackAlign - 1ULL);
    if (aligned_need < 65536ULL) {
        aligned_need = 65536ULL;
    }

    uint64_t px_budget = 0ULL;
    if (img_w > 0u && img_h > 0u) {
        px_budget = (static_cast<uint64_t>(img_w) * static_cast<uint64_t>(img_h) * 3ULL) / 2ULL;
        if (px_budget > 32ULL * 1024ULL * 1024ULL) {
            px_budget = 32ULL * 1024ULL * 1024ULL;
        }
        px_budget = (px_budget + kBucketAlign - 1ULL) & ~(kBucketAlign - 1ULL);
        if (px_budget < kBucketAlign) {
            px_budget = kBucketAlign;
        }
    }

    uint64_t cap = (px_budget > aligned_need) ? px_budget : aligned_need;
    if (cap > kMaxBlobCap) {
        cap = kMaxBlobCap;
    }
    return static_cast<int32_t>(cap);
}

int32_t DijunBufferProducerClient::SubmitBlobBytes(
    const struct DijunSurfaceRequestCfg &cfg,
    const uint8_t *blob_src,
    size_t blob_len,
    int64_t timestamp_ns,
    const struct DijunPhotoExtraMeta *photo_meta)
{
    if (!blob_src || blob_len == 0u) {
        return -EINVAL;
    }

    const int32_t img_w =
        (photo_meta && photo_meta->valid && photo_meta->data_width > 0)
            ? photo_meta->data_width
            : ((cfg.height > 1 && cfg.width > 0) ? cfg.width : 0);
    const int32_t img_h =
        (photo_meta && photo_meta->valid && photo_meta->data_height > 0)
            ? photo_meta->data_height
            : ((cfg.height > 1) ? cfg.height : 0);

    struct DijunSurfaceRequestCfg req_cfg = cfg;
    if (req_cfg.format <= 0) {
        req_cfg.format = DIJUN_PIXEL_FMT_BLOB;
    }
    if (req_cfg.format == DIJUN_PIXEL_FMT_BLOB) {
        const size_t caller_hint =
            (cfg.height == 1 && cfg.width > 0) ? static_cast<size_t>(cfg.width) : 0u;
        req_cfg.width = DijunComputeBlobCapacityBytes(
            blob_len,
            static_cast<uint32_t>(img_w > 0 ? img_w : 0),
            static_cast<uint32_t>(img_h > 0 ? img_h : 0),
            caller_hint);
        req_cfg.height = 1;
        req_cfg.stride_alignment = 4096;
        /* Strip HW_ONLY_MASK (0x700 = HW_RENDER|HW_TEXTURE|HW_COMPOSER) required by Buffer VDI Layout() */
        req_cfg.usage = (cfg.usage == 0ULL) ? 0xbULL : (cfg.usage & ~0x700ULL);
    }

    struct DijunSurfaceBufferSlot slot{};
    slot.fd = -1;
    int32_t rc = RequestBuffer(req_cfg, &slot);
    if (rc != 0) {
        pthread_mutex_lock(&lock_);
        const bool is_conn = connected_;
        pthread_mutex_unlock(&lock_);
        if (!is_conn || rc == -EAGAIN) {
            (void)Connect();
            rc = RequestBuffer(req_cfg, &slot);
        }
        if (rc != 0) {
            return rc;
        }
    }

    int wrc = WriteBlobToSlot(slot, blob_src, blob_len);
    if (wrc != 0) {
        (void)CancelBuffer(slot.sequence);
        return wrc;
    }
    const int32_t cs_hint = (photo_meta && photo_meta->valid) ? photo_meta->color_space_dataspace : 0;
    (void)WriteColorSpaceMetaToSlot(slot, req_cfg.color_gamut, cs_hint);

    DijunPhotoExtraMeta eff_meta{};
    const DijunPhotoExtraMeta *flush_meta = nullptr;
    if (photo_meta && photo_meta->valid) {
        eff_meta = *photo_meta;
        if (eff_meta.data_size <= 0) {
            eff_meta.data_size = static_cast<int32_t>(blob_len);
        }
        if (eff_meta.data_width <= 0 && img_w > 0) {
            eff_meta.data_width = img_w;
        }
        if (eff_meta.data_height <= 0 && img_h > 0) {
            eff_meta.data_height = img_h;
        }
        if (eff_meta.data_stride <= 0 && eff_meta.data_width > 0) {
            eff_meta.data_stride = (eff_meta.data_width + 15) & ~15;
        }
        if (req_cfg.format == DIJUN_PIXEL_FMT_BLOB && eff_meta.deferred_image_format == 0) {
            eff_meta.deferred_image_format = 1; /* PhotoFormat::JPG */
        }
        flush_meta = &eff_meta;
    }

    const int32_t dw = (slot.width > 0) ? slot.width : req_cfg.width;
    const int32_t dh = (slot.height > 0) ? slot.height : req_cfg.height;
    const int32_t frc = FlushBuffer(slot.sequence, timestamp_ns, dw, dh, static_cast<int32_t>(blob_len), flush_meta);
    if (frc != 0) {
        (void)CancelBuffer(slot.sequence);
    }
    return frc;
}

} // namespace Camera
} // namespace OHOS
