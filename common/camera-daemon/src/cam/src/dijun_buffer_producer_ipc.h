/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_BUFFER_PRODUCER_IPC_H
#define DIJUN_BUFFER_PRODUCER_IPC_H

/* ============================================================================
 * OHOS `.115` `surf.IBufferProducer` IPC 客户端与 Surface 送显管线
 *
 * 二进制线协议已在 `.115` `libsurface.z.so` & `libbuffer_handle.z.so` 实证：
 *   - BufferProducerSequenceable +0x10 -> BufferClientProducer*
 *   - BufferClientProducer +0x08       -> OHOS::PeerHolder (+0x08 remoteObject_)
 *   - InterfaceToken: u"surf.IBufferProducer"
 *   - Connect (code=42), RequestBuffer (code=0), CancelBuffer (code=1), FlushBuffer (code=2)
 *   - 严格解析 `hasBuffer == true` 后紧跟的 8B `uint64_t usage` 与 `deletingBuffers`
 *   - 支持 NV12(24) / NV21(25) / RGBA8888(12) / BGRA8888(20) / BLOB-JPEG(35)
 *
 * 严禁使用 `abort`/`assert`/`exit`；严禁 FD 泄漏。
 * ============================================================================ */

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace OHOS {
namespace HDI {
class HdiBase;
}
} // namespace OHOS

namespace OHOS {
namespace Camera {

/* OHOS GraphicPixelFormat / BufferHandle.format 常用值 (`.115` display_type.h) */
enum DijunPixelFormat : int32_t {
    DIJUN_PIXEL_FMT_RGBA_8888     = 12,
    DIJUN_PIXEL_FMT_BGRA_8888     = 20,
    DIJUN_PIXEL_FMT_YUV_422_SP    = 21,
    DIJUN_PIXEL_FMT_YCBCR_420_SP  = 24, /* NV12 */
    DIJUN_PIXEL_FMT_YCRCB_420_SP  = 25, /* NV21 (HCamera/Surface 默认 YUV) */
    DIJUN_PIXEL_FMT_YCBCR_420_P   = 28, /* I420 (.115 display_type.h) */
    DIJUN_PIXEL_FMT_YCRCB_420_P   = 29, /* YV12 (.115 display_type.h) */
    DIJUN_PIXEL_FMT_YCBCR_P010    = 35, /* GRAPHIC_PIXEL_FMT_YCBCR_P010 (FW 2001) */
    DIJUN_PIXEL_FMT_YCRCB_P010    = 36, /* GRAPHIC_PIXEL_FMT_YCRCB_P010 (FW 2002) */
    DIJUN_PIXEL_FMT_BLOB          = 38, /* GRAPHIC_PIXEL_FMT_BLOB (.115 HStreamCapture -> 0x26) */
};

/* Surface 送显事务码 (`libsurface.z.so`) */
enum DijunBufferProducerIpcCode : uint32_t {
    DIJUN_BP_REQUEST_BUFFER = 0u,
    DIJUN_BP_CANCEL_BUFFER  = 1u,
    DIJUN_BP_FLUSH_BUFFER   = 2u,
    DIJUN_BP_CLEAN_CACHE    = 9u,
    DIJUN_BP_DISCONNECT     = 16u,
    DIJUN_BP_CONNECT        = 42u,
};

struct DijunSurfaceBufferSlot {
    bool     in_use;
    uint32_t sequence;
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    uint64_t phy_addr;
    std::vector<int32_t> extra_fds;
    std::vector<int32_t> extra_ints;
};

struct DijunSurfaceRequestCfg {
    int32_t  width;
    int32_t  height;
    int32_t  stride_alignment;
    int32_t  format;
    uint64_t usage;
    int32_t  timeout_ms;
    int32_t  color_gamut;
    int32_t  transform;
};

/* 拍照流 Consumer (PhotoAssetBufferConsumer) 依赖的 BufferExtraData 元数据
   末尾带默认值字段保持既有 7 字段聚合初始化兼容。 */
struct DijunPhotoExtraMeta {
    bool    valid;
    int32_t capture_id;
    int32_t data_size;
    int32_t data_width;
    int32_t data_height;
    int32_t data_stride;
    int32_t is_degraded;
    int64_t image_id = 0;
    int32_t deferred_processing_type = 0;
    int32_t deferred_image_format = 0;
    int32_t image_count = 1;
    int32_t color_space_dataspace = 2294273; /* CM_SRGB_FULL {1,2,3,1} */
    int32_t data_rotation = 0;               /* Clockwise degrees (0/90/180/270) */
};

/* 分配严格递增、非零且跨进程重启不碰撞的 MediaLibrary photoId/imageId (int64) */
int64_t DijunAllocateUniquePhotoImageId(int32_t capture_id);

/* 计算 DIJUN_PIXEL_FMT_BLOB (38) 的 1D 字节槽位容量 (width=cap_bytes, height=1)，
   兼顾同一分辨率连拍 BufferQueue 槽位复用与突发大 JPEG 容纳（最高 64MB）。 */
int32_t DijunComputeBlobCapacityBytes(
    size_t blob_len,
    uint32_t img_w = 0u,
    uint32_t img_h = 0u,
    size_t min_cap_hint = 0u);

/* 抽象 IPC 字节流接口：OHOS 目标走 `.115` libipc_single.z.so MessageParcel，
   宿主单测可注入内存 Mock 实现全二进制往返测试。 */
struct DijunParcelOps {
    void *ctx;
    int32_t (*send_request)(
        void *ctx,
        void *remote_token,
        uint32_t code,
        const void *req_parcel,
        void *reply_parcel,
        bool async_flag,
        int32_t wait_time);
    void *(*parcel_new)(void *ctx);
    void (*parcel_del)(void *ctx, void *p);
    bool (*write_token)(void *p, const char16_t *tok, size_t len);
    bool (*write_i32)(void *p, int32_t v);
    bool (*write_u32)(void *p, uint32_t v);
    bool (*write_i64)(void *p, int64_t v);
    bool (*write_u64)(void *p, uint64_t v);
    bool (*write_bool)(void *p, bool v);
    bool (*write_str)(void *p, const char *s);
    bool (*write_fd)(void *p, int fd);
    bool (*read_i32)(void *p, int32_t *out);
    bool (*read_u32)(void *p, uint32_t *out);
    bool (*read_i64)(void *p, int64_t *out);
    bool (*read_u64)(void *p, uint64_t *out);
    bool (*read_dbl)(void *p, double *out);
    bool (*read_bool)(void *p, bool *out);
    bool (*read_str)(void *p, std::string *out);
    int (*read_fd)(void *p);
    bool (*read_u32_vec)(void *p, std::vector<uint32_t> *out);
};

class DijunBufferProducerClient {
public:
    static constexpr size_t kMaxCachedSlots = 64u;

    DijunBufferProducerClient();
    ~DijunBufferProducerClient();

    DijunBufferProducerClient(const DijunBufferProducerClient &) = delete;
    DijunBufferProducerClient &operator=(const DijunBufferProducerClient &) = delete;

    /* 从 `.115` `BufferProducerSequenceable` (`HdiBase*`) 解包并持有 `IRemoteObject` 强引用 */
    bool AttachFromSequenceable(OHOS::HDI::HdiBase *seq_obj);

    /* 宿主/自测注入自定义 Remote 与 Parcel 后端 */
    void AttachCustomTransport(void *remote_token, const struct DijunParcelOps *ops);

    bool IsAttached() const;
    void MarkClosing() { __atomic_store_n(&closing_, 1u, __ATOMIC_RELEASE); }
    void ClearClosing() { __atomic_store_n(&closing_, 0u, __ATOMIC_RELEASE); }
    bool IsClosing() const { return __atomic_load_n(&closing_, __ATOMIC_ACQUIRE) != 0u; }
    void Reset(bool async_disconnect = false);

    /* 调 Connect (code=42)，幂等可重入 */
    int32_t Connect();

    /* 调 RequestBuffer (code=0)：按需解包新 BufferHandle，清理 deletingBuffers 与 SyncFence。
       注意：slot_out 内的 fd 所有权仍归本客户端槽位缓存统一管理，调用方只读使用不得私自 close。 */
    int32_t RequestBuffer(const struct DijunSurfaceRequestCfg &cfg, struct DijunSurfaceBufferSlot *slot_out);

    /* 调 FlushBuffer (code=2)：当 photo_meta->valid 时写入 PhotoAssetBufferConsumer 所需 7 项 int32，
       否则 jpeg_data_size > 0 时写 int32 "dataSize" */
    int32_t FlushBuffer(
        uint32_t sequence,
        int64_t timestamp_ns,
        int32_t damage_w,
        int32_t damage_h,
        int32_t jpeg_data_size,
        const struct DijunPhotoExtraMeta *photo_meta = nullptr);

    /* 调 CancelBuffer (code=1)：异常路径归还 buffer，防止队列饿死 */
    int32_t CancelBuffer(uint32_t sequence);

    /* 调 CleanCache (code=9)：清理队列残留缓冲 */
    int32_t CleanCache(bool release_buffer = false);

    /* 调 Disconnect (code=16)：断连前释放占用的 Requested/Acquired 槽位 */
    int32_t Disconnect();

    /* 将紧凑 NV12 像素安全转换并写入 slot->fd (支持 NV12/NV21/RGBA8888/BGRA8888) */
    static int WriteNv12FrameToSlot(
        const struct DijunSurfaceBufferSlot &slot,
        const uint8_t *nv12_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride,
        int32_t override_format);

    /* 将 10-bit P010 (小端 uint16, MSB 有效位 [15:6]) 降位为 8-bit NV12 (支持等比居中裁剪与非对齐 stride) */
    static bool ConvertP010ToNv12(
        const uint8_t *p010_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride_bytes,
        uint8_t *nv12_dst,
        uint32_t dst_w,
        uint32_t dst_h,
        uint32_t dst_stride_bytes,
        bool src_is_vu = false,
        size_t src_buf_bytes = 0u,
        size_t dst_buf_bytes = 0u);

    /* 将 10-bit P010 像素 (小端 uint16, 有效位 [15:6]) 原生写入 slot->fd (保留 10-bit 精度) */
    static int WriteP010FrameToSlot(
        const struct DijunSurfaceBufferSlot &slot,
        const uint8_t *p010_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride_bytes,
        int32_t override_format,
        bool src_is_vu = false);

    /* 将完整 JPEG 字节流安全写入 slot->fd (BLOB 拍照流) */
    static int WriteBlobToSlot(
        const struct DijunSurfaceBufferSlot &slot,
        const uint8_t *data,
        size_t len);

    /* 向 slot->fd 尾部 4096B MetadataPage ('DMTA') 写入 ColorSpace (key=1 & key=2) */
    static int WriteColorSpaceMetaToSlot(
        const struct DijunSurfaceBufferSlot &slot,
        int32_t color_gamut,
        int32_t dataspace_hint = 0);

    /* 组合便捷流程：EnsureConnect -> RequestBuffer -> 写数据 -> FlushBuffer (失败自动 CancelBuffer) */
    int32_t SubmitNv12Frame(
        const struct DijunSurfaceRequestCfg &cfg,
        const uint8_t *nv12_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride,
        int64_t timestamp_ns,
        int32_t *out_flush_format,
        const struct DijunPhotoExtraMeta *photo_meta = nullptr);

    int32_t SubmitP010Frame(
        const struct DijunSurfaceRequestCfg &cfg,
        const uint8_t *p010_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride_bytes,
        int64_t timestamp_ns,
        int32_t *out_flush_format,
        bool src_is_vu = false,
        const struct DijunPhotoExtraMeta *photo_meta = nullptr);

    int32_t SubmitBlobBytes(
        const struct DijunSurfaceRequestCfg &cfg,
        const uint8_t *blob_src,
        size_t blob_len,
        int64_t timestamp_ns,
        const struct DijunPhotoExtraMeta *photo_meta = nullptr);

    size_t CachedSlotCount() const;
    uint64_t CachedMmapHits() const;
    uint64_t CachedMmapMisses() const;

private:
    struct CachedSlotEntry {
        DijunSurfaceBufferSlot slot{};
        void *mapped_ptr = nullptr;
        size_t mapped_size = 0u;
        bool has_dmta = false;
        bool dmta_probed = false;
    };

    static void CloseSlotFds(struct DijunSurfaceBufferSlot &slot);
    static void CloseSlotEntry(CachedSlotEntry &ent);
    int EnsureSlotMappedLocked(CachedSlotEntry &ent);
    int WriteCachedNv12FrameAndMeta(
        uint32_t seq,
        const uint8_t *nv12_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride,
        int32_t override_format,
        int32_t color_gamut,
        int32_t dataspace_hint);
    int WriteCachedP010FrameAndMeta(
        uint32_t seq,
        const uint8_t *p010_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride_bytes,
        int32_t override_format,
        bool src_is_vu,
        int32_t color_gamut,
        int32_t dataspace_hint);
    bool FindCachedSlotLocked(uint32_t seq, struct DijunSurfaceBufferSlot *out) const;
    void UpsertCachedSlotLocked(const struct DijunSurfaceBufferSlot &slot);
    void EraseCachedSlotLocked(uint32_t seq);
    void ClearAllSlotsLocked();
    int32_t EnsureConnectedLocked();
    int32_t CancelBufferLocked(uint32_t sequence);
    int32_t CleanCacheLocked(bool release_buffer);
    int32_t DisconnectLocked(bool async_disconnect = false);

    mutable pthread_mutex_t lock_;
    void *remote_obj_;
    bool owns_ohos_ref_;
    bool connected_;
    bool has_custom_ops_;
    uint8_t closing_;
    uint8_t attached_;
    struct DijunParcelOps ops_;
    std::vector<CachedSlotEntry> slots_;
    uint64_t mmap_hit_count_;
    uint64_t mmap_miss_count_;
};

} // namespace Camera
} // namespace OHOS

#endif /* DIJUN_BUFFER_PRODUCER_IPC_H */
