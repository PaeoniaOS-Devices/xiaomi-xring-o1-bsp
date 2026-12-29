/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_vdsp_pil.h - Pure C11 native musl VDSP F-2 PIL (cmd_type=0x31/0x51)
 * dynamic plugin execution channel for XRING O1 Cadence Xtensa Vision Q8.
 *
 * Verified 1:1 against SPEC-04-NPU-VDSP-XNN.md, vdsp-xrp/src/xring_vdsp_dev.c,
 * and vdsp-xrp/src/xring_vdsp_plugin.c:
 *   - /dev/xvp_queue ioctls: ENQUEUE=0xCDF85801, CANCEL=0xC00C5802,
 *     WAIT=0xCDF85803, MAP=0xC0185804, UNMAP=0xC0185805.
 *   - cmd_type: 0x21 handshake req, 0x22 resp, 0x31 PIL load, 0x41 op exec,
 *     0x51 PIL unload.
 *   - 4-PHDR ET_EXEC EM_XTENSA splitload validation matching sram.bin
 *     validate_dynamic_splitload (0x10195508) with NO p_vaddr==0 bypass.
 *   - 0x31 allocates 2x min_pil_buf_bytes (half_sz = size >> 1), sets
 *     in_data_size = strlen(name) (no NUL), out_data_size = 4.
 *   - 0x41 sets out_data_size = 16; 0x51 sets buffer_num = 0.
 *   - DMA_BUF_SYNC_START|WRITE -> memcpy/memset -> DMA_BUF_SYNC_END|WRITE
 *     with full return-code validation and 256 B zeroed prefetch tail guard.
 *   - SMMU domain boundary: NPU vip_da is NEVER passed to VDSP buffer[];
 *     use_ocm_scratch fails closed with -ENOTSUP until a VDSP-domain OCM
 *     SMMU attachment exists.
 *   - Any 0x51 failure quarantines the slot without unmapping live PIL;
 *     forced close(xvp_fd) atomically retires ALL sibling slots & active_maps.
 */
#ifndef DIJUN_VDSP_PIL_H
#define DIJUN_VDSP_PIL_H

#include "dijun_npu_ocm.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VDSP_DEV_PATH              "/dev/xvp_queue"
#define DIJUN_VDSP_DMA_HEAP_PATH         "/dev/dma_heap/system"
#define DIJUN_VDSP_DEFAULT_PLUGIN_DIR    "/vendor/etc/vdsp/plugins"

#define DIJUN_VDSP_CMD_MAX_NUM           8u
#define DIJUN_VDSP_INLINE_INDATA_SZ      256u
#define DIJUN_VDSP_INLINE_OUTDATA_SZ     16u
#define DIJUN_VDSP_INLINE_BUF_MAX        8u
#define DIJUN_VDSP_MAX_PRIORITY          3u
#define DIJUN_VDSP_MAX_WAIT_TIME_MS      100000u
#define DIJUN_VDSP_DEFAULT_TIMEOUT_MS    5000u
#define DIJUN_VDSP_MAX_PLUGIN_BYTES      (16u * 1024u * 1024u)
#define DIJUN_VDSP_HARD_POOL_MAX         (64u * 1024u * 1024u)
#define DIJUN_VDSP_MAX_DATA_BYTES        (DIJUN_VDSP_HARD_POOL_MAX - 256u)
#define DIJUN_VDSP_PREFETCH_GUARD_BYTES  256u

#define DIJUN_VDSP_CMD_HANDSHAKE_REQ     0x21u
#define DIJUN_VDSP_CMD_HANDSHAKE_RESP    0x22u
#define DIJUN_VDSP_CMD_PIL_REGISTER      0x31u
#define DIJUN_VDSP_CMD_RUN_OPS           0x41u
#define DIJUN_VDSP_CMD_PIL_UNLOAD        0x51u

#define DIJUN_VDSP_OK                    0x100u
#define DIJUN_VDSP_PIL_CUSTOM_ID_BASE    1000u
#define DIJUN_VDSP_EM_XTENSA             94u

#define DIJUN_VDSP_MEM_TYPE_GENERIC      2

#define DIJUN_VDSP_SRAM_BUF_FLAG_INPUT   0u
#define DIJUN_VDSP_SRAM_BUF_FLAG_OUTPUT  1u
#define DIJUN_VDSP_SRAM_BUF_FLAG_INOUT   2u

#define DIJUN_VDSP_DMA_HEAP_IOC_ALLOC    0xC0184800u
#define DIJUN_VDSP_DMA_BUF_IOC_SYNC      0x40086200u
#define DIJUN_VDSP_DMA_BUF_SYNC_READ     (UINT64_C(1) << 0)
#define DIJUN_VDSP_DMA_BUF_SYNC_WRITE    (UINT64_C(2) << 0)
#define DIJUN_VDSP_DMA_BUF_SYNC_START    (UINT64_C(0) << 2)
#define DIJUN_VDSP_DMA_BUF_SYNC_END      (UINT64_C(1) << 2)

#define DIJUN_VDSP_IOC_ENQUEUE           0xCDF85801u
#define DIJUN_VDSP_IOC_CANCEL            0xC00C5802u
#define DIJUN_VDSP_IOC_WAIT              0xCDF85803u
#define DIJUN_VDSP_IOC_MAP               0xC0185804u
#define DIJUN_VDSP_IOC_UNMAP             0xC0185805u

#define DIJUN_VDSP_PIL_MAX_PLUGINS       8u

struct dijun_vdsp_xvp_buffer {
    uint32_t flag;
    uint32_t size;
    uint32_t addr;
};

struct dijun_vdsp_xvp_profiling_data {
    uint32_t total_cycle;
};

struct dijun_vdsp_xvp_common_param {
    uint32_t op_id;
    uint32_t input_num;
    uint32_t output_num;
    uint32_t io_size[DIJUN_VDSP_INLINE_BUF_MAX];
    uint32_t cycle;
};

struct dijun_vdsp_xvp_cmd {
    uint32_t                             in_data_size;
    uint32_t                             out_data_size;
    uint32_t                             buffer_num;
    uint8_t                              in_data[DIJUN_VDSP_INLINE_INDATA_SZ];
    uint8_t                              out_data[DIJUN_VDSP_INLINE_OUTDATA_SZ];
    struct dijun_vdsp_xvp_buffer         buffer[DIJUN_VDSP_INLINE_BUF_MAX];
    uint32_t                             profile_level;
    struct dijun_vdsp_xvp_profiling_data profile_info;
    uint32_t                             status;
    struct dijun_vdsp_xvp_common_param   com_param;
};

struct dijun_vdsp_xvp_cmds {
    uint32_t                  cmd_type;
    uint32_t                  cmd_num;
    struct dijun_vdsp_xvp_cmd dsp_cmds[DIJUN_VDSP_CMD_MAX_NUM];
    uint32_t                  cmd_time[DIJUN_VDSP_CMD_MAX_NUM];
};

struct dijun_vdsp_task_info {
    uint32_t                   msg_id;
    uint32_t                   priority;
    uint32_t                   wait_time_ms;
    uint32_t                   total_cycle;
    struct dijun_vdsp_xvp_cmds cmds;
};

struct dijun_vdsp_task_cancel {
    uint32_t msg_id;
    uint32_t priority;
    uint32_t status;
};

struct dijun_vdsp_memmap_info {
    int32_t  fd;
    int32_t  size;
    int32_t  type;
    uint8_t  flag;
    uint8_t  pad[3];
    int32_t  prot;
    uint32_t da;
};

struct dijun_vdsp_dma_heap_alloc {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_vdsp_xvp_buffer) == 12u, "xvp_buffer == 12B");
_Static_assert(sizeof(struct dijun_vdsp_xvp_cmd) == 440u, "xvp_cmd == 440B");
_Static_assert(sizeof(struct dijun_vdsp_xvp_cmds) == 3560u, "xvp_cmds == 3560B");
_Static_assert(sizeof(struct dijun_vdsp_task_info) == 3576u, "task_info == 3576B");
_Static_assert(sizeof(struct dijun_vdsp_task_cancel) == 12u, "task_cancel == 12B");
_Static_assert(sizeof(struct dijun_vdsp_memmap_info) == 24u, "memmap_info == 24B");
_Static_assert(sizeof(struct dijun_vdsp_dma_heap_alloc) == 24u, "dma_heap_alloc == 24B");
#endif

struct dijun_vdsp_xtlib_info {
    bool     compat_ok;
    uint32_t max_sh_align;
    uint32_t code_memsz;
    uint32_t data_memsz;
    uint32_t worst_code_bytes;
    uint32_t worst_data_bytes;
    uint32_t min_pil_buf_bytes; /* 2 * align_up(max(elf_len, worst_code+worst_data), 128) */
    uint32_t entry_vaddr;
    uint32_t init_vaddr;
    uint32_t fini_vaddr;
    uint32_t rela_count;
};

enum dijun_vdsp_pil_state {
    DIJUN_VDSP_STATE_IDLE        = 0u,
    DIJUN_VDSP_STATE_HANDSHAKED  = 1u,
    DIJUN_VDSP_STATE_LOADED      = 2u,
    DIJUN_VDSP_STATE_RUNNING     = 3u,
    DIJUN_VDSP_STATE_UNLOADING   = 4u,
    DIJUN_VDSP_STATE_QUARANTINED = 5u
};

/* Injectable low-level device ops (NULL -> hardened POSIX backend). */
struct dijun_vdsp_pil_ops {
    void *ctx;
    int (*open_fn)(void *ctx, const char *path, int flags);
    int (*close_fn)(void *ctx, int fd);
    int (*ioctl_fn)(void *ctx, int fd, uint32_t req, void *arg);
    int (*mmap_fn)(void *ctx, int fd, size_t len, void **out_addr);
    int (*munmap_fn)(void *ctx, void *addr, size_t len);
};

struct dijun_vdsp_pil_cfg {
    const char                      *dev_path;         /* NULL -> /dev/xvp_queue */
    const char                      *heap_path;        /* NULL -> /dev/dma_heap/system */
    const char                      *plugin_root_dir;  /* NULL -> /vendor/etc/vdsp/plugins */
    struct dijun_npu_ocm_pool       *ocm_pool;         /* retained for future VDSP-domain OCM */
    const struct dijun_vdsp_pil_ops *ops;              /* NULL -> POSIX */
    uint32_t                         default_timeout_ms; /* 0 -> 5000 ms */
    bool                             require_sha256_allowlist;
};

struct dijun_vdsp_pil_exec_req {
    uint32_t       plugin_handle;
    uint32_t       priority;
    uint32_t       timeout_ms;
    const uint8_t *in_data;
    size_t         in_len;
    uint8_t       *out_data;
    size_t         out_cap;
    const uint8_t *inline_in;
    uint32_t       inline_in_len;
    bool           use_ocm_scratch; /* Fail-Closed -ENOTSUP until VDSP-domain OCM SMMU map exists */
    uint32_t       ocm_bytes;
};

struct dijun_vdsp_pil_exec_resp {
    uint32_t func_id;
    uint32_t msg_id;
    uint32_t cmd_status;
    uint32_t total_cycle;
    uint32_t inline_out_len;
    uint8_t  inline_out[DIJUN_VDSP_INLINE_OUTDATA_SZ];
    size_t   out_bytes;
    uint32_t ocm_idr;
    uint64_t ocm_alloc_gen;
    bool     auto_unloaded;
    bool     quarantined;
};

struct dijun_vdsp_pil_stats {
    enum dijun_vdsp_pil_state state;
    uint32_t                  active_plugins;
    uint32_t                  active_maps;
    uint32_t                  active_ocm_leases;
    uint32_t                  quarantined_slots;
    bool                      xvp_fd_open;
    uint64_t                  handshake_calls;
    uint64_t                  load_calls;
    uint64_t                  exec_calls;
    uint64_t                  unload_calls;
    uint64_t                  auto_unloads_on_err;
    uint64_t                  siblings_retired_on_close;
    uint64_t                  cancel_calls;
    uint64_t                  timeouts;
    uint64_t                  path_rejects;
    uint64_t                  elf_rejects;
    uint64_t                  sha256_rejects;
    uint64_t                  iova_rejects;
};

struct dijun_vdsp_pil_ctx;

/* Validate a 32-bit VDSP SMMU IOVA against null-page, SRAM/COMM/MDR, SROM, and MMIO guards. */
bool dijun_vdsp_pil_iova_safe(uint32_t addr, uint32_t size);

/* Compute 256B-tail-guarded page-aligned DMA-BUF allocation size (overflow-safe). */
int dijun_vdsp_pil_guarded_size(size_t logical_bytes, uint32_t *out_aligned);

/* Strict 4-PHDR ET_EXEC EM_XTENSA sram.bin validate_dynamic_splitload check. */
int dijun_vdsp_pil_check_xtlib(const uint8_t *buf,
                               size_t len,
                               struct dijun_vdsp_xtlib_info *out_info);

/* Wrapper returning 0 iff strict 4-PHDR sram.bin xtlib contract passes. */
int dijun_vdsp_pil_validate_elf32(const uint8_t *buf, size_t len);

/* Create/destroy thread-safe VDSP PIL client context. */
int dijun_vdsp_pil_create(const struct dijun_vdsp_pil_cfg *cfg,
                          struct dijun_vdsp_pil_ctx **out_ctx);
void dijun_vdsp_pil_destroy(struct dijun_vdsp_pil_ctx *ctx);

/* Register an authorized SHA-256 hex digest (64 lowercase hex chars) into allowlist. */
int dijun_vdsp_pil_allow_sha256(struct dijun_vdsp_pil_ctx *ctx,
                                const char *rel_name,
                                const char sha256_hex[65]);

/* cmd_type=0x21 -> 0x22 handshake with /dev/xvp_queue. */
int dijun_vdsp_pil_handshake(struct dijun_vdsp_pil_ctx *ctx,
                             uint32_t priority,
                             uint32_t timeout_ms);

/* Load allowlisted 4-PHDR splitload plugin ELF via cmd_type=0x31. */
int dijun_vdsp_pil_load(struct dijun_vdsp_pil_ctx *ctx,
                        const char *rel_plugin_path,
                        const char *entry_name,
                        uint32_t priority,
                        uint32_t timeout_ms,
                        uint32_t *out_handle,
                        uint32_t *out_func_id);

/* Execute loaded plugin via cmd_type=0x41 (auto-cancels & force-unloads 0x51 on err/timeout). */
int dijun_vdsp_pil_exec(struct dijun_vdsp_pil_ctx *ctx,
                        const struct dijun_vdsp_pil_exec_req *req,
                        struct dijun_vdsp_pil_exec_resp *out_resp);

/* Explicit cmd_type=0x51 unload (buffer_num=0). Returns negative error and
 * quarantines slot (never unmapping live PIL) if firmware returns status != 0. */
int dijun_vdsp_pil_unload(struct dijun_vdsp_pil_ctx *ctx,
                          uint32_t plugin_handle);

/* Release /dev/xvp_queue fd when idle (active_plugins == 0 && active_maps == 0). */
int dijun_vdsp_pil_release_idle(struct dijun_vdsp_pil_ctx *ctx,
                                bool *out_idle_clean);

/* Thread-safe telemetry snapshot. */
int dijun_vdsp_pil_get_stats(struct dijun_vdsp_pil_ctx *ctx,
                             struct dijun_vdsp_pil_stats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VDSP_PIL_H */
