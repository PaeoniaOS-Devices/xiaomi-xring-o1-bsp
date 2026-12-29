/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mali_prfcnt.h -- Zero-Perfetto, zero-proprietary-lib Mali Immortalis-G925
 * (v13, 0x0D080300) KINSTR_PRFCNT 8-counter direct collector.
 *
 * Verified 5th-Gen Mali (TKRX / Immortalis-G925 v13, avalon_r49p1-04eac0) counter
 * block types & offsets (cross-verified against mali_kbase_csf_defs.h and
 * hwcpipe database in stock libgpudataproducer.so sub_79b08):
 *   1. GPU_ACTIVE          : FE          (block 0), index  4 (mask[0] bit  4)
 *   2. CACHE_FLUSH_CYCLES  : FE          (block 0), index 12 (mask[0] bit 12)
 *   3. ITER_FRAG_ACTIVE    : FE          (block 0), index 48 (mask[0] bit 48)
 *   4. ITER_TILER_ACTIVE   : FE          (block 0), index 64 (mask[1] bit  0)
 *   5. OOM_STALL           : TILER       (block 1), index 69 (mask[1] bit  5)
 *   6. L2_EXT_READ_BEATS   : MEMORY      (block 2), index 32 (mask[0] bit 32)
 *   7. L2_EXT_WRITE_BEATS  : MEMORY      (block 2), index 47 (mask[0] bit 47)
 *   8. SHADER_CORE_ACTIVE  : SHADER_CORE (block 3), index 53 (mask[0] bit 53)
 */
#ifndef DIJUN_MALI_PRFCNT_H
#define DIJUN_MALI_PRFCNT_H

#include "dijun_mali_prfcnt_uapi.h"

#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_MALI_DEFAULT_DEV_PATH           "/dev/mali0"
#define DIJUN_MALI_PRFCNT_MAX_ENUM_ITEMS      256U
#define DIJUN_MALI_PRFCNT_MAX_ITEM_SIZE       4096U
#define DIJUN_MALI_PRFCNT_MAX_MMAP_BYTES      (64U * 1024U * 1024U)
#define DIJUN_MALI_PRFCNT_MAX_VALUES_PER_BLK  128U
#define DIJUN_MALI_PRFCNT_MAX_META_ITEMS      512U
#define DIJUN_MALI_PRFCNT_CORE_BLOCK_TYPES    4U /* FE, TILER, MEMORY, SHADER_CORE */
#define DIJUN_MALI_PRFCNT_CTR_COUNT           8U

/* Verified Immortalis-G925 v13 (0x0D080300, TKRX) hardware counter indices */
#define DIJUN_MALI_G925_IDX_GPU_ACTIVE         4U
#define DIJUN_MALI_G925_IDX_CACHE_FLUSH_CYCLES 12U
#define DIJUN_MALI_G925_IDX_ITER_FRAG_ACTIVE   48U
#define DIJUN_MALI_G925_IDX_ITER_TILER_ACTIVE  64U
#define DIJUN_MALI_G925_IDX_OOM_STALL          69U
#define DIJUN_MALI_G925_IDX_L2_EXT_READ_BEATS  32U
#define DIJUN_MALI_G925_IDX_L2_EXT_WRITE_BEATS 47U
#define DIJUN_MALI_G925_IDX_SHADER_CORE_ACTIVE 53U

/* Clean syscall injection table for deterministic host unit/adversarial tests */
typedef struct {
    int   (*open_fn)(const char *path, int flags, void *user);
    int   (*close_fn)(int fd, void *user);
    int   (*ioctl_fn)(int fd, unsigned long req, void *arg, void *user);
    void *(*mmap_fn)(void *addr, size_t length, int prot, int flags, int fd,
                     off_t offset, void *user);
    int   (*munmap_fn)(void *addr, size_t length, void *user);
    int   (*poll_fn)(struct pollfd *fds, nfds_t nfds, int timeout_ms, void *user);
    void  *user;
} dijun_mali_prfcnt_ops_t;

typedef struct {
    bool     present;
    uint8_t  set;
    uint16_t num_instances;
    uint16_t num_values;
    uint64_t avail_mask[2];
    uint64_t requested_mask[2];
} dijun_mali_prfcnt_block_info_t;

typedef struct {
    const char *dev_path;          /* NULL -> "/dev/mali0" */
    uint8_t     mode;              /* DIJUN_PRFCNT_MODE_MANUAL or PERIODIC */
    uint64_t    period_ns;         /* Used only when mode == PERIODIC (>= 100000 ns) */
    bool        cumulative_32bit;  /* Optional wrap-helper flag for synthetic 32-bit streams */
    const dijun_mali_prfcnt_ops_t *ops;
} dijun_mali_prfcnt_cfg_t;

typedef struct {
    bool     valid;
    uint64_t seq;
    uint64_t timestamp_start_ns;
    uint64_t timestamp_end_ns;
    uint64_t dt_ns;
    uint32_t sample_flags;
    uint32_t clock_domains;
    uint64_t gpu_cycles;           /* Top-level clock domain[0] elapsed cycles */
    uint64_t sc_cycles;            /* Shader-core clock domain[1] (fallback domain[0]) */

    /* 8 high-SNR hardware counters (aggregated across block instances) */
    uint64_t gpu_active;           /* FE[4] */
    uint64_t iter_frag_active;     /* FE[48] */
    uint64_t iter_tiler_active;    /* FE[64] */
    uint64_t shader_core_active;   /* Sum across powered SC[53] */
    uint64_t l2_ext_read_beats;    /* Sum across powered L2[32] */
    uint64_t l2_ext_write_beats;   /* Sum across powered L2[47] */
    uint64_t oom_stall;            /* Sum across TILER[69] */
    uint64_t cache_flush_cycles;   /* FE[12] */

    /* Active hardware instances observed in this sample */
    uint32_t active_sc_instances;
    uint32_t active_l2_instances;
    uint32_t active_tiler_instances;
    uint32_t skipped_protected_blocks;

    /* Derived fixed-point permille ratios (0..1000, deterministic integer math) */
    uint32_t gpu_active_permille;
    uint32_t shader_active_permille;
    uint32_t frag_iter_permille;
    uint32_t tiler_iter_permille;
    uint32_t l2_bw_pressure_permille;
    uint32_t cache_flush_permille;
    uint32_t oom_stall_permille;
} dijun_mali_prfcnt_sample_t;

typedef struct {
    pthread_mutex_t lock;
    uint32_t init_magic;
    int      mali_fd;
    int      prfcnt_fd;
    void    *mmap_base;
    size_t   mmap_size;
    uint32_t metadata_item_size;
    uint16_t uk_major;
    uint16_t uk_minor;
    uint8_t  mode;
    uint64_t period_ns;
    bool     started;
    bool     open_ok;
    bool     scope_supported;
    uint32_t clock_domains;
    dijun_mali_prfcnt_block_info_t blocks[DIJUN_MALI_PRFCNT_CORE_BLOCK_TYPES];
    dijun_mali_prfcnt_ops_t ops;

    /* Diagnostics & reliability counters */
    uint64_t samples_ok;
    uint64_t samples_eagain;
    uint64_t samples_overflow;
    uint64_t samples_error;
    uint64_t samples_malformed;
    uint64_t last_seq;
    int      last_errno;
} dijun_mali_prfcnt_t;

/* Initialize zeroed handle with safe default sentinel FDs (-1). */
void dijun_mali_prfcnt_init(dijun_mali_prfcnt_t *ctx);

/* Populate default configuration (MANUAL mode on /dev/mali0). */
void dijun_mali_prfcnt_cfg_default(dijun_mali_prfcnt_cfg_t *cfg);

/*
 * Open /dev/mali0, handshake CSF UK version + SET_FLAGS, run two-stage ENUM_INFO,
 * configure the 8 G925 counters via SETUP, mmap ring buffer, and issue CMD_START.
 * On any failure, automatically unwinds mmap + prfcnt_fd + mali_fd (fd_delta == 0)
 * and returns a negative errno value.
 */
int dijun_mali_prfcnt_open(dijun_mali_prfcnt_t *ctx, const dijun_mali_prfcnt_cfg_t *cfg);

/*
 * Collect one hardware counter sample:
 *  - In MANUAL mode, triggers CMD_SAMPLE_SYNC first.
 *  - Calls GET_SAMPLE, validates all mmap metadata & block offsets strictly within
 *    [0, mmap_size), aggregates the 8 counters across instances, derives permille
 *    ratios (using optional cur_gpu_freq_hz fallback if clock_md is zero/absent),
 *    and ALWAYS calls PUT_SAMPLE before returning.
 * Returns 0 on success, -EAGAIN when no sample is ready, or negative errno on error.
 */
int dijun_mali_prfcnt_sample(dijun_mali_prfcnt_t *ctx,
                             uint64_t cur_gpu_freq_hz,
                             dijun_mali_prfcnt_sample_t *out);

/* Stop session (if active), munmap buffer, and close both FDs. Safe to call repeatedly. */
void dijun_mali_prfcnt_close(dijun_mali_prfcnt_t *ctx);

/* Close active session and destroy internal mutex. Call once at end of ctx lifetime. */
void dijun_mali_prfcnt_destroy(dijun_mali_prfcnt_t *ctx);

/* Thread-safe status / statistics snapshot helpers. */
bool dijun_mali_prfcnt_is_open(dijun_mali_prfcnt_t *ctx);
void dijun_mali_prfcnt_get_stats(dijun_mali_prfcnt_t *ctx,
                                 bool *out_open_ok,
                                 uint64_t *out_samples_ok);

/*
 * Wraparound-safe counter delta helper supporting both 32-bit and 64-bit monotonic
 * hardware counters, plus saturating 64-bit accumulation.
 */
uint64_t dijun_mali_prfcnt_wrap_delta(uint64_t prev, uint64_t cur, bool is_32bit);
uint64_t dijun_mali_prfcnt_add_sat_u64(uint64_t a, uint64_t b);

/*
 * Build exact 2x64-bit enable_mask for a given core block type (FE/TILER/MEMORY/SHADER_CORE),
 * clipped against hardware avail_mask and num_values.
 */
void dijun_mali_prfcnt_build_block_mask(uint8_t block_type,
                                        uint16_t num_values,
                                        const uint64_t avail_mask[2],
                                        uint64_t out_mask[2]);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MALI_PRFCNT_H */
