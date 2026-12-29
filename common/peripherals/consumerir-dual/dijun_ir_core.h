/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_core.h - Shared 1.92 MHz SPI ConsumerIR waveform encoder,
 * safety boundary validator, and dual-channel flock arbiter for Xiaomi 15S Pro
 * (dijun / XRING O1 / /dev/ir_spi).
 *
 * Critical kernel-driver invariant (xiaomi-modules/consumerir/ir-spi.c:181):
 *   ir_spi_chardev_ioctl(LIRC_SET_SEND_MODE) returns -EPERM whenever idata->nusers > 1.
 *   Therefore exclusive flock(LOCK_EX) MUST be acquired on an external lockfile
 *   BEFORE open("/dev/ir_spi") and released ONLY AFTER close(ir_fd).
 */
#ifndef DIJUN_IR_CORE_H
#define DIJUN_IR_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_IR_BUILD_TAG           "w49g-t1-ir-dual-p4a-20261225"
#define DIJUN_IR_SPI_DEV_DEFAULT     "/dev/ir_spi"
#define DIJUN_IR_SPI_DEV_REAR_ENV    "DIJUN_IR_SPI_DEV_REAR"
#define DIJUN_IR_LOCK_DEFAULT        "/dev/unix/socket/dijun/ir.v1.lock"
#define DIJUN_IR_LOCK_FALLBACK       "/data/vendor/dijun/ir_spi.lock"
#define DIJUN_IR_LOCK_REAR_DEFAULT   "/dev/unix/socket/dijun/ir_rear.v1.lock"
#define DIJUN_IR_LOCK_REAR_FALLBACK  "/data/vendor/dijun/ir_spi_rear.lock"
#define DIJUN_IR_LOCK_REAR_ENV       "DIJUN_IR_LOCK_PATH_REAR"
#define DIJUN_IR_V1_SOCK_DEFAULT     "/dev/unix/socket/dijun/ir.v1"
#define DIJUN_IR_V1_SOCK_CONT        "/data/virt_service/ir.v1"

#define DIJUN_LIRC_SET_SEND_MODE     0x40046911UL

/* Hardware SPI clock & safety bounds verified against ir-spi.c & OS4 consumerir.O1_asic.so */
#define DIJUN_IR_SPI_CLOCK_HZ        1920000ULL
#define DIJUN_IR_MIN_CARRIER_HZ      30000
#define DIJUN_IR_MAX_CARRIER_HZ      60000
#define DIJUN_IR_DEFAULT_DUTY_NUM    10U  /* 10/25 == 40% matching OS4 consumerir.O1_asic.so */
#define DIJUN_IR_DEFAULT_DUTY_DEN    25U
#define DIJUN_IR_DEFAULT_DUTY_PCT    40U
#define DIJUN_IR_MIN_DUTY_PCT        30U
#define DIJUN_IR_MAX_DUTY_PCT        50U
#define DIJUN_IR_MIN_PULSE_US        1
#define DIJUN_IR_MAX_PULSE_US        1000000
#define DIJUN_IR_MAX_US_BOUND        0x111112LL /* ~1.118 s matching OS4 HAL */
#define DIJUN_IR_ALIGN_BYTES         1024U
#define DIJUN_IR_MAX_BYTES           147456U    /* strictly < IR_SPI_DATA_BUFFER (150000 B) */
#define DIJUN_IR_MAX_PATTERN_LEN     4096
#define DIJUN_IR_DEFAULT_TIMEOUT_MS  2000U
#define DIJUN_IR_MAX_TIMEOUT_MS      5000U

/* Physical emitter routing (dijun OS4 DTBO entry05..07 exposes 1 node: dw_spi4/ir-spi@0).
 * DIJUN_IR_EMITTER_REAR fails closed with -ENODEV unless a secondary node is configured. */
enum dijun_ir_emitter_id {
    DIJUN_IR_EMITTER_AUTO = 0,
    DIJUN_IR_EMITTER_TOP  = 1,
    DIJUN_IR_EMITTER_REAR = 2,
    DIJUN_IR_EMITTER_MAX  = 3,
};

struct dijun_ir_capabilities {
    uint32_t emitter_count;          /* 1 on stock dijun; 2 if rear node configured */
    uint32_t emitter_mask;           /* bitmask indexed by enum dijun_ir_emitter_id */
    uint32_t default_emitter;        /* DIJUN_IR_EMITTER_TOP */
    uint32_t min_carrier_hz;
    uint32_t max_carrier_hz;
    uint32_t min_duty_pct;
    uint32_t max_duty_pct;
    uint32_t default_duty_pct;
    uint32_t max_pattern_len;
    uint32_t max_burst_us;
    uint32_t max_spi_bytes;
    uint32_t default_timeout_ms;
    uint32_t max_timeout_ms;
    uint32_t reserved;
};

struct dijun_ir_tx_params {
    enum dijun_ir_emitter_id emitter;
    uint32_t duty_pct;               /* 0 = default (40%); else strictly 30..50 */
    uint32_t timeout_ms;             /* 0 = default (2000ms); else <= 5000ms */
};

struct dijun_ir_freq_range {
    int32_t min_hz;
    int32_t max_hz;
};

struct dijun_ir_encode_meta {
    uint64_t total_bits;
    uint32_t period_bits;
    uint32_t high_bits;
    uint32_t duty_pct_x10;
    uint32_t byte_len;
    uint32_t end_us;
    uint32_t mark_pulses;
    uint32_t space_pulses;
};

struct dijun_ir_stats {
    uint64_t tx_ok_total;
    uint64_t tx_ok_native;
    uint64_t tx_ok_container;
    uint64_t tx_err_total;
    uint64_t lock_acquires;
    uint64_t lock_contentions;
    uint32_t last_carrier_hz;
    uint32_t last_byte_len;
};

/* Source channel identifiers for arbitration telemetry */
enum dijun_ir_channel {
    DIJUN_IR_CHAN_NATIVE_HMOS = 0,
    DIJUN_IR_CHAN_ANCO_CONT   = 1,
    DIJUN_IR_CHAN_CLI         = 2,
};

/* Injectable I/O hooks for deterministic offline host tests (zero real /dev touch) */
struct dijun_ir_sys_ops {
    int     (*open_fn)(const char *path, int flags, unsigned int mode);
    int     (*close_fn)(int fd);
    int     (*ioctl_u32_fn)(int fd, unsigned long req, uint32_t *val);
    ssize_t (*write_fn)(int fd, const void *buf, size_t len);
    int     (*flock_fn)(int fd, int op);
    int     (*is_chr_fn)(int fd);
};

/* Carrier frequency, duty cycle, emitter & pattern safety validation (side-effect free) */
int dijun_ir_validate_request(int carrier_hz, const int32_t *pattern, int pattern_len);
int dijun_ir_validate_duty_pct(uint32_t duty_pct);
int dijun_ir_get_capabilities(struct dijun_ir_capabilities *out_caps);

/* Encode IR (carrier_hz, pattern_us[]) into 32-bit MSB-first SPI bitstream words.
 * Caller owns *out_words and must free() on success (rc == 0). */
int dijun_ir_encode_spi_words(int carrier_hz, const int32_t *pattern, int pattern_len,
                              uint32_t **out_words, struct dijun_ir_encode_meta *out_meta);
int dijun_ir_encode_spi_words_ex(int carrier_hz, const int32_t *pattern, int pattern_len,
                                 uint32_t duty_pct,
                                 uint32_t **out_words, struct dijun_ir_encode_meta *out_meta);

/* Supported carrier frequency ranges (30000..60000 Hz) */
int dijun_ir_get_num_carrier_freqs(void);
int dijun_ir_get_carrier_freqs(size_t count, struct dijun_ir_freq_range *out_ranges);

/* Serialized hardware transmit:
 *   1) Validates & encodes SPI bitstream before taking any device lock.
 *   2) Acquires per-emitter mutex + external-lockfile flock(LOCK_EX|LOCK_NB) with
 *      bounded timeout BEFORE open(dev_path).
 *   3) Performs ioctl(LIRC_SET_SEND_MODE) + full write() + close(ir_fd).
 *   4) Releases flock(LOCK_UN) + mutex ONLY AFTER ir_fd is closed (guarantees nusers <= 1). */
int dijun_ir_transmit_serialized(int carrier_hz, const int32_t *pattern, int pattern_len,
                                 enum dijun_ir_channel chan,
                                 struct dijun_ir_encode_meta *out_meta);
int dijun_ir_transmit_ex(int carrier_hz, const int32_t *pattern, int pattern_len,
                         enum dijun_ir_channel chan,
                         const struct dijun_ir_tx_params *params,
                         struct dijun_ir_encode_meta *out_meta);

void dijun_ir_get_stats(struct dijun_ir_stats *out_stats);
void dijun_ir_reset_stats(void);

/* Mark current process as the resident consumerir_host sole hardware arbiter
 * (all local HDI + remote ir.v1 clients serialize through per-emitter in-process mutex). */
void dijun_ir_set_inproc_sole_arbiter(int active);
int  dijun_ir_is_inproc_sole_arbiter(void);

const char *dijun_ir_resolve_dev_path(void);
const char *dijun_ir_resolve_lock_path(void);
int dijun_ir_copy_dev_path(enum dijun_ir_emitter_id emitter, char *buf, size_t cap);
int dijun_ir_copy_lock_path(enum dijun_ir_emitter_id emitter, char *buf, size_t cap);

#ifdef DIJUN_HOST_TEST
void dijun_ir_set_sys_ops_for_test(const struct dijun_ir_sys_ops *ops);
void dijun_ir_set_paths_for_test(const char *dev_path, const char *lock_path);
void dijun_ir_set_rear_paths_for_test(const char *dev_path, const char *lock_path);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_IR_CORE_H */
