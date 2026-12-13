/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_BT_CORE_H
#define DIJUN_BT_CORE_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "dijun_bt_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Power-of-two H4 ring buffer (128 KiB) supporting full 16-bit ACL frames (5 + 65535 = 65540 B). */
#define DIJUN_H4_RING_CAP          131072U
#define DIJUN_H4_RING_MASK         (DIJUN_H4_RING_CAP - 1U)
#define DIJUN_H4_MAX_FRAME_LEN     65540U

_Static_assert((DIJUN_H4_RING_CAP & (DIJUN_H4_RING_CAP - 1U)) == 0U, "H4 ring must be power of two");
_Static_assert(DIJUN_H4_RING_CAP >= DIJUN_H4_MAX_FRAME_LEN, "H4 ring must fit max ACL frame");

/* Huawei HiSilicon proprietary VSC proven silently dropped on MT6639 */
#define HCI_OP_HW_READ_TRANS_PERFORM 0xfd61U

/* Google/Android standard BLE/BQR/A2DP VSC range (MT6639 native, strict passthrough) */
#define HCI_OP_GOOGLE_BLE_MIN      0xfd53U
#define HCI_OP_GOOGLE_BLE_MAX      0xfd5fU

/* Bounded fixed capacities (zero heap allocation, O(N) tiny flat tables -> zero hash DoS) */
#define DIJUN_VSC_PENDING_CAP      32U
#define DIJUN_VSC_NEG_CACHE_CAP    64U
#define DIJUN_VSC_SUPPRESS_CAP     64U
#define DIJUN_VSC_DYN_BLOCK_CAP    32U
#define DIJUN_VSC_CACHE_FILE_MAX   4096U

typedef enum {
    DIJUN_FC72_MODE_OFF        = 0, /* Default: aligned with PLAN-CARD-MOD06.md s5.2 first test */
    DIJUN_FC72_MODE_FWCFG      = 1, /* Inject before first client cmd on backend open (OS4 FW_CFG) */
    DIJUN_FC72_MODE_POST_RESET = 2, /* Inject after first HCI_Reset (0x0C03) CC status=0x00 */
} DijunFc72Mode;

typedef enum {
    DIJUN_VSC_CLASS_CORE_HCI          = 0, /* OGF != 0x3F: Bluetooth Core HCI */
    DIJUN_VSC_CLASS_GOOGLE_STD        = 1, /* 0xFD53..0xFD5F: Google/Android BLE/BQR/A2DP */
    DIJUN_VSC_CLASS_MTK_NATIVE        = 2, /* OS4 libbluetooth_mtk.so + WMT native MTK VSC */
    DIJUN_VSC_CLASS_HUAWEI_STATIC_BLK = 3, /* 0xFD61: immediate CC status=0x01 */
    DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS  = 4, /* Remaining 20 static Huawei opcodes (watchdog/policy) */
    DIJUN_VSC_CLASS_UNKNOWN_VSC       = 5, /* Other OGF=0x3F opcodes (watchdog + neg_cache) */
} DijunVscClass;

typedef enum {
    DIJUN_EVT_FORWARD             = 0,
    DIJUN_EVT_DROP_LATE           = 1,
    DIJUN_EVT_DROP_EMIT_NOP_CREDIT = 2,
} DijunEvtAction;

typedef struct {
    uint8_t buf[DIJUN_H4_RING_CAP];
    size_t  head;
    size_t  len;
} DijunH4Ring;

typedef struct {
    uint16_t opcode;
    uint8_t  valid;
    uint8_t  reserved;
    uint32_t hit_count;
    uint64_t lru_seq;
} DijunVscNegEntry;

typedef struct {
    pthread_mutex_t  lock;
    pthread_mutex_t  io_lock; /* Serializes atomic save_file() without blocking lock readers */
    int              initialized;
    uint64_t         seq;
    size_t           count;
    uint64_t         evictions;
    DijunVscNegEntry entries[DIJUN_VSC_NEG_CACHE_CAP];
} DijunVscNegCache;

typedef struct {
    uint8_t  active;
    uint8_t  reserved;
    uint16_t opcode;
    uint64_t deadline_ms;
    uint64_t seq;
} DijunVscPendingSlot;

typedef struct {
    uint16_t opcode;
    uint16_t reserved;
    uint32_t pending_late;
    uint64_t lru_seq;
} DijunVscSuppressSlot;

typedef struct {
    DijunVscPendingSlot  pending[DIJUN_VSC_PENDING_CAP];
    DijunVscSuppressSlot suppress[DIJUN_VSC_SUPPRESS_CAP];
    uint64_t             next_pending_seq;
    uint64_t             next_suppress_seq;
    uint8_t              host_known_credits;
    unsigned int         intercept_static_cnt;
    unsigned int         intercept_policy_cnt;
    unsigned int         intercept_cache_cnt;
    unsigned int         watchdog_synth_cnt;
    unsigned int         late_suppress_cnt;
    unsigned int         credit_resync_cnt;
    unsigned int         pending_evict_cnt;
} DijunVscSession;

typedef struct {
    DijunEvtAction action;
    uint8_t        evt_code;
    uint16_t       opcode;
    uint8_t        num_pkts;
    uint8_t        status;
    uint8_t        has_status;
    uint8_t        was_tracked;
} DijunEvtDecision;

/* Strict CLI / env parsers (reject NULL, empty, signs, spaces, trailing garbage, overflow) */
int dijun_bt_parse_u32_strict(const char *s, uint32_t *out);
int dijun_bt_parse_u16_hex_strict(const char *s, uint16_t *out);
int dijun_bt_parse_open_retry_ms(const char *s, uint32_t *out, int *clamped);
int dijun_bt_parse_vsc_timeout_ms(const char *s, uint32_t *out, int *clamped);
int dijun_bt_parse_fc72_timeout_ms(const char *s, uint32_t *out, int *clamped);
int dijun_bt_parse_fc72_mode(const char *s, DijunFc72Mode *out);
const char *dijun_bt_fc72_mode_name(DijunFc72Mode mode);

/* H4 power-of-two ring buffer */
void dijun_h4_ring_init(DijunH4Ring *r);
size_t dijun_h4_ring_free_space(const DijunH4Ring *r);
uint8_t *dijun_h4_ring_write_ptr(DijunH4Ring *r, size_t *avail_contig);
int dijun_h4_ring_commit_write(DijunH4Ring *r, size_t n);
int dijun_h4_ring_push(DijunH4Ring *r, const uint8_t *src, size_t n);
ssize_t dijun_h4_ring_peek_frame(const DijunH4Ring *r);
int dijun_h4_ring_copy_out(const DijunH4Ring *r, uint8_t *dst, size_t n);
const uint8_t *dijun_h4_ring_peek_linear(const DijunH4Ring *r, size_t n,
                                         uint8_t *scratch, size_t scratch_cap);
void dijun_h4_ring_consume(DijunH4Ring *r, size_t count);

/* VSC classification & HCI event builders */
int dijun_vsc_is_vendor_opcode(uint16_t opcode);
int dijun_vsc_is_google_std(uint16_t opcode);
int dijun_vsc_is_mtk_native(uint16_t opcode);
int dijun_vsc_is_huawei_static_blocked(uint16_t opcode);
int dijun_vsc_is_huawei_known_obs(uint16_t opcode);
DijunVscClass dijun_vsc_classify(uint16_t opcode);
const char *dijun_vsc_class_name(DijunVscClass cls);
int dijun_vsc_is_cacheable(uint16_t opcode);
int dijun_vsc_can_dynamic_block(uint16_t opcode);
int dijun_vsc_should_track(uint16_t opcode);
void dijun_vsc_build_cc_unknown(uint16_t opcode, uint8_t out[7]);
void dijun_vsc_build_nop_credit(uint8_t num_pkts, uint8_t out[6]);

/* Thread-safe daemon-lifetime bounded LRU negative cache */
int dijun_vsc_neg_cache_init(DijunVscNegCache *nc);
void dijun_vsc_neg_cache_destroy(DijunVscNegCache *nc);
int dijun_vsc_neg_cache_contains(DijunVscNegCache *nc, uint16_t opcode);
int dijun_vsc_neg_cache_add(DijunVscNegCache *nc, uint16_t opcode, int *added_new);
size_t dijun_vsc_neg_cache_size(DijunVscNegCache *nc);
uint64_t dijun_vsc_neg_cache_evictions(DijunVscNegCache *nc);
void dijun_vsc_neg_cache_clear(DijunVscNegCache *nc);
int dijun_vsc_neg_cache_load_file(DijunVscNegCache *nc, const char *path);
int dijun_vsc_neg_cache_save_file(DijunVscNegCache *nc, const char *path);

/* Per-session VSC pending tracker, FIFO late-event suppressor & credit tracker */
void dijun_vsc_session_init(DijunVscSession *sess);
int dijun_vsc_session_should_intercept(DijunVscSession *sess,
                                       DijunVscNegCache *nc,
                                       const uint16_t *dyn_block,
                                       size_t dyn_block_len,
                                       int block_huawei_all,
                                       uint16_t opcode,
                                       const char **reason_out);
int dijun_vsc_session_track(DijunVscSession *sess,
                            uint16_t opcode,
                            uint64_t now_ms,
                            uint32_t timeout_ms,
                            uint16_t *evicted_opcode_out);
void dijun_vsc_session_suppress_push(DijunVscSession *sess, uint16_t opcode);
int dijun_vsc_session_expire_one(DijunVscSession *sess,
                                 DijunVscNegCache *nc,
                                 uint64_t now_ms,
                                 uint16_t *opcode_out,
                                 int *cached_out,
                                 int *cache_dirty_out);
int dijun_vsc_session_next_poll_ms(const DijunVscSession *sess, uint64_t now_ms, int base_ms);
void dijun_vsc_session_on_event(DijunVscSession *sess,
                                const uint8_t *frame,
                                size_t flen,
                                DijunEvtDecision *out);
int dijun_hci_frame_is_cmd_ack(const uint8_t *frame, size_t flen, uint16_t expected_opcode,
                               uint8_t *evt_out, uint8_t *status_out, uint8_t *num_pkts_out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BT_CORE_H */
