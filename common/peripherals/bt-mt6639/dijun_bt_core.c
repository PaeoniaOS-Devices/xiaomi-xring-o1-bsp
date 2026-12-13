/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_bt_core.c - Pure protocol, H4 ring buffer, VSC classifier, bounded LRU neg_cache,
 *                   FIFO late-reply suppression & strict config parsing for dijun MT6639 BT 5.4.
 *
 * Zero heap allocation in packet/cache hot paths; fixed flat tables prevent hash-collision DoS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dijun_bt_core.h"

/*
 * Native MediaTek MT6639 Connac3 VSC opcodes verified by disassembly of OS4.0.5.0
 * vendor:/lib64/libbluetooth_mtk.so (plus 0xFC6F WMT/STP from btmtk_uart_unify.ko).
 * Strictly zero overlap with Huawei HiSilicon opcodes below. (0xFD5B falls in Google range.)
 */
static const uint16_t kMtkNativeVscOpcodes[] = {
    0xfc1aU, /* Set BD_ADDR */
    0xfc1bU,
    0xfc22U,
    0xfc2dU, /* Connac3 register / RF / PCM preload write */
    0xfc6fU, /* MTK WMT/STP transport */
    0xfc72U, /* GORMcmd_HCC_Set_Voice_interface */
    0xfc74U,
    0xfc75U,
    0xfc76U,
    0xfc79U,
    0xfc7aU, /* MTK coex / power cfg */
    0xfc7bU,
    0xfc7cU,
    0xfc7dU,
    0xfc93U,
    0xfcb0U,
    0xfcc5U,
    0xfcfbU,
    0xfcfcU,
};

/*
 * Remaining 20 static Huawei HiSilicon VSC opcodes from full 63-site audit of
 * system_b:/system/lib64/libbt_bluetooth.z.so (PLAN-CARD-MOD06.md s5.1).
 * 0xFD61 (HwBtmReadTransPerform, 1x) is handled as HUAWEI_STATIC_BLK for instant CC 0x01.
 * Total static call sites: 45 (these 20 opcodes) + 1 (0xFD61) + 12 (Google 0xFD53..0xFD5F)
 * + 5 (dynamic indirect) = 63.
 */
static const uint16_t kHuaweiKnownObsVscOpcodes[] = {
    0xfc09U, /* 1x (arg=0x0409) */
    0xfc0bU, /* 13x HwEnableHisiPcm / HwTwsHisi* / PhoneStateChange */
    0xfc17U, /* 1x */
    0xfc1eU, /* 1x */
    0xfc1fU, /* 1x */
    0xfc28U, /* 1x HwHisiNotifyA2dpBitrate */
    0xfc4aU, /* 1x HwUhd* */
    0xfc4bU, /* 1x HwUhd* */
    0xfc4cU, /* 1x HwUhd* */
    0xfc4fU, /* 1x HwUhd* */
    0xfc50U, /* 4x HwUhd* */
    0xfc57U, /* 1x */
    0xfc64U, /* 1x HwBtuHcifSendLowLatencyStatus */
    0xfc7fU, /* 1x (arg=0x007F) */
    0xfcdaU, /* 4x SetBtPower / HwSatelliteModeSwitch */
    0xfe01U, /* 1x */
    0xfe02U, /* 1x */
    0xfe04U, /* 1x (arg=0x0204) */
    0xfe99U, /* 1x */
    0xfff1U, /* 8x HwWatch* */
};

static int u16_table_contains(const uint16_t *tbl, size_t n, uint16_t v)
{
    for (size_t i = 0; i < n; ++i) {
        if (tbl[i] == v) {
            return 1;
        }
    }
    return 0;
}

static unsigned int g_cache_tmp_seq = 0U;

/* ============================================================================
 * Strict numeric / enum parsers
 * ============================================================================ */

int dijun_bt_parse_u32_strict(const char *s, uint32_t *out)
{
    if (!s || !*s || !out) {
        return -EINVAL;
    }
    uint64_t acc = 0ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return -EINVAL;
        }
        acc = acc * 10ULL + (uint64_t)(*p - '0');
        if (acc > (uint64_t)UINT32_MAX) {
            return -ERANGE;
        }
    }
    *out = (uint32_t)acc;
    return 0;
}

int dijun_bt_parse_u16_hex_strict(const char *s, uint16_t *out)
{
    if (!s || !*s || !out) {
        return -EINVAL;
    }
    const unsigned char *p = (const unsigned char *)s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }
    if (*p == '\0') {
        return -EINVAL;
    }
    uint32_t acc = 0U;
    for (; *p != '\0'; ++p) {
        uint32_t d;
        if (*p >= '0' && *p <= '9') {
            d = (uint32_t)(*p - '0');
        } else if (*p >= 'a' && *p <= 'f') {
            d = (uint32_t)(*p - 'a') + 10U;
        } else if (*p >= 'A' && *p <= 'F') {
            d = (uint32_t)(*p - 'A') + 10U;
        } else {
            return -EINVAL;
        }
        acc = (acc << 4) | d;
        if (acc > 0xffffU) {
            return -ERANGE;
        }
    }
    *out = (uint16_t)acc;
    return 0;
}

static int parse_clamped_u32(const char *s, uint32_t min_v, uint32_t max_v,
                             uint32_t *out, int *clamped)
{
    uint32_t v = 0U;
    int rc = dijun_bt_parse_u32_strict(s, &v);
    if (rc != 0) {
        return rc;
    }
    int c = 0;
    if (v < min_v) {
        v = min_v;
        c = -1;
    } else if (v > max_v) {
        v = max_v;
        c = 1;
    }
    *out = v;
    if (clamped) {
        *clamped = c;
    }
    return 0;
}

int dijun_bt_parse_open_retry_ms(const char *s, uint32_t *out, int *clamped)
{
    return parse_clamped_u32(s, DIJUN_BT_OPEN_RETRY_MIN_MS, DIJUN_BT_OPEN_RETRY_MAX_MS,
                             out, clamped);
}

int dijun_bt_parse_vsc_timeout_ms(const char *s, uint32_t *out, int *clamped)
{
    return parse_clamped_u32(s, DIJUN_BT_VSC_TIMEOUT_MIN_MS, DIJUN_BT_VSC_TIMEOUT_MAX_MS,
                             out, clamped);
}

int dijun_bt_parse_fc72_timeout_ms(const char *s, uint32_t *out, int *clamped)
{
    return parse_clamped_u32(s, DIJUN_BT_FC72_TIMEOUT_MIN_MS, DIJUN_BT_FC72_TIMEOUT_MAX_MS,
                             out, clamped);
}

int dijun_bt_parse_fc72_mode(const char *s, DijunFc72Mode *out)
{
    if (!s || !*s || !out) {
        return -EINVAL;
    }
    if (strcmp(s, "0") == 0 || strcmp(s, "off") == 0 ||
        strcmp(s, "false") == 0 || strcmp(s, "no") == 0) {
        *out = DIJUN_FC72_MODE_OFF;
        return 0;
    }
    if (strcmp(s, "1") == 0 || strcmp(s, "on") == 0 ||
        strcmp(s, "true") == 0 || strcmp(s, "yes") == 0 ||
        strcmp(s, "fwcfg") == 0 || strcmp(s, "pre") == 0) {
        *out = DIJUN_FC72_MODE_FWCFG;
        return 0;
    }
    if (strcmp(s, "post-reset") == 0 || strcmp(s, "post_reset") == 0) {
        *out = DIJUN_FC72_MODE_POST_RESET;
        return 0;
    }
    return -EINVAL;
}

const char *dijun_bt_fc72_mode_name(DijunFc72Mode mode)
{
    switch (mode) {
        case DIJUN_FC72_MODE_OFF:        return "off";
        case DIJUN_FC72_MODE_FWCFG:      return "fwcfg";
        case DIJUN_FC72_MODE_POST_RESET: return "post-reset";
        default:                         return "unknown";
    }
}

/* ============================================================================
 * Power-of-two H4 ring buffer
 * ============================================================================ */

void dijun_h4_ring_init(DijunH4Ring *r)
{
    if (!r) {
        return;
    }
    r->head = 0U;
    r->len = 0U;
}

size_t dijun_h4_ring_free_space(const DijunH4Ring *r)
{
    if (!r || r->len >= DIJUN_H4_RING_CAP) {
        return 0U;
    }
    return DIJUN_H4_RING_CAP - r->len;
}

static inline uint8_t ring_byte_at(const DijunH4Ring *r, size_t off)
{
    return r->buf[(r->head + off) & DIJUN_H4_RING_MASK];
}

uint8_t *dijun_h4_ring_write_ptr(DijunH4Ring *r, size_t *avail_contig)
{
    if (avail_contig) {
        *avail_contig = 0U;
    }
    if (!r) {
        return NULL;
    }
    size_t free_sp = dijun_h4_ring_free_space(r);
    if (free_sp == 0U) {
        return NULL;
    }
    size_t tail = (r->head + r->len) & DIJUN_H4_RING_MASK;
    size_t to_end = DIJUN_H4_RING_CAP - tail;
    size_t contig = (free_sp < to_end) ? free_sp : to_end;
    if (avail_contig) {
        *avail_contig = contig;
    }
    return r->buf + tail;
}

int dijun_h4_ring_commit_write(DijunH4Ring *r, size_t n)
{
    if (!r) {
        return -EINVAL;
    }
    if (n == 0U) {
        return 0;
    }
    size_t free_sp = dijun_h4_ring_free_space(r);
    size_t tail = (r->head + r->len) & DIJUN_H4_RING_MASK;
    size_t to_end = DIJUN_H4_RING_CAP - tail;
    if (n > free_sp || n > to_end) {
        return -ENOSPC;
    }
    r->len += n;
    return 0;
}

int dijun_h4_ring_push(DijunH4Ring *r, const uint8_t *src, size_t n)
{
    if (!r) {
        return -EINVAL;
    }
    if (n == 0U) {
        return 0;
    }
    if (!src) {
        return -EINVAL;
    }
    if (n > dijun_h4_ring_free_space(r)) {
        return -ENOSPC;
    }
    size_t tail = (r->head + r->len) & DIJUN_H4_RING_MASK;
    size_t first = DIJUN_H4_RING_CAP - tail;
    if (first > n) {
        first = n;
    }
    memcpy(r->buf + tail, src, first);
    if (n > first) {
        memcpy(r->buf, src + first, n - first);
    }
    r->len += n;
    return 0;
}

ssize_t dijun_h4_ring_peek_frame(const DijunH4Ring *r)
{
    if (!r || r->len == 0U) {
        return 0;
    }
    if (r->len > DIJUN_H4_RING_CAP || r->head >= DIJUN_H4_RING_CAP) {
        return -EINVAL;
    }
    uint8_t pkt_type = ring_byte_at(r, 0U);
    size_t hlen = dijun_h4_header_len(pkt_type);
    if (hlen == 0U) {
        return -EBADMSG;
    }
    if (r->len < hlen) {
        return 0;
    }
    uint8_t hdr[5] = {0};
    for (size_t i = 0; i < hlen; ++i) {
        hdr[i] = ring_byte_at(r, i);
    }
    size_t plen = dijun_h4_payload_len(hdr);
    if (plen > DIJUN_H4_MAX_FRAME_LEN - hlen) {
        return -EMSGSIZE;
    }
    size_t total = hlen + plen;
    if (r->len < total) {
        return 0;
    }
    return (ssize_t)total;
}

int dijun_h4_ring_copy_out(const DijunH4Ring *r, uint8_t *dst, size_t n)
{
    if (!r || n > r->len || r->head >= DIJUN_H4_RING_CAP) {
        return -EINVAL;
    }
    if (n == 0U) {
        return 0;
    }
    if (!dst) {
        return -EINVAL;
    }
    size_t first = DIJUN_H4_RING_CAP - r->head;
    if (first > n) {
        first = n;
    }
    memcpy(dst, r->buf + r->head, first);
    if (n > first) {
        memcpy(dst + first, r->buf, n - first);
    }
    return 0;
}

const uint8_t *dijun_h4_ring_peek_linear(const DijunH4Ring *r, size_t n,
                                         uint8_t *scratch, size_t scratch_cap)
{
    if (!r || n == 0U || n > r->len || r->head >= DIJUN_H4_RING_CAP) {
        return NULL;
    }
    if (n <= DIJUN_H4_RING_CAP - r->head) {
        return r->buf + r->head;
    }
    if (!scratch || scratch_cap < n) {
        return NULL;
    }
    if (dijun_h4_ring_copy_out(r, scratch, n) != 0) {
        return NULL;
    }
    return scratch;
}

void dijun_h4_ring_consume(DijunH4Ring *r, size_t count)
{
    if (!r) {
        return;
    }
    if (count >= r->len) {
        r->head = 0U;
        r->len = 0U;
    } else {
        r->head = (r->head + count) & DIJUN_H4_RING_MASK;
        r->len -= count;
    }
}

/* ============================================================================
 * VSC classifier & HCI builders
 * ============================================================================ */

int dijun_vsc_is_vendor_opcode(uint16_t opcode)
{
    return ((opcode >> 10) & 0x3fU) == 0x3fU;
}

int dijun_vsc_is_google_std(uint16_t opcode)
{
    return (opcode >= HCI_OP_GOOGLE_BLE_MIN && opcode <= HCI_OP_GOOGLE_BLE_MAX);
}

int dijun_vsc_is_mtk_native(uint16_t opcode)
{
    return u16_table_contains(kMtkNativeVscOpcodes,
                              sizeof(kMtkNativeVscOpcodes) / sizeof(kMtkNativeVscOpcodes[0]),
                              opcode);
}

int dijun_vsc_is_huawei_static_blocked(uint16_t opcode)
{
    return (opcode == HCI_OP_HW_READ_TRANS_PERFORM);
}

int dijun_vsc_is_huawei_known_obs(uint16_t opcode)
{
    return u16_table_contains(kHuaweiKnownObsVscOpcodes,
                              sizeof(kHuaweiKnownObsVscOpcodes) / sizeof(kHuaweiKnownObsVscOpcodes[0]),
                              opcode);
}

DijunVscClass dijun_vsc_classify(uint16_t opcode)
{
    if (!dijun_vsc_is_vendor_opcode(opcode)) {
        return DIJUN_VSC_CLASS_CORE_HCI;
    }
    if (dijun_vsc_is_google_std(opcode)) {
        return DIJUN_VSC_CLASS_GOOGLE_STD;
    }
    if (dijun_vsc_is_mtk_native(opcode)) {
        return DIJUN_VSC_CLASS_MTK_NATIVE;
    }
    if (dijun_vsc_is_huawei_static_blocked(opcode)) {
        return DIJUN_VSC_CLASS_HUAWEI_STATIC_BLK;
    }
    if (dijun_vsc_is_huawei_known_obs(opcode)) {
        return DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS;
    }
    return DIJUN_VSC_CLASS_UNKNOWN_VSC;
}

const char *dijun_vsc_class_name(DijunVscClass cls)
{
    switch (cls) {
        case DIJUN_VSC_CLASS_CORE_HCI:          return "core_hci";
        case DIJUN_VSC_CLASS_GOOGLE_STD:        return "google_std";
        case DIJUN_VSC_CLASS_MTK_NATIVE:        return "mtk_native";
        case DIJUN_VSC_CLASS_HUAWEI_STATIC_BLK: return "huawei_static_blk";
        case DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS:  return "huawei_known_obs";
        case DIJUN_VSC_CLASS_UNKNOWN_VSC:       return "unknown_vsc";
        default:                                return "invalid";
    }
}

int dijun_vsc_is_cacheable(uint16_t opcode)
{
    DijunVscClass cls = dijun_vsc_classify(opcode);
    return (cls == DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS || cls == DIJUN_VSC_CLASS_UNKNOWN_VSC);
}

int dijun_vsc_can_dynamic_block(uint16_t opcode)
{
    DijunVscClass cls = dijun_vsc_classify(opcode);
    return (cls == DIJUN_VSC_CLASS_HUAWEI_STATIC_BLK ||
            cls == DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS ||
            cls == DIJUN_VSC_CLASS_UNKNOWN_VSC);
}

int dijun_vsc_should_track(uint16_t opcode)
{
    /* Only unknown/unverified Huawei VSCs get 800ms watchdog; Google & MTK stay pure passthrough */
    return dijun_vsc_is_cacheable(opcode);
}

void dijun_vsc_build_cc_unknown(uint16_t opcode, uint8_t out[7])
{
    out[0] = HCI_PKT_EVENT;
    out[1] = HCI_EVT_CMD_COMPLETE;
    out[2] = 0x04U;
    out[3] = 0x01U; /* Num_HCI_Command_Packets = 1 */
    out[4] = (uint8_t)(opcode & 0xffU);
    out[5] = (uint8_t)(opcode >> 8);
    out[6] = HCI_ERR_UNKNOWN_CMD;
}

void dijun_vsc_build_nop_credit(uint8_t num_pkts, uint8_t out[6])
{
    out[0] = HCI_PKT_EVENT;
    out[1] = HCI_EVT_CMD_COMPLETE;
    out[2] = 0x03U;
    out[3] = num_pkts;
    out[4] = 0x00U;
    out[5] = 0x00U;
}

/* ============================================================================
 * Thread-safe bounded LRU negative cache
 * ============================================================================ */

static uint64_t neg_cache_next_seq_locked(DijunVscNegCache *nc)
{
    if (nc->seq == UINT64_MAX) {
        /* Extremely rare wrap-around guard: compress ranks monotonically */
        uint64_t new_seq = 1ULL;
        uint8_t done[DIJUN_VSC_NEG_CACHE_CAP] = {0};
        for (;;) {
            size_t best = DIJUN_VSC_NEG_CACHE_CAP;
            uint64_t best_val = UINT64_MAX;
            for (size_t i = 0; i < DIJUN_VSC_NEG_CACHE_CAP; ++i) {
                if (nc->entries[i].valid && !done[i] && nc->entries[i].lru_seq <= best_val) {
                    best_val = nc->entries[i].lru_seq;
                    best = i;
                }
            }
            if (best == DIJUN_VSC_NEG_CACHE_CAP) {
                break;
            }
            nc->entries[best].lru_seq = new_seq++;
            done[best] = 1U;
        }
        nc->seq = new_seq - 1ULL;
    }
    return ++nc->seq;
}

int dijun_vsc_neg_cache_init(DijunVscNegCache *nc)
{
    if (!nc) {
        return -EINVAL;
    }
    memset(nc, 0, sizeof(*nc));
    int rc = pthread_mutex_init(&nc->lock, NULL);
    if (rc != 0) {
        return -rc;
    }
    rc = pthread_mutex_init(&nc->io_lock, NULL);
    if (rc != 0) {
        (void)pthread_mutex_destroy(&nc->lock);
        return -rc;
    }
    nc->initialized = 1;
    return 0;
}

void dijun_vsc_neg_cache_destroy(DijunVscNegCache *nc)
{
    if (!nc || !nc->initialized) {
        return;
    }
    (void)pthread_mutex_destroy(&nc->io_lock);
    (void)pthread_mutex_destroy(&nc->lock);
    nc->initialized = 0;
}

int dijun_vsc_neg_cache_contains(DijunVscNegCache *nc, uint16_t opcode)
{
    if (!nc || !nc->initialized || !dijun_vsc_is_cacheable(opcode)) {
        return 0;
    }
    int found = 0;
    pthread_mutex_lock(&nc->lock);
    for (size_t i = 0; i < DIJUN_VSC_NEG_CACHE_CAP; ++i) {
        if (nc->entries[i].valid && nc->entries[i].opcode == opcode) {
            nc->entries[i].lru_seq = neg_cache_next_seq_locked(nc);
            if (nc->entries[i].hit_count < UINT32_MAX) {
                nc->entries[i].hit_count++;
            }
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&nc->lock);
    return found;
}

int dijun_vsc_neg_cache_add(DijunVscNegCache *nc, uint16_t opcode, int *added_new)
{
    if (added_new) {
        *added_new = 0;
    }
    if (!nc || !nc->initialized || !dijun_vsc_is_cacheable(opcode)) {
        return 0;
    }
    pthread_mutex_lock(&nc->lock);
    size_t free_idx = DIJUN_VSC_NEG_CACHE_CAP;
    size_t lru_idx = 0U;
    uint64_t lru_val = UINT64_MAX;
    for (size_t i = 0; i < DIJUN_VSC_NEG_CACHE_CAP; ++i) {
        if (nc->entries[i].valid && nc->entries[i].opcode == opcode) {
            nc->entries[i].lru_seq = neg_cache_next_seq_locked(nc);
            pthread_mutex_unlock(&nc->lock);
            return 1;
        }
        if (!nc->entries[i].valid && free_idx == DIJUN_VSC_NEG_CACHE_CAP) {
            free_idx = i;
        }
        if (nc->entries[i].valid && nc->entries[i].lru_seq < lru_val) {
            lru_val = nc->entries[i].lru_seq;
            lru_idx = i;
        }
    }
    size_t slot;
    if (free_idx < DIJUN_VSC_NEG_CACHE_CAP) {
        slot = free_idx;
        nc->count++;
    } else {
        slot = lru_idx;
        nc->evictions++;
    }
    nc->entries[slot].opcode = opcode;
    nc->entries[slot].valid = 1U;
    nc->entries[slot].reserved = 0U;
    nc->entries[slot].hit_count = 0U;
    nc->entries[slot].lru_seq = neg_cache_next_seq_locked(nc);
    if (added_new) {
        *added_new = 1;
    }
    pthread_mutex_unlock(&nc->lock);
    return 1;
}

size_t dijun_vsc_neg_cache_size(DijunVscNegCache *nc)
{
    if (!nc || !nc->initialized) {
        return 0U;
    }
    pthread_mutex_lock(&nc->lock);
    size_t c = nc->count;
    pthread_mutex_unlock(&nc->lock);
    return c;
}

uint64_t dijun_vsc_neg_cache_evictions(DijunVscNegCache *nc)
{
    if (!nc || !nc->initialized) {
        return 0ULL;
    }
    pthread_mutex_lock(&nc->lock);
    uint64_t ev = nc->evictions;
    pthread_mutex_unlock(&nc->lock);
    return ev;
}

void dijun_vsc_neg_cache_clear(DijunVscNegCache *nc)
{
    if (!nc || !nc->initialized) {
        return;
    }
    pthread_mutex_lock(&nc->lock);
    memset(nc->entries, 0, sizeof(nc->entries));
    nc->count = 0U;
    nc->seq = 0ULL;
    pthread_mutex_unlock(&nc->lock);
}

int dijun_vsc_neg_cache_load_file(DijunVscNegCache *nc, const char *path)
{
    if (!nc || !nc->initialized || !path || !*path) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > DIJUN_VSC_CACHE_FILE_MAX) {
        close(fd);
        return -EFBIG;
    }
    char buf[DIJUN_VSC_CACHE_FILE_MAX + 2U];
    size_t total = 0U;
    while (total <= DIJUN_VSC_CACHE_FILE_MAX) {
        ssize_t n = read(fd, buf + total, (DIJUN_VSC_CACHE_FILE_MAX + 1U) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    if (total > DIJUN_VSC_CACHE_FILE_MAX) {
        return -EFBIG;
    }

    int loaded = 0;
    size_t pos = 0U;
    while (pos < total) {
        const char *line_start = buf + pos;
        const char *nl = (const char *)memchr(line_start, '\n', total - pos);
        size_t line_len = nl ? (size_t)(nl - line_start) : (total - pos);
        size_t next_pos = nl ? (pos + line_len + 1U) : total;

        /* Reject any line containing embedded NUL without truncating following lines */
        if (line_len > 0U && memchr(line_start, '\0', line_len) == NULL) {
            if (line_start[line_len - 1U] == '\r') {
                line_len--;
            }
            if (line_len > 0U && line_start[0] != '#' && line_len < 32U) {
                char tok[32];
                memcpy(tok, line_start, line_len);
                tok[line_len] = '\0';
                uint16_t op = 0U;
                if (dijun_bt_parse_u16_hex_strict(tok, &op) == 0 && dijun_vsc_is_cacheable(op)) {
                    int added = 0;
                    if (dijun_vsc_neg_cache_add(nc, op, &added) && added) {
                        loaded++;
                    }
                }
            }
        }
        pos = next_pos;
    }
    return loaded;
}

static int write_exact_fd(int fd, const char *data, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

int dijun_vsc_neg_cache_save_file(DijunVscNegCache *nc, const char *path)
{
    if (!nc || !nc->initialized || !path || !*path) {
        return -EINVAL;
    }
    /* Serialize snapshot+rename under io_lock so older snapshots cannot overwrite newer ones */
    pthread_mutex_lock(&nc->io_lock);

    /* Snapshot valid entries ordered from oldest LRU to newest LRU so reload preserves order */
    DijunVscNegEntry snap[DIJUN_VSC_NEG_CACHE_CAP];
    size_t n = 0U;
    pthread_mutex_lock(&nc->lock);
    for (size_t i = 0; i < DIJUN_VSC_NEG_CACHE_CAP; ++i) {
        if (nc->entries[i].valid && dijun_vsc_is_cacheable(nc->entries[i].opcode)) {
            snap[n++] = nc->entries[i];
        }
    }
    pthread_mutex_unlock(&nc->lock);

    for (size_t i = 1; i < n; ++i) {
        DijunVscNegEntry key = snap[i];
        size_t j = i;
        while (j > 0 && snap[j - 1U].lru_seq > key.lru_seq) {
            snap[j] = snap[j - 1U];
            j--;
        }
        snap[j] = key;
    }

    char out_buf[DIJUN_VSC_CACHE_FILE_MAX];
    size_t off = 0U;
    int hdr = snprintf(out_buf, sizeof(out_buf), "# dijun_bt_neg_cache v1\n");
    if (hdr < 0 || (size_t)hdr >= sizeof(out_buf)) {
        pthread_mutex_unlock(&nc->io_lock);
        return -ENOSPC;
    }
    off = (size_t)hdr;
    for (size_t i = 0; i < n; ++i) {
        int wn = snprintf(out_buf + off, sizeof(out_buf) - off, "0x%04x\n",
                          (unsigned)snap[i].opcode);
        if (wn < 0 || off + (size_t)wn >= sizeof(out_buf)) {
            pthread_mutex_unlock(&nc->io_lock);
            return -ENOSPC;
        }
        off += (size_t)wn;
    }

    unsigned int seq = __atomic_fetch_add(&g_cache_tmp_seq, 1U, __ATOMIC_RELAXED);
    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u", path, (long)getpid(), seq);
    if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
        pthread_mutex_unlock(&nc->io_lock);
        return -ENAMETOOLONG;
    }
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0640);
    if (fd < 0) {
        int err = -errno;
        pthread_mutex_unlock(&nc->io_lock);
        return err;
    }
    int wrc = write_exact_fd(fd, out_buf, off);
    if (wrc == 0 && fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        wrc = -errno;
    }
    int crc = close(fd);
    if (wrc != 0 || crc != 0) {
        int err = (wrc != 0) ? wrc : -errno;
        (void)unlink(tmp_path);
        pthread_mutex_unlock(&nc->io_lock);
        return err;
    }
    if (rename(tmp_path, path) != 0) {
        int err = -errno;
        (void)unlink(tmp_path);
        pthread_mutex_unlock(&nc->io_lock);
        return err;
    }
    pthread_mutex_unlock(&nc->io_lock);
    return 0;
}

/* ============================================================================
 * Per-session VSC watchdog, FIFO late-reply suppressor & credit tracker
 * ============================================================================ */

void dijun_vsc_session_init(DijunVscSession *sess)
{
    if (!sess) {
        return;
    }
    memset(sess, 0, sizeof(*sess));
    sess->host_known_credits = 1U;
}

void dijun_vsc_session_suppress_push(DijunVscSession *sess, uint16_t opcode)
{
    if (!sess || !dijun_vsc_is_vendor_opcode(opcode)) {
        return;
    }
    size_t free_idx = DIJUN_VSC_SUPPRESS_CAP;
    size_t oldest_idx = 0U;
    uint64_t oldest_seq = UINT64_MAX;
    for (size_t i = 0; i < DIJUN_VSC_SUPPRESS_CAP; ++i) {
        if (sess->suppress[i].pending_late > 0U && sess->suppress[i].opcode == opcode) {
            if (sess->suppress[i].pending_late < UINT32_MAX) {
                sess->suppress[i].pending_late++;
            }
            sess->suppress[i].lru_seq = ++sess->next_suppress_seq;
            return;
        }
        if (sess->suppress[i].pending_late == 0U && free_idx == DIJUN_VSC_SUPPRESS_CAP) {
            free_idx = i;
        }
        if (sess->suppress[i].pending_late > 0U && sess->suppress[i].lru_seq < oldest_seq) {
            oldest_seq = sess->suppress[i].lru_seq;
            oldest_idx = i;
        }
    }
    size_t slot = (free_idx < DIJUN_VSC_SUPPRESS_CAP) ? free_idx : oldest_idx;
    sess->suppress[slot].opcode = opcode;
    sess->suppress[slot].pending_late = 1U;
    sess->suppress[slot].lru_seq = ++sess->next_suppress_seq;
}

static int suppress_consume(DijunVscSession *sess, uint16_t opcode)
{
    for (size_t i = 0; i < DIJUN_VSC_SUPPRESS_CAP; ++i) {
        if (sess->suppress[i].pending_late > 0U && sess->suppress[i].opcode == opcode) {
            sess->suppress[i].pending_late--;
            if (sess->suppress[i].pending_late == 0U) {
                sess->suppress[i].opcode = 0U;
                sess->suppress[i].lru_seq = 0ULL;
            }
            sess->late_suppress_cnt++;
            return 1;
        }
    }
    return 0;
}

int dijun_vsc_session_should_intercept(DijunVscSession *sess,
                                       DijunVscNegCache *nc,
                                       const uint16_t *dyn_block,
                                       size_t dyn_block_len,
                                       int block_huawei_all,
                                       uint16_t opcode,
                                       const char **reason_out)
{
    if (reason_out) {
        *reason_out = NULL;
    }
    DijunVscClass cls = dijun_vsc_classify(opcode);
    if (cls == DIJUN_VSC_CLASS_CORE_HCI ||
        cls == DIJUN_VSC_CLASS_GOOGLE_STD ||
        cls == DIJUN_VSC_CLASS_MTK_NATIVE) {
        return 0;
    }
    if (cls == DIJUN_VSC_CLASS_HUAWEI_STATIC_BLK) {
        if (sess) {
            sess->intercept_static_cnt++;
            sess->host_known_credits = 1U;
        }
        if (reason_out) {
            *reason_out = "huawei_vsc_static";
        }
        return 1;
    }
    if (dyn_block && dyn_block_len > 0U && u16_table_contains(dyn_block, dyn_block_len, opcode)) {
        if (sess) {
            sess->intercept_policy_cnt++;
            sess->host_known_credits = 1U;
        }
        if (reason_out) {
            *reason_out = "cli_block_vsc";
        }
        return 1;
    }
    if (block_huawei_all && cls == DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS) {
        if (sess) {
            sess->intercept_policy_cnt++;
            sess->host_known_credits = 1U;
        }
        if (reason_out) {
            *reason_out = "huawei_vsc_policy";
        }
        return 1;
    }
    if (nc && dijun_vsc_neg_cache_contains(nc, opcode)) {
        if (sess) {
            sess->intercept_cache_cnt++;
            sess->host_known_credits = 1U;
        }
        if (reason_out) {
            *reason_out = "daemon_neg_cache";
        }
        return 1;
    }
    return 0;
}

int dijun_vsc_session_track(DijunVscSession *sess,
                            uint16_t opcode,
                            uint64_t now_ms,
                            uint32_t timeout_ms,
                            uint16_t *evicted_opcode_out)
{
    if (evicted_opcode_out) {
        *evicted_opcode_out = 0U;
    }
    if (!sess || !dijun_vsc_should_track(opcode)) {
        return 0;
    }
    /* Allocate a new FIFO slot even for duplicate in-flight opcodes (never overwrite earlier deadline) */
    size_t free_idx = DIJUN_VSC_PENDING_CAP;
    size_t oldest_idx = 0U;
    uint64_t oldest_seq = UINT64_MAX;
    for (size_t i = 0; i < DIJUN_VSC_PENDING_CAP; ++i) {
        if (!sess->pending[i].active) {
            free_idx = i;
            break;
        }
        if (sess->pending[i].seq < oldest_seq) {
            oldest_seq = sess->pending[i].seq;
            oldest_idx = i;
        }
    }
    size_t slot;
    int evicted = 0;
    if (free_idx < DIJUN_VSC_PENDING_CAP) {
        slot = free_idx;
    } else {
        slot = oldest_idx;
        evicted = 1;
        sess->pending_evict_cnt++;
        if (evicted_opcode_out) {
            *evicted_opcode_out = sess->pending[slot].opcode;
        }
        dijun_vsc_session_suppress_push(sess, sess->pending[slot].opcode);
    }
    uint64_t dl = (now_ms > UINT64_MAX - (uint64_t)timeout_ms)
                      ? UINT64_MAX
                      : (now_ms + (uint64_t)timeout_ms);
    sess->pending[slot].active = 1U;
    sess->pending[slot].reserved = 0U;
    sess->pending[slot].opcode = opcode;
    sess->pending[slot].deadline_ms = dl;
    sess->pending[slot].seq = ++sess->next_pending_seq;
    return evicted;
}

static int pending_clear_oldest(DijunVscSession *sess, uint16_t opcode)
{
    size_t best = DIJUN_VSC_PENDING_CAP;
    uint64_t best_seq = UINT64_MAX;
    for (size_t i = 0; i < DIJUN_VSC_PENDING_CAP; ++i) {
        if (sess->pending[i].active &&
            sess->pending[i].opcode == opcode &&
            sess->pending[i].seq < best_seq) {
            best_seq = sess->pending[i].seq;
            best = i;
        }
    }
    if (best == DIJUN_VSC_PENDING_CAP) {
        return 0;
    }
    sess->pending[best].active = 0U;
    sess->pending[best].opcode = 0U;
    sess->pending[best].deadline_ms = 0ULL;
    sess->pending[best].seq = 0ULL;
    return 1;
}

int dijun_vsc_session_expire_one(DijunVscSession *sess,
                                 DijunVscNegCache *nc,
                                 uint64_t now_ms,
                                 uint16_t *opcode_out,
                                 int *cached_out,
                                 int *cache_dirty_out)
{
    if (opcode_out) {
        *opcode_out = 0U;
    }
    if (cached_out) {
        *cached_out = 0;
    }
    if (cache_dirty_out) {
        *cache_dirty_out = 0;
    }
    if (!sess) {
        return 0;
    }
    size_t best = DIJUN_VSC_PENDING_CAP;
    uint64_t best_seq = UINT64_MAX;
    for (size_t i = 0; i < DIJUN_VSC_PENDING_CAP; ++i) {
        if (sess->pending[i].active &&
            sess->pending[i].deadline_ms <= now_ms &&
            sess->pending[i].seq < best_seq) {
            best_seq = sess->pending[i].seq;
            best = i;
        }
    }
    if (best == DIJUN_VSC_PENDING_CAP) {
        return 0;
    }
    uint16_t op = sess->pending[best].opcode;
    sess->pending[best].active = 0U;
    sess->pending[best].opcode = 0U;
    sess->pending[best].deadline_ms = 0ULL;
    sess->pending[best].seq = 0ULL;

    sess->watchdog_synth_cnt++;
    sess->host_known_credits = 1U;
    dijun_vsc_session_suppress_push(sess, op);

    int added_new = 0;
    int cached = 0;
    if (nc) {
        cached = dijun_vsc_neg_cache_add(nc, op, &added_new);
    }
    if (opcode_out) {
        *opcode_out = op;
    }
    if (cached_out) {
        *cached_out = cached;
    }
    if (cache_dirty_out) {
        *cache_dirty_out = added_new;
    }
    return 1;
}

int dijun_vsc_session_next_poll_ms(const DijunVscSession *sess, uint64_t now_ms, int base_ms)
{
    if (base_ms < 1) {
        base_ms = 1;
    }
    if (!sess) {
        return base_ms;
    }
    int best = base_ms;
    for (size_t i = 0; i < DIJUN_VSC_PENDING_CAP; ++i) {
        if (!sess->pending[i].active) {
            continue;
        }
        if (sess->pending[i].deadline_ms <= now_ms) {
            return 1;
        }
        uint64_t rem = sess->pending[i].deadline_ms - now_ms;
        if (rem < (uint64_t)best) {
            best = (int)rem;
        }
    }
    return best < 1 ? 1 : best;
}

int dijun_hci_frame_is_cmd_ack(const uint8_t *frame, size_t flen, uint16_t expected_opcode,
                               uint8_t *evt_out, uint8_t *status_out, uint8_t *num_pkts_out)
{
    if (!frame || flen < 6U || frame[0] != HCI_PKT_EVENT) {
        return 0;
    }
    uint8_t evt = frame[1];
    uint16_t op = 0U;
    uint8_t st = 0xffU;
    uint8_t np = 1U;
    if (evt == HCI_EVT_CMD_COMPLETE && flen >= 6U) {
        np = frame[3];
        op = (uint16_t)frame[4] | ((uint16_t)frame[5] << 8);
        st = (flen >= 7U) ? frame[6] : 0x00U;
    } else if (evt == HCI_EVT_CMD_STATUS && flen >= 7U) {
        st = frame[3];
        np = frame[4];
        op = (uint16_t)frame[5] | ((uint16_t)frame[6] << 8);
    } else {
        return 0;
    }
    if (op != expected_opcode) {
        return 0;
    }
    if (evt_out) {
        *evt_out = evt;
    }
    if (status_out) {
        *status_out = st;
    }
    if (num_pkts_out) {
        *num_pkts_out = np;
    }
    return 1;
}

void dijun_vsc_session_on_event(DijunVscSession *sess,
                                const uint8_t *frame,
                                size_t flen,
                                DijunEvtDecision *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->action = DIJUN_EVT_FORWARD;

    if (!sess || !frame || flen < 6U || frame[0] != HCI_PKT_EVENT) {
        return;
    }
    uint8_t evt = frame[1];
    uint16_t op = 0U;
    uint8_t np = 0U;
    uint8_t st = 0U;
    uint8_t has_st = 0U;

    if (evt == HCI_EVT_CMD_COMPLETE && flen >= 6U) {
        np = frame[3];
        op = (uint16_t)frame[4] | ((uint16_t)frame[5] << 8);
        if (flen >= 7U) {
            st = frame[6];
            has_st = 1U;
        }
    } else if (evt == HCI_EVT_CMD_STATUS && flen >= 7U) {
        st = frame[3];
        np = frame[4];
        op = (uint16_t)frame[5] | ((uint16_t)frame[6] << 8);
        has_st = 1U;
    } else {
        return;
    }

    out->evt_code = evt;
    out->opcode = op;
    out->num_pkts = np;
    out->status = st;
    out->has_status = has_st;

    if (!dijun_vsc_is_vendor_opcode(op)) {
        sess->host_known_credits = np;
        return;
    }

    /*
     * Check late-suppression queue FIRST (FIFO ordering guarantee):
     * if an earlier instance of `op` timed out and was evicted from neg_cache before
     * `op` was re-sent, the FIRST arriving CC/CS belongs to the timed-out command,
     * NOT the newly pending command.
     */
    if (suppress_consume(sess, op)) {
        if (sess->host_known_credits == 0U && np > 0U) {
            /* Prevent permanent host command-credit starvation per BT Core Vol 4 Part E s7.7.14 */
            sess->host_known_credits = np;
            sess->credit_resync_cnt++;
            out->action = DIJUN_EVT_DROP_EMIT_NOP_CREDIT;
        } else {
            out->action = DIJUN_EVT_DROP_LATE;
        }
        return;
    }

    if (pending_clear_oldest(sess, op)) {
        out->was_tracked = 1U;
    }
    sess->host_known_credits = np;
}
