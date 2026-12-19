/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_socperf_proto.h -- Shared zero-copy datagram protocol & donor ABI
 * contract between:
 *   - libdijun_socperf_forward.z.so (ultra-lightweight SocPerf <inf> plugin)
 *   - dijun_xring_perf_daemon       (single hardware frequency/uclamp arbiter)
 *
 * Verified against donor HarmonyOS 7.0.0.130 SP10 libsocperf_server.z.so:
 *   - ParseResourceXmlFile (0x1dc14..0x1de7c): <Info><inf path="..." func="..." scenarioFunc="..."/></Info>
 *   - ReportToPerfSo       (0x24054..0x240dc): void (*func)(std::vector<int>&, std::vector<long>&,
 *                                                          std::vector<long>&, std::string&)
 *                                              CFI TypeId = 0x6997ee5cfc72bff3
 *   - RequestDeviceMode    (0x16730..0x16758): void (*scenarioFunc)(const std::string&)
 *                                              CFI TypeId = 0x32e070a683e313f7
 *   - DoFreqActions        (0x10e80..0x10ed8): endTime uses std::chrono::system_clock in ms;
 *                                              ArbitrateCandidate (0x27f78) emits value=-1,
 *                                              endTime=INT64_MAX on release/reset.
 */
#ifndef DIJUN_SOCPERF_PROTO_H
#define DIJUN_SOCPERF_PROTO_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SOCPERF_PROTO_MAGIC       0x444A5350U /* "DJSP" */
#define DIJUN_SOCPERF_PROTO_VERSION     1U
#define DIJUN_SOCPERF_SOCK_NAME         "dijun_socperf_hint"
#define DIJUN_SOCPERF_SOCK_NAME_MAX     88U
#define DIJUN_SOCPERF_MAX_ITEMS         32U
#define DIJUN_SOCPERF_SCENE_STR_MAX     64U
#define DIJUN_SOCPERF_MAX_TTL_MS        60000LL
#define DIJUN_SOCPERF_PERSIST_TTL_MS    15000LL
#define DIJUN_SOCPERF_MIN_ACTIVE_TTL_MS 50LL
#define DIJUN_SOCPERF_MAX_CLOCK_SKEW_MS 5000ULL

/* Known HarmonyOS SocPerf resource IDs from sys_prod:/etc/soc_perf/socperf_resource_config.xml */
#define DIJUN_SP_RES_LIT_CPU_MIN        1000
#define DIJUN_SP_RES_LIT_CPU_MAX        1001
#define DIJUN_SP_RES_MID_CPU_MIN        1002
#define DIJUN_SP_RES_MID_CPU_MAX        1003
#define DIJUN_SP_RES_BIG_CPU_MIN        1004
#define DIJUN_SP_RES_BIG_CPU_MAX        1005
#define DIJUN_SP_RES_BIG2_CPU_MIN       1101
#define DIJUN_SP_RES_BIG2_CPU_MAX       1102
#define DIJUN_SP_RES_GPU_MIN            1020
#define DIJUN_SP_RES_GPU_MAX            1021
#define DIJUN_SP_RES_DDR_MIN            1022
#define DIJUN_SP_RES_DDR_MAX            1023
#define DIJUN_SP_RES_L3C_MIN            1024
#define DIJUN_SP_RES_L3C_MAX            1025
#define DIJUN_SP_RES_NPU_MIN            1026
#define DIJUN_SP_RES_NPU_MAX            1027
#define DIJUN_SP_RES_IPA_POWER          1030

#define DIJUN_SP_RES_UCLAMP_ROOT        4000
#define DIJUN_SP_RES_UCLAMP_FG          4001
#define DIJUN_SP_RES_UCLAMP_BG          4002
#define DIJUN_SP_RES_UCLAMP_TOP_APP     4003
#define DIJUN_SP_RES_UCLAMP_SYS_BG      4004
#define DIJUN_SP_RES_UCLAMP_KEY_BG      4005
#define DIJUN_SP_RES_UCLAMP_GRAPHIC     4006
#define DIJUN_SP_RES_UCLAMP_BOOST       4007
#define DIJUN_SP_RES_UCLAMP_SELF_RENDER 4009
#define DIJUN_SP_RES_UCLAMP_GFX_HIGH    4010
#define DIJUN_SP_RES_UCLAMP_GFX_NORMAL  4011

#define DIJUN_SP_RES_UCLAMP_ROOT_CUST        4020
#define DIJUN_SP_RES_UCLAMP_FG_CUST          4021
#define DIJUN_SP_RES_UCLAMP_BG_CUST          4022
#define DIJUN_SP_RES_UCLAMP_TOP_APP_CUST     4023
#define DIJUN_SP_RES_UCLAMP_SYS_BG_CUST      4024
#define DIJUN_SP_RES_UCLAMP_KEY_BG_CUST      4025
#define DIJUN_SP_RES_UCLAMP_GRAPHIC_CUST     4026
#define DIJUN_SP_RES_UCLAMP_BOOST_CUST       4027
#define DIJUN_SP_RES_UCLAMP_VIP_CUST         4028
#define DIJUN_SP_RES_UCLAMP_SELF_RENDER_CUST 4029
#define DIJUN_SP_RES_UCLAMP_GFX_HIGH_CUST    4030
#define DIJUN_SP_RES_UCLAMP_GFX_NORMAL_CUST  4031

#define DIJUN_SP_RES_GLOBAL_BOOST       4100
#define DIJUN_SP_RES_THERM_SOFT_LIMIT   4208
#define DIJUN_SP_RES_THERM_HARD_LIMIT   4218
#define DIJUN_SP_RES_THERM_HIGHLOAD     4219
#define DIJUN_SP_RES_APPSTART_LIMIT     4230
#define DIJUN_SP_RES_THERM_FORCE_LIMIT  4240
#define DIJUN_SP_RES_CPU_HYPER_BOOST    4300
#define DIJUN_SP_RES_GPU_FAST_SCALING   4301
#define DIJUN_SP_RES_APPSTART_NOTIFY    5899

#define DIJUN_SP_FLAG_RESET_HINT        (1U << 0)
#define DIJUN_SP_FLAG_TRUNCATED_BATCH   (1U << 1)

typedef enum {
    DIJUN_SP_MSG_RES_BATCH = 1U,
    DIJUN_SP_MSG_SCENARIO  = 2U,
} dijun_sp_msg_type_t;

typedef struct {
    int32_t res_id;
    int32_t reserved;
    int64_t value;  /* -1 or INT32_MAX denotes release/reset */
    int64_t ttl_ms; /* Relative TTL in ms; 0 denotes release/reset */
} dijun_sp_res_item_t;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t msg_type;
    uint32_t seq;
    uint32_t flags;
    uint64_t sent_mono_ms;
    uint16_t item_count;
    uint16_t scene_len;
    uint32_t crc32;
    union {
        dijun_sp_res_item_t items[DIJUN_SOCPERF_MAX_ITEMS];
        char scene[DIJUN_SOCPERF_SCENE_STR_MAX];
    } u;
} dijun_socperf_pkt_t;

/*
 * Exact 64-bit little-endian LLVM libc++ ABI layouts used by donor
 * libsocperf_server.z.so (std::__h::vector<T> and std::__h::basic_string<char>).
 * Allows pure-C zero-dependency read-only access with DT_NEEDED == ["libc.so"].
 */
typedef struct {
    const int32_t *begin;
    const int32_t *end;
    const int32_t *cap;
} dijun_libcxx_vec_i32_t;

typedef struct {
    const int64_t *begin;
    const int64_t *end;
    const int64_t *cap;
} dijun_libcxx_vec_i64_t;

typedef struct {
    union {
        struct {
            uint8_t size_tag; /* bit 0 == 0: short string, len = size_tag >> 1 */
            char data[23];
        } s;
        struct {
            uint64_t cap_tag; /* bit 0 == 1: long string */
            uint64_t size;
            const char *data;
        } l;
    } u;
} dijun_libcxx_string_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(dijun_sp_res_item_t) == 24U, "dijun_sp_res_item_t size must be 24");
_Static_assert(offsetof(dijun_socperf_pkt_t, u) == 32U, "dijun_socperf_pkt_t header must be 32");
_Static_assert(sizeof(dijun_socperf_pkt_t) == 32U + (32U * 24U), "dijun_socperf_pkt_t size mismatch");
_Static_assert(sizeof(dijun_libcxx_vec_i32_t) == 24U, "libc++ vector<int> ABI size must be 24");
_Static_assert(sizeof(dijun_libcxx_vec_i64_t) == 24U, "libc++ vector<long> ABI size must be 24");
_Static_assert(sizeof(dijun_libcxx_string_t) == 24U, "libc++ basic_string ABI size must be 24");
#endif

static inline uint32_t dijun_socperf_crc32_update(uint32_t crc, const uint8_t *buf, size_t len)
{
    static const uint32_t k_nib[16] = {
        0x00000000U, 0x1DB71064U, 0x3B6E20C8U, 0x26D930ACU,
        0x76DC4190U, 0x6B6B51F4U, 0x4DB26158U, 0x5005713CU,
        0xEDB88320U, 0xF00F9344U, 0xD6D6A3E8U, 0xCB61B38CU,
        0x9B64C2B0U, 0x86D3D2D4U, 0xA00AE278U, 0xBDBDF21CU
    };
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        crc = (crc >> 4) ^ k_nib[crc & 0x0FU];
        crc = (crc >> 4) ^ k_nib[crc & 0x0FU];
    }
    return crc;
}

static inline size_t dijun_socperf_pkt_wire_len(const dijun_socperf_pkt_t *pkt)
{
    if (!pkt) {
        return 0U;
    }
    const size_t hdr = offsetof(dijun_socperf_pkt_t, u);
    if (pkt->msg_type == (uint16_t)DIJUN_SP_MSG_RES_BATCH) {
        if (pkt->item_count > DIJUN_SOCPERF_MAX_ITEMS) {
            return 0U;
        }
        return hdr + (size_t)pkt->item_count * sizeof(dijun_sp_res_item_t);
    }
    if (pkt->msg_type == (uint16_t)DIJUN_SP_MSG_SCENARIO) {
        if (pkt->scene_len >= DIJUN_SOCPERF_SCENE_STR_MAX) {
            return 0U;
        }
        return hdr + (size_t)pkt->scene_len + 1U;
    }
    return 0U;
}

static inline uint32_t dijun_socperf_pkt_compute_crc32(const dijun_socperf_pkt_t *pkt, size_t wire_len)
{
    if (!pkt || wire_len < offsetof(dijun_socperf_pkt_t, u) || wire_len > sizeof(*pkt)) {
        return 0U;
    }
    const uint8_t *raw = (const uint8_t *)pkt;
    const size_t crc_off = offsetof(dijun_socperf_pkt_t, crc32);
    const uint8_t zero4[4] = { 0U, 0U, 0U, 0U };
    uint32_t crc = 0xFFFFFFFFU;
    crc = dijun_socperf_crc32_update(crc, raw, crc_off);
    crc = dijun_socperf_crc32_update(crc, zero4, sizeof(zero4));
    if (wire_len > crc_off + 4U) {
        crc = dijun_socperf_crc32_update(crc, raw + crc_off + 4U, wire_len - (crc_off + 4U));
    }
    return ~crc;
}

static inline bool dijun_socperf_pkt_validate(const void *buf, size_t len)
{
    if (!buf || len < offsetof(dijun_socperf_pkt_t, u) || len > sizeof(dijun_socperf_pkt_t)) {
        return false;
    }
    dijun_socperf_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    memcpy(&pkt, buf, len);

    if (pkt.magic != DIJUN_SOCPERF_PROTO_MAGIC || pkt.version != DIJUN_SOCPERF_PROTO_VERSION) {
        return false;
    }
    if (pkt.sent_mono_ms == 0ULL) {
        return false;
    }
    size_t expected = dijun_socperf_pkt_wire_len(&pkt);
    if (expected == 0U || expected != len) {
        return false;
    }
    if (pkt.msg_type == (uint16_t)DIJUN_SP_MSG_RES_BATCH) {
        if (pkt.item_count == 0U || pkt.scene_len != 0U) {
            return false;
        }
        for (uint16_t i = 0; i < pkt.item_count; i++) {
            const dijun_sp_res_item_t *it = &pkt.u.items[i];
            if (it->res_id < 0 || it->res_id > 100000) {
                return false;
            }
            if (it->ttl_ms < 0 || it->ttl_ms > DIJUN_SOCPERF_MAX_TTL_MS) {
                return false;
            }
            if (it->reserved != 0) {
                return false;
            }
        }
    } else if (pkt.msg_type == (uint16_t)DIJUN_SP_MSG_SCENARIO) {
        if (pkt.item_count != 0U || pkt.scene_len == 0U || pkt.scene_len >= DIJUN_SOCPERF_SCENE_STR_MAX) {
            return false;
        }
        if (pkt.u.scene[pkt.scene_len] != '\0') {
            return false;
        }
        for (uint16_t i = 0; i < pkt.scene_len; i++) {
            unsigned char ch = (unsigned char)pkt.u.scene[i];
            if (ch < 0x20U || ch > 0x7EU) {
                return false;
            }
        }
    } else {
        return false;
    }
    uint32_t calc = dijun_socperf_pkt_compute_crc32(&pkt, expected);
    return (calc == pkt.crc32);
}

static inline bool dijun_sp_is_uclamp_res(int32_t res_id)
{
    return (res_id >= DIJUN_SP_RES_UCLAMP_ROOT && res_id <= DIJUN_SP_RES_UCLAMP_BOOST) ||
           (res_id >= DIJUN_SP_RES_UCLAMP_SELF_RENDER && res_id <= DIJUN_SP_RES_UCLAMP_GFX_NORMAL) ||
           (res_id >= DIJUN_SP_RES_UCLAMP_ROOT_CUST && res_id <= DIJUN_SP_RES_UCLAMP_GFX_NORMAL_CUST);
}

/*
 * Donor libsocperf_server.z.so semantics (verified in DoFreqActions 0x10f84 & ArbitrateCandidate 0x27f78):
 *   - Release/reset emits value == -1 (or INT32_MAX / <= 0 for uclamp) with endTime == INT64_MAX.
 *   - Persistent duration=0 / PerfRequestEx(onOff=true) boosts ALSO use endTime == INT64_MAX,
 *     but carry a positive value (> 0) and MUST NOT be misclassified as releases!
 */
static inline bool dijun_sp_is_release_entry(int32_t res_id, int64_t val, int64_t end_time_ms)
{
    (void)res_id;
    if (val == -1LL || val == (int64_t)INT32_MAX || val <= 0LL || end_time_ms <= 0LL) {
        return true;
    }
    return false;
}

static inline size_t dijun_libcxx_string_extract(const dijun_libcxx_string_t *s,
                                                 char *out_buf, size_t out_cap)
{
    if (!out_buf || out_cap == 0U) {
        return 0U;
    }
    out_buf[0] = '\0';
    if (!s) {
        return 0U;
    }
    const char *src = NULL;
    size_t slen = 0U;
    if ((s->u.s.size_tag & 1U) == 0U) {
        slen = (size_t)(s->u.s.size_tag >> 1U);
        if (slen > 22U) {
            return 0U;
        }
        src = s->u.s.data;
    } else {
        if (!s->u.l.data || s->u.l.size == 0U || s->u.l.size > 4096U) {
            return 0U;
        }
        slen = (size_t)s->u.l.size;
        src = s->u.l.data;
    }
    size_t copy_n = slen;
    if (copy_n >= out_cap) {
        copy_n = out_cap - 1U;
    }
    size_t out_len = 0U;
    for (size_t i = 0; i < copy_n; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '\0') {
            break;
        }
        if (ch >= 0x20U && ch <= 0x7EU) {
            out_buf[out_len++] = (char)ch;
        }
    }
    out_buf[out_len] = '\0';
    return out_len;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SOCPERF_PROTO_H */
