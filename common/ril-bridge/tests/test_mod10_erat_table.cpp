/* SPDX-License-Identifier: Apache-2.0
 * MOD10 WS-A Comprehensive Host Verification Suite (`test_mod10_erat_table.cpp`)
 * Runs under: Normal (-O2 -Wall -Wextra -Werror), ASan+UBSan+LSan, and TSan.
 *
 * Covers:
 *   1. Exact 34-entry OS4.0.5.0 libmtk-ril.so AT+ERAT table (.rodata @ 0x173bf4)
 *      and override tables (idx 31..33 -> (7,32)/(7,64)/(8,32) @ 0x173c7c/0x173c88)
 *   2. Exact 6-rule mtk_adjust_raf() (libmtkmipc-ril.so @ 0x2f5070..0x2f50e8)
 *   3. Exact 33-entry HarmonyOS 7.0 PreferredNetworkMode bijection + mode 0 AUTO
 *      (libtel_core_service.z.so @ 0x42830/0x42938), single-bit RAF collision checks,
 *      case 11 (LTE_EVDO_CDMA, NO NR), case 22 (+CDMA), has_nr CDMA distinction,
 *      and monotonic non-escalating fallback across all 34 ERAT entries
 *   4. Adversarial AT+ERAT? and AT+E5GOPT? parser checks (multiline, spaces,
 *      overflow, negatives, non-digits, trailing garbage, poisoned 1st line)
 *   5. Live POSIX PTY AtChannelEngine E2E (AT+ERAT, AT+ERAT?, AT+E5GOPT, AT+E5GOPT?,
 *      cross-slot in-call rejection err=54, CME 4 -> err=13, CME overflow)
 *   6. AIDL V3 AidlRadioV3Client coordinated state machine (tx=1/17/15/27/43/44 ->
 *      code=2/17/16/27/42/43), out-of-order completion, partial-failure rollback,
 *      code/slot spoofing, no silent error swallowing, SweepTimeouts dedup & rollback
 *   7. dijun_ril_vendor.c fail-closed checks (NULL/range, wire error passthrough,
 *      value0==0 preservation, g_at_mode E5GOPT 3-bit mask)
 *   8. MockSimEngine regression & U-4 modem-gpl2 optional canary IPC contract
 *   9. Multi-threaded Dual-SIM concurrent stress (TSan zero race, fd_delta == 0)
 */

#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <initializer_list>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

extern "C" {
#include "hril_dijun_abi.h"
const HRilOps *RilInitOps(const struct HRilReport *reportOps);
void DijunRilVendorShutdown(void);

struct MockTxRecord {
    char service[128];
    uint32_t tx;
    int32_t non_null_out;
    uint32_t flags;
    size_t in_size;
    uint8_t in_bytes[512];
};

void mock_binder_reset(void);
void mock_binder_register_service(const char *fq);
size_t mock_binder_tx_count(void);
const struct MockTxRecord *mock_binder_tx_at(size_t idx);
AParcel *mock_parcel_from_tx(size_t idx);
AParcel *mock_parcel_new(void);
void mock_parcel_free(AParcel *p);
void mock_parcel_rewind(AParcel *p);
int32_t AParcel_getDataPosition(const AParcel *p);
binder_status_t AParcel_setDataPosition(const AParcel *p, int32_t pos);
binder_status_t AParcel_writeInt32(AParcel *p, int32_t v);
binder_status_t AParcel_readInt32(const AParcel *p, int32_t *v);
binder_status_t AParcel_writeBool(AParcel *p, bool v);
binder_status_t AParcel_readBool(const AParcel *p, bool *v);
binder_status_t mock_binder_deliver_tx(AIBinder *b, transaction_code_t code, const AParcel *in);
void AIBinder_incStrong(AIBinder *b);
void AIBinder_decStrong(AIBinder *b);
}

#define TEST_ASSERT(cond, fmt, ...)                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "TEST_ASSERT FAILED (%s:%d): " fmt "\n",                       \
                    __FILE__, __LINE__, ##__VA_ARGS__);                                    \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

namespace {

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(d);
    return n - 1;
}

void remove_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de = nullptr;
    char child[512];
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st {};
        if (lstat(child, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                remove_tree_safe(child);
                (void)rmdir(child);
            } else {
                (void)unlink(child);
            }
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

bool make_work_dir(char *out, size_t cap)
{
    const char *base = getenv("MOD10_TEST_TMP");
    if (!base || !base[0]) {
        base = "${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/.build_tmp/mod10_wsa";
    }
    (void)mkdir(base, 0700);
    snprintf(out, cap, "%s/uXXXXXX", base);
    return mkdtemp(out) != nullptr;
}

struct dijun_sc_hdr40 make_ril_hdr(uint16_t opcode, uint32_t payload_len, uint32_t seq_id)
{
    struct dijun_sc_hdr40 h {};
    h.subsys = DIJUN_SC_SUBSYS_RIL;
    h.opcode = opcode;
    h.flags = DIJUN_SC_FLAG_REQ;
    h.seq_id = seq_id;
    h.payload_len = payload_len;
    return h;
}

bool recv_wire_pkt(int fd, struct dijun_sc_hdr40 *hdr_out, uint8_t *buf_out, size_t buf_cap, int timeout_ms = 1000)
{
    struct pollfd pfd {fd, POLLIN, 0};
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0 || !(pfd.revents & POLLIN)) return false;
    int rc = dijun_sc_recv(fd, hdr_out, buf_out, buf_cap, nullptr, nullptr);
    return rc == 0;
}

bool has_pending_wire_pkt(int fd, int wait_ms = 20)
{
    struct pollfd pfd {fd, POLLIN, 0};
    return poll(&pfd, 1, wait_ms) > 0 && (pfd.revents & POLLIN);
}

void write_resp_info(AParcel *p, int32_t resp_type, int32_t serial, int32_t err)
{
    (void)AParcel_writeInt32(p, 1);
    int32_t st = AParcel_getDataPosition(p);
    (void)AParcel_writeInt32(p, 0);
    (void)AParcel_writeInt32(p, resp_type);
    (void)AParcel_writeInt32(p, serial);
    (void)AParcel_writeInt32(p, err);
    int32_t end = AParcel_getDataPosition(p);
    (void)AParcel_setDataPosition(p, st);
    (void)AParcel_writeInt32(p, end - st);
    (void)AParcel_setDataPosition(p, end);
}

void register_aidl_services()
{
    const char *svcs[] = {
        "android.hardware.radio.modem.IRadioModem/slot1",
        "android.hardware.radio.modem.IRadioModem/slot2",
        "android.hardware.radio.sim.IRadioSim/slot1",
        "android.hardware.radio.sim.IRadioSim/slot2",
        "android.hardware.radio.network.IRadioNetwork/slot1",
        "android.hardware.radio.network.IRadioNetwork/slot2",
        "android.hardware.radio.data.IRadioData/slot1",
        "android.hardware.radio.data.IRadioData/slot2",
        "android.hardware.radio.voice.IRadioVoice/slot1",
        "android.hardware.radio.voice.IRadioVoice/slot2",
        "android.hardware.radio.messaging.IRadioMessaging/slot1",
        "android.hardware.radio.messaging.IRadioMessaging/slot2",
    };
    for (const char *s : svcs) mock_binder_register_service(s);
}

int read_tx_serial(size_t idx, int32_t *out_ser)
{
    AParcel *p = mock_parcel_from_tx(idx);
    if (!p) return -1;
    int rc = (AParcel_readInt32(p, out_ser) == 0) ? 0 : -1;
    mock_parcel_free(p);
    return rc;
}

int read_tx_dc_state(size_t idx, int32_t *out_ser, int32_t *out_state)
{
    const MockTxRecord *r = mock_binder_tx_at(idx);
    if (!r) return -1;
    AParcel *p = mock_parcel_from_tx(idx);
    if (!p) return -1;
    if (AParcel_readInt32(p, out_ser) != 0) {
        mock_parcel_free(p);
        return -1;
    }
    int32_t pos = AParcel_getDataPosition(p);
    if (r->in_size == static_cast<size_t>(pos) + 1u) {
        *out_state = static_cast<int8_t>(r->in_bytes[pos]);
        mock_parcel_free(p);
        return 0;
    }
    int32_t v = 0;
    if (AParcel_readInt32(p, &v) == 0) {
        *out_state = v;
        mock_parcel_free(p);
        return 0;
    }
    mock_parcel_free(p);
    return -1;
}

int read_tx_n1_enable(size_t idx, int32_t *out_ser, bool *out_en)
{
    AParcel *p = mock_parcel_from_tx(idx);
    if (!p) return -1;
    bool en = false;
    int rc = (AParcel_readInt32(p, out_ser) == 0 && AParcel_readBool(p, &en) == 0) ? 0 : -1;
    mock_parcel_free(p);
    if (rc == 0) *out_en = en;
    return rc;
}

/* ============================================================================
 * 1. Exact 34-entry AT+ERAT table & override verification
 * ============================================================================ */
int test_erat_34_table_exact()
{
    /* Reference copied verbatim from evidence/01d_mtk_erat_rodata_table.txt (.rodata @ 0x173bf4) */
    struct RefEntry {
        uint32_t raf;
        int32_t mode;
        int32_t act_norm;
        int32_t act_gcf;
    };
    const RefEntry ref[34] = {
        {0x010006u,  0,   0,  0}, {0x028e08u,  1,   0,  0}, {0x038e0eu,  2,   0,  0},
        {0x084000u,  3,   4,  0}, {0x094006u,  4,   4,  0}, {0x0ace08u,  5,   4,  0},
        {0x0bce0eu,  6,   4,  0}, {0x0031f0u,  7,   0,  0}, {0x0131f6u,  8,   0,  0},
        {0x02bff8u,  9,   0,  0}, {0x03bffeu, 10,   0,  0}, {0x0871f0u, 11,   4,  0},
        {0x0971f6u, 12,   4,  0}, {0x0afff8u, 13,   4,  0}, {0x0bfffeu, 14,   4,  0},
        {0x100000u, 15, 128,  0}, {0x110006u, 16, 128,  0}, {0x128e08u, 17, 128,  0},
        {0x138e0eu, 18, 128,  0}, {0x184000u, 19, 128,  0}, {0x194006u, 20, 128,  0},
        {0x1ace08u, 21, 128,  0}, {0x1bce0eu, 22, 128,  0}, {0x1031f0u, 23, 128,  0},
        {0x1131f6u, 24, 128,  0}, {0x12bff8u, 25, 128,  0}, {0x13bffeu, 26, 128,  0},
        {0x1871f0u, 27, 128,  0}, {0x1971f6u, 28, 128,  0}, {0x1afff8u, 29, 128,  0},
        {0x1bfffeu, 30, 128,  0},
        {0x000070u,  7,  32, 32}, /* idx 31 override @ 0x173c7c/0x173c88 */
        {0x003180u,  7,  64, 64}, /* idx 32 override @ 0x173c7c/0x173c88 */
        {0x010076u,  8,  32, 32}, /* idx 33 override @ 0x173c7c/0x173c88 */
    };
    TEST_ASSERT(kMtkEratTableSize == 34u, "table size != 34");
    for (int i = 0; i < 34; ++i) {
        TEST_ASSERT(kMtkEratRafTable[i] == ref[i].raf,
                    "idx=%d raf=0x%x != 0x%x", i, kMtkEratRafTable[i], ref[i].raf);
        int32_t m = -1, a = -1, rev_raf = 0;
        TEST_ASSERT(mtk_raf_to_erat(static_cast<int32_t>(ref[i].raf), &m, &a, true),
                    "forward fail idx=%d", i);
        TEST_ASSERT(m == ref[i].mode && a == ref[i].act_norm,
                    "idx=%d got (%d,%d) want (%d,%d)", i, m, a, ref[i].mode, ref[i].act_norm);
        TEST_ASSERT(mtk_erat_to_raf(m, a, &rev_raf), "reverse fail idx=%d (%d,%d)", i, m, a);
        TEST_ASSERT(static_cast<uint32_t>(rev_raf) == ref[i].raf,
                    "reverse mismatch idx=%d got 0x%x want 0x%x", i, rev_raf, ref[i].raf);

        int32_t mg = -1, ag = -1;
        TEST_ASSERT(mtk_raf_to_erat(static_cast<int32_t>(ref[i].raf), &mg, &ag, false),
                    "gcf forward fail idx=%d", i);
        TEST_ASSERT(mg == ref[i].mode && ag == ref[i].act_gcf,
                    "gcf idx=%d got (%d,%d) want (%d,%d)", i, mg, ag, ref[i].mode, ref[i].act_gcf);
    }

    /* Invalid reverse tuples (including raw 31..33 which must come via (7,32)/(7,64)/(8,32)) */
    int32_t dummy = 0;
    const int32_t bad_pairs[][2] = {
        {-1, 0}, {0, -1}, {7, -32}, {31, 0}, {32, 0}, {33, 0}, {34, 0},
        {255, 0}, {INT32_MAX, 0}, {INT32_MIN, 0}, {0, INT32_MIN},
    };
    for (const auto &bp : bad_pairs) {
        TEST_ASSERT(!mtk_erat_to_raf(bp[0], bp[1], &dummy),
                    "bad pair (%d,%d) unexpectedly accepted", bp[0], bp[1]);
    }

    /* Invalid forward RAFs */
    const int32_t bad_rafs[] = {
        0, 1, 0x013186, (1 << 18), (1 << 21), (1 << 25), -1, INT32_MIN, INT32_MAX,
        kRafT800Full5g | (1 << 18), kRafGsmMask | 1,
    };
    for (int32_t br : bad_rafs) {
        int32_t m = 0, a = 0;
        TEST_ASSERT(!mtk_raf_to_erat(br, &m, &a, true), "bad raf 0x%x unexpectedly accepted", br);
    }
    return 0;
}

/* ============================================================================
 * 2. adjustRaf() 6-rule verification
 * ============================================================================ */
int test_adjust_raf_rules()
{
    /* Rule 1: GSM */
    for (int b : {1, 2, 16}) {
        TEST_ASSERT(mtk_adjust_raf(1 << b) == 0x010006, "rule1 bit %d", b);
    }
    /* Rule 2: 3G WCDMA/TDS */
    for (int b : {3, 9, 10, 11, 15, 17}) {
        TEST_ASSERT(mtk_adjust_raf(1 << b) == 0x028e08, "rule2 bit %d", b);
    }
    /* Rule 3: CDMA 1x (must NOT pull EVDO) */
    for (int b : {4, 5, 6}) {
        TEST_ASSERT(mtk_adjust_raf(1 << b) == 0x000070, "rule3 bit %d", b);
    }
    /* Rule 4: EVDO (must NOT pull CDMA 1x) */
    for (int b : {7, 8, 12, 13}) {
        TEST_ASSERT(mtk_adjust_raf(1 << b) == 0x003180, "rule4 bit %d", b);
    }
    /* Rule 5: LTE */
    for (int b : {14, 19}) {
        TEST_ASSERT(mtk_adjust_raf(1 << b) == 0x084000, "rule5 bit %d", b);
    }
    /* Rule 6: 3G/4G/5G + any CDMA/EVDO merges full 0x0031f0 */
    TEST_ASSERT(mtk_adjust_raf((1 << 3) | (1 << 4)) == 0x02bff8, "rule6 UMTS+IS95A");
    TEST_ASSERT(mtk_adjust_raf((1 << 17) | (1 << 7)) == 0x02bff8, "rule6 TDS+EVDO_0");
    TEST_ASSERT(mtk_adjust_raf((1 << 14) | (1 << 6)) == 0x0871f0, "rule6 LTE+1xRTT");
    TEST_ASSERT(mtk_adjust_raf((1 << 19) | (1 << 13)) == 0x0871f0, "rule6 LTE_CA+EHRPD");
    TEST_ASSERT(mtk_adjust_raf((1 << 20) | (1 << 5)) == 0x1031f0, "rule6 NR+IS95B");
    TEST_ASSERT(mtk_adjust_raf((1 << 20) | (1 << 12)) == 0x1031f0, "rule6 NR+EVDO_B");
    /* Negative rule 6: GSM only + CDMA1x stays 0x010076 (idx 33 -> (8,32)), NO EVDO merged */
    TEST_ASSERT(mtk_adjust_raf((1 << 1) | (1 << 4)) == 0x010076, "rule6neg GSM+IS95A");
    /* Negative rule 6: GSM only + EVDO stays 0x013186 (no CDMA1x merged, unsupported in ERAT) */
    TEST_ASSERT(mtk_adjust_raf((1 << 16) | (1 << 7)) == 0x013186, "rule6neg GSM+EVDO_0");

    /* Idempotence & boundary values (zero UBSan shift/overflow) */
    for (uint32_t i = 0; i < kMtkEratTableSize; ++i) {
        int32_t r = static_cast<int32_t>(kMtkEratRafTable[i]);
        TEST_ASSERT(mtk_adjust_raf(r) == r, "table entry %u not fixed point", i);
    }
    for (int32_t v : {0, 1, -1, INT32_MIN, INT32_MAX, 0x09ce0e, 0x19fffe}) {
        int32_t a1 = mtk_adjust_raf(v);
        TEST_ASSERT(mtk_adjust_raf(a1) == a1, "non-idempotent for 0x%x", v);
    }
    return 0;
}

/* ============================================================================
 * 3. OHOS PreferredNetworkMode <-> Android RAF bijection & safety
 * ============================================================================ */
int test_ohos_pref_mode_mapping()
{
    /* All 33 concrete modes (1..22, 31..41) must round-trip exactly AND map into 34-entry ERAT */
    for (int32_t m = 1; m <= 41; ++m) {
        bool valid = (m <= 22) || (m >= 31);
        int32_t raf = ohos_pref_mode_to_android_raf(m);
        if (!valid) {
            TEST_ASSERT(raf == 0, "gap mode %d must return raf=0, got 0x%x", m, raf);
            continue;
        }
        TEST_ASSERT(raf != 0, "valid mode %d returned raf=0", m);
        int32_t back = android_raf_to_ohos_pref_mode(raf);
        TEST_ASSERT(back == m, "mode %d -> raf 0x%x -> %d (not bijective)", m, raf, back);

        int32_t em = -1, ea = -1, rev_raf = 0;
        TEST_ASSERT(mtk_raf_to_erat(raf, &em, &ea), "mode %d raf 0x%x missed ERAT table", m, raf);
        TEST_ASSERT(mtk_erat_to_raf(em, ea, &rev_raf), "mode %d ERAT (%d,%d) reverse fail", m, em, ea);
        int32_t back_erat = android_raf_to_ohos_pref_mode(rev_raf);
        TEST_ASSERT(back_erat > 0, "mode %d ERAT reverse hit %d (never 0/neg)", m, back_erat);
        bool in_nr  = (raf & kRafNrMask) != 0;
        bool in_lte = (raf & kRafLteMask) != 0;
        int32_t back_raf = ohos_pref_mode_to_android_raf(back_erat);
        TEST_ASSERT(((back_raf & kRafNrMask) != 0) == in_nr, "mode %d changed NR across ERAT!", m);
        TEST_ASSERT(((back_raf & kRafLteMask) != 0) == in_lte, "mode %d changed LTE across ERAT!", m);
    }

    /* Mode 0 (AUTO) -> kRafT800Full5g (0x1bce0e) -> AT+ERAT=22,128 -> 40 */
    TEST_ASSERT(ohos_pref_mode_to_android_raf(0) == 0x1bce0e, "mode 0 raf");
    int32_t em = 0, ea = 0;
    TEST_ASSERT(mtk_raf_to_erat(ohos_pref_mode_to_android_raf(0), &em, &ea) && em == 22 && ea == 128, "mode 0 ERAT");

    /* Explicit bug fixes from audit */
    /* (a) Single-bit RAFs MUST NOT collide with OHOS enum 0..41 */
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0) == -1, "raf 0 -> -1");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(1) == -1, "raf UNKNOWN(1) -> -1");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(2) == 1, "GPRS(2) -> GSM(1)");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(4) == 1, "EDGE(4) -> GSM(1)");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(8) == 2, "UMTS(8) -> WCDMA(2)");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(16) == 7, "IS95A(16) -> CDMA(7)");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(32) == 7, "IS95B(32) -> CDMA(7)");
    for (int32_t r = 2; r <= 41; ++r) {
        int32_t mo = android_raf_to_ohos_pref_mode(r);
        TEST_ASSERT(mo >= 1 && mo <= 10, "low raf %d escalated to mode %d!", r, mo);
    }

    /* (b) case 11 = LTE_EVDO_CDMA (NO NR!) */
    TEST_ASSERT(ohos_pref_mode_to_android_raf(11) == 0x0871f0, "mode 11 must be 0x0871f0");
    TEST_ASSERT((ohos_pref_mode_to_android_raf(11) & kRafNrMask) == 0, "mode 11 must NOT contain NR");
    TEST_ASSERT(mtk_raf_to_erat(ohos_pref_mode_to_android_raf(11), &em, &ea) && em == 11 && ea == 4, "mode 11 ERAT");

    /* (c) case 22 includes kRafCdmaMask -> 0x0bfffe -> AT+ERAT=14,4 */
    TEST_ASSERT(ohos_pref_mode_to_android_raf(22) == 0x0bfffe, "mode 22 must include CDMA");
    TEST_ASSERT(mtk_raf_to_erat(ohos_pref_mode_to_android_raf(22), &em, &ea) && em == 14 && ea == 4, "mode 22 ERAT");

    /* (d) has_nr distinguishes has_cdma (40 vs 41 with TDS, 34 vs 36 without TDS, 32 vs 35 without 3G/2G) */
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x1bce0e) == 40, "0x1bce0e -> 40");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x1bfffe) == 41, "0x1bfffe -> 41");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x19ce0e) == 34, "0x19ce0e -> 34");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x19fffe) == 36, "0x19fffe -> 36");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x184000) == 32, "0x184000 -> 32");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x1871f0) == 35, "0x1871f0 -> 35");

    /* (e) 2G/3G/CDMA never fall back to 0 (AUTO/5G) and never silently turn into 4G */
    TEST_ASSERT(ohos_pref_mode_to_android_raf(1) == 0x010006, "mode 1 GSM");
    TEST_ASSERT(ohos_pref_mode_to_android_raf(2) == 0x008e08, "mode 2 WCDMA");
    TEST_ASSERT(ohos_pref_mode_to_android_raf(6) == 0x018e0e, "mode 6 WCDMA_GSM");
    TEST_ASSERT(ohos_pref_mode_to_android_raf(7) == 0x000070, "mode 7 CDMA");
    TEST_ASSERT(ohos_pref_mode_to_android_raf(8) == 0x003180, "mode 8 EVDO");
    TEST_ASSERT(ohos_pref_mode_to_android_raf(9) == 0x0031f0, "mode 9 EVDO_CDMA");

    /* (f) All 34 MTK ERAT entries reverse-map strictly monotonically (no invented tech, never 0) */
    for (uint32_t i = 0; i < kMtkEratTableSize; ++i) {
        int32_t r = static_cast<int32_t>(kMtkEratRafTable[i]);
        int32_t mo = android_raf_to_ohos_pref_mode(r);
        TEST_ASSERT((mo >= 1 && mo <= 22) || (mo >= 31 && mo <= 41),
                    "erat idx=%u -> invalid mode %d", i, mo);
        int32_t out_r = ohos_pref_mode_to_android_raf(mo);
        TEST_ASSERT((out_r & ~r) == 0,
                    "erat idx=%u (0x%x) escalated to mode %d (0x%x)!", i, r, mo, out_r);
    }

    /* (g) Out-of-range modes return 0 */
    for (int32_t bad : {INT32_MIN, -100, -1, 23, 24, 30, 42, 100, INT32_MAX}) {
        TEST_ASSERT(ohos_pref_mode_to_android_raf(bad) == 0, "bad mode %d accepted", bad);
    }

    /* (h) Exhaustive check across all 127 non-empty tech_bits combinations:
     *     strictly non-escalating (w.r.t. adjustRaf rule 6), never 0, and maximal subset */
    for (uint8_t raw_tb = 1u; raw_tb < 128u; ++raw_tb) {
        int32_t r = 0;
        if (raw_tb & kTbGsm)     r |= kRafGsmMask;
        if (raw_tb & kTbCdma1x)  r |= kRafCdma1xMask;
        if (raw_tb & kTbEvdo)    r |= kRafEvdoMask;
        if (raw_tb & kTbWcdma)   r |= kRafWcdmaMask;
        if (raw_tb & kTbTdscdma) r |= kRafTdscdmaMask;
        if (raw_tb & kTbLte)     r |= kRafLteMask;
        if (raw_tb & kTbNr)      r |= kRafNrMask;
        int32_t mo = android_raf_to_ohos_pref_mode(r);
        TEST_ASSERT((mo >= 1 && mo <= 22) || (mo >= 31 && mo <= 41),
                    "raw_tb=0x%x -> invalid mode %d", raw_tb, mo);
        int32_t eff_r = r;
        if ((raw_tb & (kTbWcdma | kTbTdscdma | kTbLte | kTbNr)) != 0u && (raw_tb & kTbCdmaAll) != 0u) {
            eff_r |= kRafCdmaMask;
        }
        int32_t out_r = ohos_pref_mode_to_android_raf(mo);
        TEST_ASSERT((out_r & ~eff_r) == 0,
                    "raw_tb=0x%x (eff 0x%x) escalated to mode %d (0x%x)", raw_tb, eff_r, mo, out_r);
    }
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x1b71f6) == 38, "0x1b71f6 maximal subset must be 38");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x0b71f6) == 18, "0x0b71f6 maximal subset must be 18");
    TEST_ASSERT(android_raf_to_ohos_pref_mode(0x0331f6) == 14, "0x0331f6 maximal subset must be 14");

    /* (i) map_radio_error_to_hril never swallows negative error codes as SUCCESS */
    for (int32_t neg : {INT32_MIN, -42, -1}) {
        TEST_ASSERT(map_radio_error_to_hril(neg) == kHrilErrGenericFailure,
                    "negative radio_err %d swallowed as %d", neg, map_radio_error_to_hril(neg));
    }
    TEST_ASSERT(map_radio_error_to_hril(0) == kHrilErrSuccess, "radio_err 0");
    TEST_ASSERT(map_radio_error_to_hril(13) == kRilErrModeNotSupported, "radio_err 13");
    TEST_ASSERT(map_radio_error_to_hril(54) == kRilErrOperationNotAllowed, "radio_err 54");
    return 0;
}

/* ============================================================================
 * 4. Adversarial AT+ERAT? and AT+E5GOPT? parser + mask suite
 * ============================================================================ */
int test_at_parsers_and_e5gopt_masks()
{
    int32_t mask = -1, mode = -1;
    const int32_t fwd[4] = {1, 5, 3, 7};
    for (int32_t m = 0; m <= 3; ++m) {
        TEST_ASSERT(ohos_nr_mode_to_mtk_e5gopt_mask(m, &mask) && mask == fwd[m],
                    "e5gopt fwd %d -> %d", m, mask);
        TEST_ASSERT(mtk_e5gopt_mask_to_ohos_nr_mode(mask, &mode) && mode == m,
                    "e5gopt rev %d -> %d", mask, mode);
    }
    for (int32_t bad : {INT32_MIN, -1, 4, 5, 7, 99, INT32_MAX}) {
        TEST_ASSERT(!ohos_nr_mode_to_mtk_e5gopt_mask(bad, &mask), "bad nr mode %d", bad);
    }
    const int32_t rev8[8] = {0, 0, 2, 2, 1, 1, 3, 3};
    for (int32_t k = 0; k <= 7; ++k) {
        TEST_ASSERT(mtk_e5gopt_mask_to_ohos_nr_mode(k, &mode) && mode == rev8[k],
                    "e5gopt mask %d -> %d want %d", k, mode, rev8[k]);
    }
    for (int32_t bad : {INT32_MIN, -1, 8, 9, 255, INT32_MAX}) {
        TEST_ASSERT(!mtk_e5gopt_mask_to_ohos_nr_mode(bad, &mode), "bad mask %d", bad);
    }

    int32_t rm = -1, pr = -1;
    TEST_ASSERT(parse_erat_at_response("+ERAT: 6,2,22,128\r\nOK\r\n", &rm, &pr) && rm == 22 && pr == 128, "erat basic");
    TEST_ASSERT(parse_erat_at_response("AT+ERAT?\r\n+CREG: 1\r\n \t +ERAT:  0 , 1 , 7 , 32 \t \r\nOK\r\n", &rm, &pr) &&
                rm == 7 && pr == 32, "erat multiline spaces");
    TEST_ASSERT(parse_erat_at_response("+ERAT:6,2,14,4", &rm, &pr) && rm == 14 && pr == 4, "erat compact");
    TEST_ASSERT(parse_erat_at_response("+ERAT: 6,2,22,128,0,1\n", &rm, &pr) && rm == 22 && pr == 128, "erat ext ints");

    const char *bad_erat[] = {
        nullptr, "", "\r\nOK\r\n", "FOO+ERAT: 6,2,22,128",
        "+ERAT:", "+ERAT:   ", "+ERAT: 6,2,22", "+ERAT: 6,,22,128",
        "+ERAT: -1,2,22,128", "+ERAT: 6,-2,22,128", "+ERAT: 6,2,-1,0", "+ERAT: 6,2,22,-4",
        "+ERAT: +6,2,22,128", "+ERAT: 6,2,2147483648,0", "+ERAT: 6,2,9999999999999999999999,0",
        "+ERAT: 6,2,0x16,128", "+ERAT: 6,2,22a,128", "+ERAT: 6,2,22,128xyz",
        "+ERAT: 6,2,22,128,", "+ERAT: 6,2,22,128,abc", "+ERAT: 6,2,22,128,-1",
        "+ERAT: bad\r\n+ERAT: 6,2,22,128\r\n", /* Poisoned first line must fail-closed */
    };
    for (const char *s : bad_erat) {
        TEST_ASSERT(!parse_erat_at_response(s, &rm, &pr), "bad erat accepted: '%s'", s ? s : "(null)");
    }

    TEST_ASSERT(parse_e5gopt_at_response("+E5GOPT: 5\r\nOK\r\n", &mask) && mask == 5, "e5gopt basic");
    TEST_ASSERT(parse_e5gopt_at_response("AT+E5GOPT?\r\n  \t+E5GOPT: \t7  \nOK\n", &mask) && mask == 7, "e5gopt spaces");
    TEST_ASSERT(parse_e5gopt_at_response("+E5GOPT:0", &mask) && mask == 0, "e5gopt zero");
    const char *bad_e5g[] = {
        nullptr, "", "OK\r\n", "X+E5GOPT: 5", "+E5GOPT:", "+E5GOPT:   ",
        "+E5GOPT: -1", "+E5GOPT: +5", "+E5GOPT: 8", "+E5GOPT: 255",
        "+E5GOPT: 2147483648", "+E5GOPT: 99999999999999999999",
        "+E5GOPT: 0x5", "+E5GOPT: 5a", "+E5GOPT: 5,1", "+E5GOPT: 5,",
        "+E5GOPT: bad\r\n+E5GOPT: 5\r\n",
    };
    for (const char *s : bad_e5g) {
        TEST_ASSERT(!parse_e5gopt_at_response(s, &mask), "bad e5gopt accepted: '%s'", s ? s : "(null)");
    }
    return 0;
}

/* ============================================================================
 * 5. Live POSIX PTY AtChannelEngine E2E tests
 * ============================================================================ */
struct FakeModemPty {
    int master_fd = -1;
    char slave_path[128]{};
    pthread_t th{};
    bool started = false;
    std::atomic<bool> stop{false};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    char last_cmd[128]{};
    int cmd_count = 0;
    char next_reply[256] = "OK\r\n";

    bool Start()
    {
        master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        if (master_fd < 0) return false;
        if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
            close(master_fd);
            master_fd = -1;
            return false;
        }
        if (ptsname_r(master_fd, slave_path, sizeof(slave_path)) != 0) {
            close(master_fd);
            master_fd = -1;
            return false;
        }
        struct termios tio {};
        if (tcgetattr(master_fd, &tio) == 0) {
            cfmakeraw(&tio);
            (void)tcsetattr(master_fd, TCSANOW, &tio);
        }
        stop.store(false);
        if (pthread_create(&th, nullptr, thread_fn, this) != 0) {
            close(master_fd);
            master_fd = -1;
            return false;
        }
        started = true;
        return true;
    }

    void SetReply(const char *reply)
    {
        pthread_mutex_lock(&mu);
        snprintf(next_reply, sizeof(next_reply), "%s", reply);
        pthread_mutex_unlock(&mu);
    }

    int GetCmdCount(char *out_last, size_t cap)
    {
        pthread_mutex_lock(&mu);
        int c = cmd_count;
        if (out_last && cap > 0) {
            snprintf(out_last, cap, "%s", last_cmd);
        }
        pthread_mutex_unlock(&mu);
        return c;
    }

    void Stop()
    {
        stop.store(true);
        if (started) {
            pthread_join(th, nullptr);
            started = false;
        }
        if (master_fd >= 0) {
            close(master_fd);
            master_fd = -1;
        }
    }

    static void *thread_fn(void *arg)
    {
        auto *self = static_cast<FakeModemPty *>(arg);
        char line[256]{};
        size_t len = 0;
        while (!self->stop.load()) {
            struct pollfd pfd {self->master_fd, POLLIN, 0};
            int pr = poll(&pfd, 1, 20);
            if (pr <= 0 || !(pfd.revents & POLLIN)) continue;
            char ch[64];
            ssize_t rn = read(self->master_fd, ch, sizeof(ch));
            if (rn <= 0) continue;
            for (ssize_t i = 0; i < rn; ++i) {
                char c = ch[i];
                if (c == '\r' || c == '\n') {
                    if (len == 0) continue;
                    line[len] = '\0';
                    char rep[256]{};
                    pthread_mutex_lock(&self->mu);
                    if (strncmp(line, "AT+ERAT", 7) == 0 || strncmp(line, "AT+E5GOPT", 9) == 0) {
                        snprintf(self->last_cmd, sizeof(self->last_cmd), "%s", line);
                        self->cmd_count++;
                        snprintf(rep, sizeof(rep), "%s", self->next_reply);
                    } else {
                        snprintf(rep, sizeof(rep), "OK\r\n");
                    }
                    pthread_mutex_unlock(&self->mu);
                    size_t rlen = strlen(rep);
                    size_t off = 0;
                    while (off < rlen && !self->stop.load()) {
                        ssize_t w = write(self->master_fd, rep + off, rlen - off);
                        if (w > 0) off += static_cast<size_t>(w);
                        else usleep(1000);
                    }
                    len = 0;
                } else if (len + 1 < sizeof(line)) {
                    line[len++] = c;
                }
            }
        }
        return nullptr;
    }
};

int test_at_channel_engine_e2e()
{
    FakeModemPty modem;
    TEST_ASSERT(modem.Start(), "start PTY modem");

    int sv[2] = {-1, -1};
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    BridgeHub hub;
    AtChannelEngine at(&hub);
    at.SetSkipImsAtInit(true);
    TEST_ASSERT(at.pref_net_[0] == 34 && at.pref_net_[1] == 34,
                "initial pref_net_ must be 34 (canonical T800 0x1bce0e readback), got %d/%d",
                at.pref_net_[0], at.pref_net_[1]);
    TEST_ASSERT(at.TryOpen(modem.slave_path), "AtChannelEngine::TryOpen");

    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE]{};
    char last[128]{};

    /* SET_PREFERRED_NETWORK matrix */
    struct Case { int32_t mode; const char *expect_cmd; };
    const Case cases[] = {
        {40, "AT+ERAT=22,128"}, {41, "AT+ERAT=30,128"}, {36, "AT+ERAT=30,128"},
        {34, "AT+ERAT=22,128"}, {32, "AT+ERAT=19,128"}, {31, "AT+ERAT=15,128"},
        {22, "AT+ERAT=14,4"},   {20, "AT+ERAT=6,4"},    {12, "AT+ERAT=14,4"},
        {11, "AT+ERAT=11,4"},   {5,  "AT+ERAT=6,4"},    {3,  "AT+ERAT=3,4"},
        {1,  "AT+ERAT=0,0"},    {2,  "AT+ERAT=1,0"},    {6,  "AT+ERAT=2,0"},
        {7,  "AT+ERAT=7,32"},   {8,  "AT+ERAT=7,64"},   {9,  "AT+ERAT=7,0"},
        {0,  "AT+ERAT=22,128"},
    };
    uint32_t seq = 10;
    for (const Case &c : cases) {
        modem.SetReply("OK\r\n");
        int before = modem.GetCmdCount(last, sizeof(last));
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 411, c.mode};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch set %d", c.mode);
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv set %d", c.mode);
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 0, "set %d err=%d", c.mode, rb.hril_error);
        int after = modem.GetCmdCount(last, sizeof(last));
        TEST_ASSERT(after == before + 1 && strcmp(last, c.expect_cmd) == 0,
                    "mode %d sent '%s' want '%s'", c.mode, last, c.expect_cmd);
        TEST_ASSERT(at.pref_net_[0] == c.mode, "pref_net_[0] not updated to %d", c.mode);
    }

    /* Invalid OHOS mode rejected without AT tx */
    {
        int before = modem.GetCmdCount(last, sizeof(last));
        struct dijun_ril_req_base req {0, 99, 411, 25};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch bad mode");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv bad mode");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidParameter, "expected err 2, got %d", rb.hril_error);
        TEST_ASSERT(modem.GetCmdCount(last, sizeof(last)) == before, "must not send AT on bad mode");
    }

    /* Cross-slot active voice call rejection -> err 54 (slot 0 CS blocks slot 1; slot 1 IMS blocks slot 0) */
    {
        pthread_mutex_lock(&at.io_mu_);
        at.pref_net_[0] = 40;
        at.pref_net_[1] = 40;
        at.call_active_[0] = true;
        pthread_mutex_unlock(&at.io_mu_);

        int before = modem.GetCmdCount(last, sizeof(last));
        for (int32_t sl : {0, 1}) {
            struct dijun_ril_req_base req {sl, 100 + sl, 411, 20};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
            TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch incall");
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv incall");
            struct dijun_ril_resp_base rb {};
            memcpy(&rb, rbuf, sizeof(rb));
            TEST_ASSERT(rb.hril_error == 54, "slot %d in-call CS expected err 54, got %d", sl, rb.hril_error);
        }
        TEST_ASSERT(modem.GetCmdCount(last, sizeof(last)) == before, "AT sent during CS call!");
        TEST_ASSERT(at.pref_net_[0] == 40 && at.pref_net_[1] == 40, "pref_net mutated during CS call!");

        pthread_mutex_lock(&at.io_mu_);
        at.call_active_[0] = false;
        at.ims_call_active_[1] = true;
        pthread_mutex_unlock(&at.io_mu_);

        struct dijun_ril_req_base req {0, 102, 411, 3};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch ims incall");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv ims incall");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 54, "slot 0 blocked by slot 1 IMS call expected 54, got %d", rb.hril_error);
        TEST_ASSERT(modem.GetCmdCount(last, sizeof(last)) == before, "AT sent during IMS call!");

        pthread_mutex_lock(&at.io_mu_);
        at.ims_call_active_[1] = false;
        pthread_mutex_unlock(&at.io_mu_);
    }

    /* CME ERROR: 4 -> err 13; CME overflow 4294967300 -> err 1 (NOT 13!); plain ERROR -> err 1 */
    {
        modem.SetReply("+CME ERROR: 4\r\n");
        struct dijun_ril_req_base req {0, 200, 411, 20};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch cme4");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv cme4");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 13, "CME 4 expected err 13, got %d", rb.hril_error);
        TEST_ASSERT(at.pref_net_[0] == 40, "pref_net mutated on CME 4!");

        modem.SetReply("+CME ERROR: 4294967300\r\n");
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch cme ovf");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv cme ovf");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrGenericFailure, "CME overflow expected err 1, got %d", rb.hril_error);

        modem.SetReply("ERROR\r\n");
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch error");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv error");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrGenericFailure, "ERROR expected err 1, got %d", rb.hril_error);
    }

    /* GET_PREFERRED_NETWORK via AT+ERAT? */
    {
        struct GetCase { const char *reply; int32_t err; int32_t val; };
        const GetCase gcs[] = {
            {"+ERAT: 6,2,22,128\r\nOK\r\n", 0, 34},
            {"+ERAT: 6,2,30,128\r\nOK\r\n", 0, 41},
            {"+ERAT: 2,2,14,4\r\nOK\r\n",   0, 22},
            {"+ERAT: 2,2,6,4\r\nOK\r\n",    0, 5},
            {"+ERAT: 2,2,2,0\r\nOK\r\n",    0, 6},
            {"+ERAT: 2,2,11,4\r\nOK\r\n",   0, 11},
            {"+ERAT: 0,1,0,0\r\nOK\r\n",    0, 1},
            {"+ERAT: 0,0,7,32\r\nOK\r\n",   0, 7},
            {"+ERAT: 0,0,7,64\r\nOK\r\n",   0, 8},
            {"+ERAT: 0,0,8,32\r\nOK\r\n",   0, 7},
            {"+ERAT: 6,2,31,0\r\nOK\r\n",   kHrilErrInvalidResponse, 0},
            {"+ERAT: 6,2,bad,0\r\nOK\r\n",  kHrilErrInvalidResponse, 0},
            {"+CME ERROR: 4\r\n",           13, 0},
            {"ERROR\r\n",                   kHrilErrGenericFailure, 0},
        };
        for (const GetCase &g : gcs) {
            modem.SetReply(g.reply);
            struct dijun_ril_req_base req {0, 300, 410, 0};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(req), seq++);
            TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch get");
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv get");
            struct dijun_ril_scalar_msg sm {};
            memcpy(&sm, rbuf, sizeof(sm));
            TEST_ASSERT(sm.base.hril_error == g.err, "reply '%s' err=%d want %d", g.reply, sm.base.hril_error, g.err);
            if (g.err == 0) {
                TEST_ASSERT(sm.value0 == g.val && at.pref_net_[0] == g.val,
                            "reply '%s' val=%d want %d", g.reply, sm.value0, g.val);
            }
        }
    }

    /* SET/GET_NR_OPTION_MODE via AT+E5GOPT=%d and AT+E5GOPT? */
    {
        const struct { int32_t m; const char *cmd; } ncs[] = {
            {1, "AT+E5GOPT=5"}, {2, "AT+E5GOPT=3"}, {3, "AT+E5GOPT=7"}, {0, "AT+E5GOPT=1"},
        };
        for (const auto &nc : ncs) {
            modem.SetReply("OK\r\n");
            struct dijun_ril_scalar_msg req {};
            req.base = {1, 400, 430, nc.m};
            req.value0 = nc.m;
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
            TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch e5g set");
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv e5g set");
            struct dijun_ril_resp_base rb {};
            memcpy(&rb, rbuf, sizeof(rb));
            (void)modem.GetCmdCount(last, sizeof(last));
            TEST_ASSERT(rb.hril_error == 0 && strcmp(last, nc.cmd) == 0 && at.nr_option_mode_[1] == nc.m,
                        "mode %d sent '%s' err=%d cached=%d", nc.m, last, rb.hril_error, at.nr_option_mode_[1]);
        }

        /* Failure must NOT overwrite nr_option_mode_[1] (currently 0) */
        modem.SetReply("+CME ERROR: 4\r\n");
        struct dijun_ril_req_base req {1, 405, 430, 3};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch e5g cme4");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv e5g cme4");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 13 && at.nr_option_mode_[1] == 0, "e5gopt cme4 leaked/mutated");

        /* Invalid mode rejected with err 2 */
        req.arg0 = 4;
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch e5g bad");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv e5g bad");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidParameter && at.nr_option_mode_[1] == 0, "e5gopt bad mode");

        /* GET_NR_OPTION_MODE valid + malformed + error */
        const struct { const char *rep; int32_t err; int32_t want; } ng[] = {
            {"+E5GOPT: 5\r\nOK\r\n", 0, 1},
            {"+E5GOPT: 3\r\nOK\r\n", 0, 2},
            {"+E5GOPT: 7\r\nOK\r\n", 0, 3},
            {"+E5GOPT: 1\r\nOK\r\n", 0, 0},
            {"+E5GOPT: 6\r\nOK\r\n", 0, 3},
            {"+E5GOPT: 8\r\nOK\r\n", kHrilErrInvalidResponse, 3},
            {"+E5GOPT: nope\r\nOK\r\n", kHrilErrInvalidResponse, 3},
            {"ERROR\r\n", kHrilErrGenericFailure, 3},
        };
        for (const auto &g : ng) {
            modem.SetReply(g.rep);
            struct dijun_ril_req_base gr {1, 410, 431, 0};
            hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(gr), seq++);
            TEST_ASSERT(at.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&gr)) == 0, "dispatch e5g get");
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv e5g get");
            struct dijun_ril_scalar_msg sm {};
            memcpy(&sm, rbuf, sizeof(sm));
            TEST_ASSERT(sm.base.hril_error == g.err, "e5g get '%s' err=%d want %d", g.rep, sm.base.hril_error, g.err);
            if (g.err == 0) {
                TEST_ASSERT(sm.value0 == g.want && at.nr_option_mode_[1] == g.want, "e5g get val mismatch");
            } else {
                TEST_ASSERT(at.nr_option_mode_[1] == g.want, "e5g get corrupted cache on error");
            }
        }
    }

    at.Close();
    close(sv[0]);
    close(sv[1]);
    modem.Stop();
    return 0;
}

/* ============================================================================
 * 6. AIDL V3 AidlRadioV3Client coordinated tx=17/27/44/15/43 state machine
 * ============================================================================ */
int test_aidl_v3_state_machine()
{
    mock_binder_reset();
    register_aidl_services();
    int sv[2] = {-1, -1};
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");

    BridgeHub hub;
    AidlRadioV3Client aidl(&hub);
    TEST_ASSERT(aidl.TryProbe(), "AidlRadioV3Client::TryProbe");

    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE]{};
    uint32_t seq = 1000;

    auto deliver_void = [&](int slot, transaction_code_t code, int32_t ser, int32_t err) {
        AParcel *p = mock_parcel_new();
        write_resp_info(p, 0, ser, err);
        mock_parcel_rewind(p);
        binder_status_t st = mock_binder_deliver_tx(aidl.slots_[slot].net_resp, code, p);
        mock_parcel_free(p);
        return st == 0;
    };
    auto deliver_bool = [&](int slot, transaction_code_t code, int32_t ser, int32_t err, bool val, bool truncate = false) {
        AParcel *p = mock_parcel_new();
        write_resp_info(p, 0, ser, err);
        if (!truncate) (void)AParcel_writeBool(p, val);
        mock_parcel_rewind(p);
        binder_status_t st = mock_binder_deliver_tx(aidl.slots_[slot].net_resp, code, p);
        mock_parcel_free(p);
        return st == 0;
    };
    auto deliver_i32 = [&](int slot, transaction_code_t code, int32_t ser, int32_t err, int32_t val, bool truncate = false) {
        AParcel *p = mock_parcel_new();
        write_resp_info(p, 0, ser, err);
        if (!truncate) (void)AParcel_writeInt32(p, val);
        mock_parcel_rewind(p);
        binder_status_t st = mock_binder_deliver_tx(aidl.slots_[slot].net_resp, code, p);
        mock_parcel_free(p);
        return st == 0;
    };

    /* 6a. SET_PREFERRED_NETWORK tx=17 exact RAF & invalid mode rejection */
    const struct { int32_t mode; int32_t raf; } sp_cases[] = {
        {41, 0x1bfffe}, {40, 0x1bce0e}, {36, 0x19fffe}, {22, 0x0bfffe},
        {20, 0x0bce0e}, {11, 0x0871f0}, {1,  0x010006}, {7,  0x000070},
    };
    for (const auto &sc : sp_cases) {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 411, sc.mode};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "aidl set pref");
        TEST_ASSERT(mock_binder_tx_count() == t0 + 1 && mock_binder_tx_at(t0)->tx == 17u, "expected tx=17");
        AParcel *sp = mock_parcel_from_tx(t0);
        int32_t ser = 0, got_raf = 0;
        TEST_ASSERT(AParcel_readInt32(sp, &ser) == 0 && AParcel_readInt32(sp, &got_raf) == 0, "read tx=17");
        mock_parcel_free(sp);
        TEST_ASSERT(got_raf == sc.raf, "mode %d sent raf 0x%x want 0x%x", sc.mode, got_raf, sc.raf);
        TEST_ASSERT(deliver_void(0, 17u, ser, 0), "deliver code=17");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv set pref");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 0, "set pref err=%d", rb.hril_error);
    }
    {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, 1099, 411, 25};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch invalid");
        TEST_ASSERT(mock_binder_tx_count() == t0, "invalid mode emitted binder tx!");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv invalid");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidParameter, "expected err 2");
    }

    /* 6b. GET_PREFERRED_NETWORK tx=1 -> code=2 (no collision, no fake success) */
    const struct { int32_t r_err; int32_t raf; bool trunc; int32_t h_err; int32_t val; } gp_cases[] = {
        {0, 0x1bfffe, false, 0, 41},
        {0, 0x1bce0e, false, 0, 34},
        {0, 0x0bce0e, false, 0, 5},
        {0, 0x038e0e, false, 0, 6},
        {0, 0x19fffe, false, 0, 36},
        {0, 0x0871f0, false, 0, 11},
        {0, 2,        false, 0, 1}, /* GPRS single-bit RAF != mode 2 */
        {0, 0,        false, kHrilErrInvalidResponse, 0},
        {0, 0,        true,  kHrilErrInvalidResponse, 0},
        {2, 0,        false, kHrilErrGenericFailure, 0},
        {54, 0,       false, 54, 0},
        {13, 0,       false, 13, 0},
    };
    for (const auto &gc : gp_cases) {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 410, 0};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch get pref");
        int32_t ser = 0;
        TEST_ASSERT(mock_binder_tx_at(t0)->tx == 1u && read_tx_serial(t0, &ser) == 0, "tx=1");
        TEST_ASSERT(deliver_i32(0, 2u, ser, gc.r_err, gc.raf, gc.trunc), "deliver code=2");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv get pref");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        TEST_ASSERT(sm.base.hril_error == gc.h_err && (gc.h_err != 0 || sm.value0 == gc.val),
                    "raf=0x%x r_err=%d -> err=%d val=%d", gc.raf, gc.r_err, sm.base.hril_error, sm.value0);
    }

    /* 6c. SET_NR_OPTION_MODE tx=27 + tx=44 in both response orders (0,1,2,3) */
    const struct { int32_t mode; int32_t dc; bool n1; bool reverse_order; } set_nr_cases[] = {
        {0, 2, false, false},
        {1, 1, false, true},
        {2, 2, true,  false},
        {3, 1, true,  true},
    };
    for (const auto &nc : set_nr_cases) {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_scalar_msg req {};
        req.base = {0, static_cast<int32_t>(seq), 430, nc.mode};
        req.value0 = nc.mode;
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "set nr %d", nc.mode);
        TEST_ASSERT(mock_binder_tx_count() == t0 + 2, "expected 2 binder txs (27 & 44)");
        TEST_ASSERT(mock_binder_tx_at(t0)->tx == 27u && mock_binder_tx_at(t0 + 1)->tx == 44u, "tx codes");
        int32_t dc_ser = 0, dc_val = 0, n1_ser = 0;
        bool n1_val = false;
        TEST_ASSERT(read_tx_dc_state(t0, &dc_ser, &dc_val) == 0 && dc_val == nc.dc, "dc state mismatch");
        TEST_ASSERT(read_tx_n1_enable(t0 + 1, &n1_ser, &n1_val) == 0 && n1_val == nc.n1, "n1 enable mismatch");
        TEST_ASSERT(dc_ser != n1_ser, "distinct serials required");

        if (nc.reverse_order) {
            TEST_ASSERT(deliver_void(0, 43u, n1_ser, 0), "deliver 43 first");
            TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "premature resp after 1 leg");
            TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0), "deliver 27 second");
        } else {
            TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0), "deliver 27 first");
            TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "premature resp after 1 leg");
            TEST_ASSERT(deliver_void(0, 43u, n1_ser, 0), "deliver 43 second");
        }
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv set nr");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 0 && aidl.cache_nr_option_mode_[0] == nc.mode && aidl.cache_nr_option_valid_[0],
                    "set nr %d failed err=%d", nc.mode, rb.hril_error);
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "duplicate resp!");
    }

    /* 6d. Partial failure rollback: cached mode is 3 (NSA_AND_SA).
     * Request mode=2 (SA_ONLY: dc=2 DISABLE, n1=true). DC succeeds, N1 fails (err=2 GENERIC_FAILURE).
     * Must issue rollback tx=27 (dc_state=1 ENABLE), return err=1 (NOT 0!), keep cache=3! */
    {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 430, 2};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch partial1");
        int32_t dc_ser = 0, n1_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        size_t before_rb = mock_binder_tx_count();
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0), "dc ok");
        TEST_ASSERT(deliver_void(0, 43u, n1_ser, 2), "n1 fail GENERIC_FAILURE");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv partial1");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrGenericFailure, "error swallowed! got %d", rb.hril_error);
        TEST_ASSERT(aidl.cache_nr_option_mode_[0] == 3, "cache corrupted to %d", aidl.cache_nr_option_mode_[0]);
        TEST_ASSERT(mock_binder_tx_count() == before_rb + 1, "rollback tx=27 not sent!");
        int32_t rb_ser = 0, rb_dc = 0;
        TEST_ASSERT(mock_binder_tx_at(before_rb)->tx == 27u &&
                    read_tx_dc_state(before_rb, &rb_ser, &rb_dc) == 0 && rb_dc == 1,
                    "rollback dc_state=%d want 1", rb_dc);
    }

    /* Reverse partial failure: cached mode=3, request mode=1 (NSA_ONLY: dc=1, n1=false).
     * N1 succeeds (turned SA off), DC fails (radio_err=11 -> InvalidResponse=6).
     * Must rollback tx=44 (enable=true), return err=6 (NOT 0!), keep cache=3! */
    {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 430, 1};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch partial2");
        int32_t dc_ser = 0, n1_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        size_t before_rb = mock_binder_tx_count();
        TEST_ASSERT(deliver_void(0, 43u, n1_ser, 0), "n1 ok");
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, 11), "dc fail SIM_ABSENT->InvalidResponse");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv partial2");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidResponse, "InvalidResponse swallowed! got %d", rb.hril_error);
        TEST_ASSERT(aidl.cache_nr_option_mode_[0] == 3, "cache corrupted");
        TEST_ASSERT(mock_binder_tx_count() == before_rb + 1, "rollback tx=44 not sent!");
        int32_t rb_ser = 0; bool rb_en = false;
        TEST_ASSERT(mock_binder_tx_at(before_rb)->tx == 44u &&
                    read_tx_n1_enable(before_rb, &rb_ser, &rb_en) == 0 && rb_en == true,
                    "rollback n1 enable mismatch");
    }

    /* 6e. Mismatched response code & cross-slot spoofing rejected fail-closed */
    {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 430, 1};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch spoof");
        int32_t dc_ser = 0, n1_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        TEST_ASSERT(deliver_void(0, 43u, dc_ser, 0), "wrong code 43 for dc_ser");
        TEST_ASSERT(deliver_void(1, 43u, n1_ser, 0), "wrong slot 1 for slot 0 n1_ser");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv spoof");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidResponse, "spoof not rejected: %d", rb.hril_error);

        /* Cross-opcode spoof: SET serials answered with code=16 (GET) and code=17 (unrelated) */
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req2 {0, static_cast<int32_t>(seq), 430, 1};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req2), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req2)) == 0, "dispatch xop set");
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        TEST_ASSERT(deliver_bool(0, 16u, dc_ser, 0, true), "code=16 on SET dc_ser");
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "premature resp on xop set");
        TEST_ASSERT(deliver_void(0, 17u, n1_ser, 0), "code=17 on SET n1_ser");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv xop set");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidResponse, "xop set not rejected: %d", rb.hril_error);
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "dup resp on xop set");

        /* Cross-opcode spoof: GET serials answered with code=27 (SET) and code=2 (pref net) */
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req3 {0, static_cast<int32_t>(seq), 431, 0};
        hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(req3), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req3)) == 0, "dispatch xop get");
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0), "code=27 on GET dc_ser");
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "premature resp on xop get");
        TEST_ASSERT(deliver_i32(0, 2u, n1_ser, 0, 0x1bce0e), "code=2 on GET n1_ser");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv xop get");
        struct dijun_ril_scalar_msg sm_x {};
        memcpy(&sm_x, rbuf, sizeof(sm_x));
        TEST_ASSERT(sm_x.base.hril_error == kHrilErrInvalidResponse, "xop get not rejected: %d", sm_x.base.hril_error);
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "dup resp on xop get");

        /* Synchronous tx=44 send failure after tx=27 succeeded -> rollback DC=1 & return err 4 */
        static binder_status_t (*s_orig_tx)(AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t) = nullptr;
        s_orig_tx = aidl.api_.transact;
        aidl.api_.transact = [](AIBinder *b, transaction_code_t c, AParcel **in_p,
                                AParcel **out_p, binder_flags_t fl) -> binder_status_t {
            if (c == 44u) return -EPIPE;
            return s_orig_tx(b, c, in_p, out_p, fl);
        };
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req4 {0, static_cast<int32_t>(seq), 430, 2};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req4), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req4)) == 0, "dispatch sync fail");
        aidl.api_.transact = s_orig_tx;
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv sync fail");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrCmdSendFailure, "sync fail err=%d want 4", rb.hril_error);
        TEST_ASSERT(aidl.cache_nr_option_mode_[0] == 3, "cache mutated on sync fail");
        TEST_ASSERT(mock_binder_tx_count() == t0 + 2, "expected tx=27 + rollback tx=27");
        int32_t s1 = 0, v1 = 0, s2 = 0, v2 = 0;
        TEST_ASSERT(mock_binder_tx_at(t0)->tx == 27u && read_tx_dc_state(t0, &s1, &v1) == 0 && v1 == 2, "first dc=2");
        TEST_ASSERT(mock_binder_tx_at(t0 + 1)->tx == 27u && read_tx_dc_state(t0 + 1, &s2, &v2) == 0 && v2 == 1,
                    "sync rollback dc=%d want 1", v2);
    }

    /* 6f. GET_NR_OPTION_MODE tx=15 + tx=43 -> all 4 combos + error not swallowed */
    const struct { bool dc; bool n1; int32_t want; bool rev; } get_nr_cases[] = {
        {false, false, 0, false},
        {true,  false, 1, true},  /* NSA_ONLY (previously impossible to distinguish from 3!) */
        {false, true,  2, false}, /* SA_ONLY */
        {true,  true,  3, true},  /* NSA_AND_SA */
    };
    for (const auto &gc : get_nr_cases) {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {1, static_cast<int32_t>(seq), 431, 0};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "get nr");
        TEST_ASSERT(mock_binder_tx_count() == t0 + 2, "expected tx=15 + tx=43");
        TEST_ASSERT(mock_binder_tx_at(t0)->tx == 15u && mock_binder_tx_at(t0 + 1)->tx == 43u, "tx codes");
        int32_t dc_ser = 0, n1_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        if (gc.rev) {
            TEST_ASSERT(deliver_bool(1, 42u, n1_ser, 0, gc.n1), "42 first");
            TEST_ASSERT(deliver_bool(1, 16u, dc_ser, 0, gc.dc), "16 second");
        } else {
            TEST_ASSERT(deliver_bool(1, 16u, dc_ser, 0, gc.dc), "16 first");
            TEST_ASSERT(deliver_bool(1, 42u, n1_ser, 0, gc.n1), "42 second");
        }
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv get nr");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        TEST_ASSERT(sm.base.hril_error == 0 && sm.value0 == gc.want,
                    "dc=%d n1=%d -> err=%d val=%d want %d", gc.dc, gc.n1, sm.base.hril_error, sm.value0, gc.want);
    }
    /* Error & truncated bool parcel MUST NOT be swallowed */
    for (int sub = 0; sub < 3; ++sub) {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {1, static_cast<int32_t>(seq), 431, 0};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "get nr err");
        int32_t dc_ser = 0, n1_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        if (sub == 0) {
            TEST_ASSERT(deliver_bool(1, 16u, dc_ser, 2, false), "dc GENERIC_FAILURE");
            TEST_ASSERT(deliver_bool(1, 42u, n1_ser, 0, true), "n1 ok");
        } else if (sub == 1) {
            TEST_ASSERT(deliver_bool(1, 16u, dc_ser, 0, true), "dc ok");
            TEST_ASSERT(deliver_bool(1, 42u, n1_ser, 11, false), "n1 SIM_ABSENT->6");
        } else {
            TEST_ASSERT(deliver_bool(1, 16u, dc_ser, 0, true, true), "dc truncated");
            TEST_ASSERT(deliver_bool(1, 42u, n1_ser, 0, true), "n1 ok");
        }
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv get nr err");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        int32_t expect_err = (sub == 0) ? kHrilErrGenericFailure : kHrilErrInvalidResponse;
        TEST_ASSERT(sm.base.hril_error == expect_err, "sub=%d err=%d want %d", sub, sm.base.hril_error, expect_err);
    }

    /* 6g. SweepTimeouts deduplication & partial SET rollback on timeout */
    {
        /* GET timeout: both legs expire together -> MUST emit exactly ONE response */
        struct dijun_ril_req_base greq {1, static_cast<int32_t>(seq), 431, 0};
        auto ghdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(greq), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], ghdr, reinterpret_cast<const uint8_t *>(&greq)) == 0, "get timeout");
        int64_t future = monotonic_ms() + 60000LL;
        AidlRadioV3Client::ExpiredRequest exp[8]{};
        size_t n_exp = aidl.SweepTimeouts(future, exp, 8);
        TEST_ASSERT(n_exp == 0, "GET_NR_OPTION_MODE is non-degrading");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv single timeout resp");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrRadioNotAvailable, "timeout err=%d", rb.hril_error);
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 10), "DUPLICATE timeout response emitted!");

        /* Partial SET timeout: slot 0 cached=3, SET(2) -> code=27 ok, code=43 hangs -> rollback DC=1 */
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base sreq {0, static_cast<int32_t>(seq), 430, 2};
        auto shdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(sreq), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], shdr, reinterpret_cast<const uint8_t *>(&sreq)) == 0, "set timeout");
        int32_t dc_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0, "dc_ser");
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0), "dc ok before timeout");
        size_t before_rb = mock_binder_tx_count();
        n_exp = aidl.SweepTimeouts(monotonic_ms() + 60000LL, exp, 8);
        TEST_ASSERT(n_exp == 1 && mock_binder_tx_count() == before_rb + 1, "expected 1 expired + 1 rollback tx");
        int32_t rb_ser = 0, rb_dc = 0;
        TEST_ASSERT(mock_binder_tx_at(before_rb)->tx == 27u &&
                    read_tx_dc_state(before_rb, &rb_ser, &rb_dc) == 0 && rb_dc == 1,
                    "timeout rollback dc_state mismatch");

        /* Confirm zero leaked NrOptionTxn or PendingSlot */
        for (size_t i = 0; i < AidlRadioV3Client::kMaxNrOptTxns; ++i) {
            TEST_ASSERT(!aidl.nr_opt_txns_[i].used, "leaked nr_opt_txns_[%zu]", i);
        }
        for (size_t i = 0; i < AidlRadioV3Client::kMaxPending; ++i) {
            TEST_ASSERT(!aidl.pending_[i].used, "leaked pending_[%zu]", i);
        }
    }

    /* 6h. Negative radio_err, cross-interface hijack, standalone spoof, wraparound,
     *     rollback-send-fail cache invalidation, overlapping SET cache_gen,
     *     kMaxNrOptTxns exhaustion, and release_slot(s) fail-out (no permanent hang) */
    {
        /* Negative radio_err (-1) must NOT be swallowed as success */
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {0, static_cast<int32_t>(seq), 430, 1};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "neg err dispatch");
        int32_t dc_ser = 0, n1_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, -1), "deliver neg -1");
        TEST_ASSERT(deliver_void(0, 43u, n1_ser, 0), "deliver n1 ok");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv neg err");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrGenericFailure, "neg radio_err swallowed: %d", rb.hril_error);

        /* Cross-interface hijack: modem_resp with NrOptionTxn serial MUST be ignored */
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base hreq {0, static_cast<int32_t>(seq), 430, 3};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(hreq), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&hreq)) == 0, "hijack dispatch");
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        {
            AParcel *mp = mock_parcel_new();
            write_resp_info(mp, 0, dc_ser, 0);
            mock_parcel_rewind(mp);
            (void)mock_binder_deliver_tx(aidl.slots_[0].modem_resp, 1u, mp);
            mock_parcel_free(mp);
        }
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 5), "modem_resp hijacked NrOptionTxn serial!");
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0) && deliver_void(0, 43u, n1_ser, 0), "real net_resp legs");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv after hijack attempt");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 0 && aidl.cache_nr_option_mode_[0] == 3 && aidl.cache_nr_option_valid_[0],
                    "real net_resp failed after hijack attempt");

        /* Standalone code=16u spoofed on SET_PREFERRED_NETWORK MUST reject & not touch cache */
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base spreq {0, static_cast<int32_t>(seq), 411, 20};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(spreq), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&spreq)) == 0, "sp dispatch");
        int32_t sp_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &sp_ser) == 0, "sp_ser");
        TEST_ASSERT(deliver_bool(0, 16u, sp_ser, 0, false), "spoof code=16 on set pref");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv sp spoof");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidResponse && aidl.cache_dc_enabled_[0] &&
                    aidl.cache_nr_option_mode_[0] == 3, "standalone code=16 spoof mutated cache or returned 0!");

        /* Cross-slot code=2u spoofed on GET_PREFERRED_NETWORK MUST return InvalidResponse */
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base gpreq {0, static_cast<int32_t>(seq), 410, 0};
        hdr = make_ril_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(gpreq), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&gpreq)) == 0, "gp dispatch");
        int32_t gp_ser = 0;
        TEST_ASSERT(read_tx_serial(t0, &gp_ser) == 0, "gp_ser");
        TEST_ASSERT(deliver_i32(1, 2u, gp_ser, 0, 0x1bce0e), "cross-slot code=2");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv gp spoof");
        struct dijun_ril_scalar_msg gsm {};
        memcpy(&gsm, rbuf, sizeof(gsm));
        TEST_ASSERT(gsm.base.hril_error == kHrilErrInvalidResponse, "cross-slot code=2 accepted!");

        /* Rollback send failure (-EPIPE) MUST invalidate cache_nr_option_valid_[0] */
        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base rbfreq {0, static_cast<int32_t>(seq), 430, 2};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(rbfreq), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&rbfreq)) == 0, "rbf dispatch");
        TEST_ASSERT(read_tx_serial(t0, &dc_ser) == 0 && read_tx_serial(t0 + 1, &n1_ser) == 0, "serials");
        static binder_status_t (*s_rb_orig)(AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t) = nullptr;
        s_rb_orig = aidl.api_.transact;
        aidl.api_.transact = [](AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t) -> binder_status_t {
            return -EPIPE;
        };
        TEST_ASSERT(deliver_void(0, 27u, dc_ser, 0) && deliver_void(0, 43u, n1_ser, 2), "deliver rbf");
        aidl.api_.transact = s_rb_orig;
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv rbf");
        TEST_ASSERT(!aidl.cache_nr_option_valid_[0], "failed rollback left cache_nr_option_valid_ true!");

        /* Overlapping SET: seed cache=3, start Txn1(mode=0) & Txn2(mode=2), commit Txn2, fail Txn1 N1 ->
         * Txn1 MUST NOT roll back DC=ENABLE over Txn2's committed SA_ONLY(mode=2), and invalidates cache. */
        aidl.cache_nr_option_mode_[0] = 3;
        aidl.cache_nr_option_valid_[0] = true;
        size_t t1 = mock_binder_tx_count();
        struct dijun_ril_req_base o1 {0, static_cast<int32_t>(seq), 430, 0};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(o1), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&o1)) == 0, "o1");
        int32_t dc1 = 0, n11 = 0, dc2 = 0, n12 = 0;
        TEST_ASSERT(read_tx_serial(t1, &dc1) == 0 && read_tx_serial(t1 + 1, &n11) == 0, "o1 s");
        size_t t2 = mock_binder_tx_count();
        struct dijun_ril_req_base o2 {0, static_cast<int32_t>(seq), 430, 2};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(o2), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&o2)) == 0, "o2");
        TEST_ASSERT(read_tx_serial(t2, &dc2) == 0 && read_tx_serial(t2 + 1, &n12) == 0, "o2 s");
        TEST_ASSERT(deliver_void(0, 27u, dc2, 0) && deliver_void(0, 43u, n12, 0), "commit o2");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv o2");
        size_t before_o1 = mock_binder_tx_count();
        TEST_ASSERT(deliver_void(0, 27u, dc1, 0) && deliver_void(0, 43u, n11, 2), "partial fail o1");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv o1");
        TEST_ASSERT(mock_binder_tx_count() == before_o1, "stale Txn1 rolled back over newer committed mode=2!");
        TEST_ASSERT(!aidl.cache_nr_option_valid_[0], "overlapping partial fail left cache valid!");

        /* Serial wraparound skips active pending_[] serial 101 */
        pthread_mutex_lock(&aidl.mu_);
        aidl.pending_[0] = AidlRadioV3Client::PendingSlot{};
        aidl.pending_[0].used = true;
        aidl.pending_[0].serial = 101;
        aidl.next_serial_ = INT32_MAX - 1;
        int32_t wrapped = aidl.next_serial_locked();
        aidl.pending_[0].used = false;
        pthread_mutex_unlock(&aidl.mu_);
        TEST_ASSERT(wrapped == 102, "wraparound collided with active serial 101: got %d", wrapped);

        /* kMaxNrOptTxns exhaustion (32 full -> 33rd fails cleanly without leaking pending_) */
        int32_t ex_dc[AidlRadioV3Client::kMaxNrOptTxns]{};
        int32_t ex_n1[AidlRadioV3Client::kMaxNrOptTxns]{};
        for (size_t k = 0; k < AidlRadioV3Client::kMaxNrOptTxns; ++k) {
            size_t tk = mock_binder_tx_count();
            struct dijun_ril_req_base erq {1, static_cast<int32_t>(seq), 431, 0};
            hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(erq), seq++);
            TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&erq)) == 0, "ex %zu", k);
            TEST_ASSERT(read_tx_serial(tk, &ex_dc[k]) == 0 && read_tx_serial(tk + 1, &ex_n1[k]) == 0, "ex s");
        }
        {
            size_t tk = mock_binder_tx_count();
            struct dijun_ril_req_base erq33 {1, static_cast<int32_t>(seq), 431, 0};
            hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(erq33), seq++);
            TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&erq33)) == 0, "ex 33");
            TEST_ASSERT(mock_binder_tx_count() == tk, "33rd txn emitted binder tx while table full");
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv 33");
            memcpy(&rb, rbuf, sizeof(rb));
            TEST_ASSERT(rb.hril_error == kHrilErrGenericFailure, "33rd err=%d", rb.hril_error);
        }
        for (size_t k = 0; k < AidlRadioV3Client::kMaxNrOptTxns; ++k) {
            TEST_ASSERT(deliver_bool(1, 16u, ex_dc[k], 0, true) && deliver_bool(1, 42u, ex_n1[k], 0, true), "fin ex");
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv fin ex");
        }

        /* release_slot(0) with in-flight SET + GET must emit RADIO_NOT_AVAILABLE & clear pending_ */
        struct dijun_ril_req_base rs_set {0, static_cast<int32_t>(seq), 430, 1};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(rs_set), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&rs_set)) == 0, "rs set");
        struct dijun_ril_req_base rs_get {0, static_cast<int32_t>(seq), 431, 0};
        hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(rs_get), seq++);
        TEST_ASSERT(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&rs_get)) == 0, "rs get");
        aidl.cache_dc_enabled_[0] = false;
        aidl.cache_n1_enabled_[0] = false;
        aidl.release_slot(0);
        for (int ri = 0; ri < 2; ++ri) {
            TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf), 50), "release_slot dropped txn %d", ri);
            memcpy(&rb, rbuf, sizeof(rb));
            TEST_ASSERT(rb.hril_error == kHrilErrRadioNotAvailable, "release_slot err=%d want 10", rb.hril_error);
        }
        AidlRadioV3Client::ExpiredRequest exp_rs[4]{};
        TEST_ASSERT(aidl.SweepTimeouts(monotonic_ms() + 60000LL, exp_rs, 4) == 0, "orphan pending after release_slot");
        TEST_ASSERT(!has_pending_wire_pkt(sv[1], 10), "dup resp after release_slot");
        TEST_ASSERT(!aidl.cache_nr_option_valid_[0] && aidl.cache_dc_enabled_[0] && aidl.cache_n1_enabled_[0] &&
                    aidl.cache_nr_option_mode_[0] == 3, "release_slot did not reset NR option cache");
        for (size_t i = 0; i < AidlRadioV3Client::kMaxNrOptTxns; ++i) {
            TEST_ASSERT(!aidl.nr_opt_txns_[i].used, "leaked nr_opt_txns_[%zu] post release_slot", i);
        }
        for (size_t i = 0; i < AidlRadioV3Client::kMaxPending; ++i) {
            TEST_ASSERT(!aidl.pending_[i].used, "leaked pending_[%zu] post release_slot", i);
        }
    }

    close(sv[0]);
    close(sv[1]);
    return 0;
}

/* ============================================================================
 * 7. dijun_ril_vendor.c fail-closed & g_at_mode verification
 * ============================================================================ */
struct VendorCap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    int calls = 0;
    int32_t slot = -1;
    int32_t err = -999;
    int32_t val = -999;
    size_t len = 0;
    int null_req_calls = 0;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        calls = 0; slot = -1; err = -999; val = -999; len = 0; null_req_calls = 0;
        pthread_mutex_unlock(&mu);
    }

    bool WaitCall(int timeout_ms = 1000)
    {
        struct timespec ts {};
        clock_gettime(CLOCK_REALTIME, &ts);
        int64_t ns = static_cast<int64_t>(ts.tv_nsec) + static_cast<int64_t>(timeout_ms) * 1000000LL;
        ts.tv_sec += ns / 1000000000LL;
        ts.tv_nsec = ns % 1000000000LL;
        pthread_mutex_lock(&mu);
        while (calls == 0) {
            if (pthread_cond_timedwait(&cv, &mu, &ts) == ETIMEDOUT) break;
        }
        bool ok = (calls > 0);
        pthread_mutex_unlock(&mu);
        return ok;
    }
};

VendorCap g_vcap;

void on_net_report_cb(int32_t slotId, struct ReportInfo ri, const uint8_t *resp, size_t respLen)
{
    if (ri.type != HRIL_RESPONSE) return;
    pthread_mutex_lock(&g_vcap.mu);
    g_vcap.calls++;
    g_vcap.slot = slotId;
    g_vcap.err = ri.error;
    g_vcap.len = respLen;
    if (ri.requestInfo == nullptr) {
        g_vcap.null_req_calls++;
    }
    if (resp && respLen == sizeof(int32_t)) {
        memcpy(&g_vcap.val, resp, sizeof(int32_t));
    } else {
        g_vcap.val = -999;
    }
    pthread_cond_broadcast(&g_vcap.cv);
    pthread_mutex_unlock(&g_vcap.mu);
}

void on_dummy_report_cb(int32_t, struct ReportInfo, const uint8_t *, size_t) {}

int test_vendor_c_fail_closed()
{
    char wdir[256]{};
    TEST_ASSERT(make_work_dir(wdir, sizeof(wdir)), "make_work_dir");
    char missing_sock[320]{};
    snprintf(missing_sock, sizeof(missing_sock), "%s/no_such.sock", wdir);

    /* 7a. Offline wire mode (unreachable socket -> RADIO_NOT_AVAILABLE, never fake 0) */
    setenv("DIJUN_RIL_SOCKET", missing_sock, 1);
    unsetenv("DIJUN_RIL_AT_DEV");
    struct HRilReport rep {};
    rep.OnCallReport = on_dummy_report_cb;
    rep.OnDataReport = on_dummy_report_cb;
    rep.OnModemReport = on_dummy_report_cb;
    rep.OnNetworkReport = on_net_report_cb;
    rep.OnSimReport = on_dummy_report_cb;
    rep.OnSmsReport = on_dummy_report_cb;
    rep.OnEmcRescueReport = on_dummy_report_cb;
    const HRilOps *ops = RilInitOps(&rep);
    TEST_ASSERT(ops && ops->networkOps, "RilInitOps");

    ReqDataInfo r {1, 411, 0, 0};
    g_vcap.Reset();
    ops->networkOps->SetPreferredNetwork(&r, nullptr);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER, "NULL pref net");

    int32_t bad_pm = 25;
    g_vcap.Reset();
    ops->networkOps->SetPreferredNetwork(&r, &bad_pm);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER, "gap pref net 25");

    int32_t bad_nr = 4;
    g_vcap.Reset();
    ops->networkOps->SetNrOptionMode(&r, &bad_nr);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER, "bad nr mode 4");

    int32_t neg_nr = -1;
    g_vcap.Reset();
    ops->networkOps->SetNrOptionMode(&r, &neg_nr);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_INVALID_PARAMETER, "bad nr mode -1");

    int32_t ok_nr = 1;
    g_vcap.Reset();
    ops->networkOps->SetNrOptionMode(&r, &ok_nr);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_RADIO_NOT_AVAILABLE,
                "offline SetNrOptionMode swallowed error: %d", g_vcap.err);

    g_vcap.Reset();
    ops->networkOps->GetNrOptionMode(&r);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_RADIO_NOT_AVAILABLE,
                "offline GetNrOptionMode swallowed error: %d", g_vcap.err);
    DijunRilVendorShutdown();

    /* 7b. Live wire socket verifying error passthrough (NO swallowing INVALID_PARAMETER) & value0==0 */
    char sock_p[320]{};
    snprintf(sock_p, sizeof(sock_p), "%s/r.s", wdir);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    TEST_ASSERT(lfd >= 0, "listen sock");
    struct sockaddr_un sa {};
    TEST_ASSERT(strlen(sock_p) < sizeof(sa.sun_path), "sock_p too long (%zu >= %zu): %s",
                strlen(sock_p), sizeof(sa.sun_path), sock_p);
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_p);
    TEST_ASSERT(bind(lfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0 && listen(lfd, 2) == 0, "bind");

    setenv("DIJUN_RIL_SOCKET", sock_p, 1);
    ops = RilInitOps(&rep);
    TEST_ASSERT(ops && ops->networkOps, "RilInitOps live");

    auto srv_reply = [&](int cfd, int32_t err, int32_t val, bool scalar) {
        struct dijun_sc_hdr40 h {};
        uint8_t buf[256]{};
        if (!recv_wire_pkt(cfd, &h, buf, sizeof(buf), 1000)) return false;
        struct dijun_ril_req_base rb {};
        memcpy(&rb, buf, sizeof(rb));
        struct dijun_sc_hdr40 rh = h;
        rh.flags = DIJUN_SC_FLAG_RESP;
        if (scalar) {
            struct dijun_ril_scalar_msg m {};
            m.base = {rb.slot_id, rb.ril_serial, rb.ril_request, err};
            m.value0 = val;
            rh.payload_len = sizeof(m);
            return dijun_sc_send(cfd, &rh, &m, nullptr, 0) == 0;
        }
        struct dijun_ril_resp_base eb {rb.slot_id, rb.ril_serial, rb.ril_request, err};
        rh.payload_len = sizeof(eb);
        return dijun_sc_send(cfd, &rh, &eb, nullptr, 0) == 0;
    };

    /* Trigger first connect */
    g_vcap.Reset();
    ReqDataInfo r1 {11, 430, 0, 0};
    int32_t m_set = 1;
    ops->networkOps->SetNrOptionMode(&r1, &m_set);
    struct pollfd apfd {lfd, POLLIN, 0};
    TEST_ASSERT(poll(&apfd, 1, 1000) > 0, "accept poll");
    int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
    TEST_ASSERT(cfd >= 0, "accept");
    /* Return HRIL_ERR_INVALID_PARAMETER (2): MUST NOT be turned into 0! */
    TEST_ASSERT(srv_reply(cfd, HRIL_ERR_INVALID_PARAMETER, 0, false), "reply set err 2");
    TEST_ASSERT(g_vcap.WaitCall() && g_vcap.err == HRIL_ERR_INVALID_PARAMETER,
                "vendor.c swallowed SET_NR_OPTION_MODE err=2 -> %d", g_vcap.err);

    /* GET_NR_OPTION_MODE returning value0 == 0 MUST preserve 0 (not stale 3!) */
    g_vcap.Reset();
    ReqDataInfo r2 {12, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&r2);
    TEST_ASSERT(srv_reply(cfd, 0, 0, true), "reply get val 0");
    TEST_ASSERT(g_vcap.WaitCall() && g_vcap.err == 0 && g_vcap.val == 0,
                "vendor.c lost nr_mode=0 -> err=%d val=%d", g_vcap.err, g_vcap.val);

    /* GET_NR_OPTION_MODE returning err=2 MUST NOT return fake 3 */
    g_vcap.Reset();
    ReqDataInfo r3 {13, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&r3);
    TEST_ASSERT(srv_reply(cfd, HRIL_ERR_INVALID_PARAMETER, 0, true), "reply get err 2");
    TEST_ASSERT(g_vcap.WaitCall() && g_vcap.err == HRIL_ERR_INVALID_PARAMETER,
                "vendor.c swallowed GET_NR_OPTION_MODE err=2 -> %d", g_vcap.err);

    /* GET_NR_OPTION_MODE out-of-range value0 == 9 -> HRIL_ERR_INVALID_RESPONSE */
    g_vcap.Reset();
    ReqDataInfo r4 {14, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&r4);
    TEST_ASSERT(srv_reply(cfd, 0, 9, true), "reply get val 9");
    TEST_ASSERT(g_vcap.WaitCall() && g_vcap.err == HRIL_ERR_INVALID_RESPONSE, "bad nr_mode 9 accepted");

    /* GET_PREFERRED_NETWORK raw RAF 1822222 (out of enum range) -> HRIL_ERR_INVALID_RESPONSE */
    g_vcap.Reset();
    ReqDataInfo r5 {15, 410, 0, 0};
    ops->networkOps->GetPreferredNetwork(&r5);
    TEST_ASSERT(srv_reply(cfd, 0, 1822222, true), "reply raw raf");
    TEST_ASSERT(g_vcap.WaitCall() && g_vcap.err == HRIL_ERR_INVALID_RESPONSE, "raw raf 1822222 leaked!");

    /* SET_PREFERRED_NETWORK err=54 and err=13 pass through verbatim */
    g_vcap.Reset();
    ReqDataInfo r6 {16, 411, 0, 0};
    int32_t pm20 = 20;
    ops->networkOps->SetPreferredNetwork(&r6, &pm20);
    TEST_ASSERT(srv_reply(cfd, 54, 0, false), "reply err 54");
    TEST_ASSERT(g_vcap.WaitCall() && g_vcap.err == 54, "err 54 not passed: %d", g_vcap.err);

    /* Unsolicited DIJUN_SC_FLAG_EVT frames on response-only opcodes MUST be dropped (no NULL requestInfo!) */
    g_vcap.Reset();
    const uint16_t resp_only_ops[4] = {
        DIJUN_RIL_OP_GET_PREFERRED_NETWORK,
        DIJUN_RIL_OP_SET_PREFERRED_NETWORK,
        DIJUN_RIL_OP_SET_NR_OPTION_MODE,
        DIJUN_RIL_OP_GET_NR_OPTION_MODE,
    };
    for (uint16_t op : resp_only_ops) {
        struct dijun_sc_hdr40 eh {};
        eh.magic = DIJUN_SC_MAGIC; eh.version = 1; eh.subsys = 5;
        eh.opcode = op; eh.flags = DIJUN_SC_FLAG_EVT; eh.seq_id = 0;
        struct dijun_ril_scalar_msg sm {};
        sm.base = {0, 0, 431, 0};
        sm.value0 = 1;
        eh.payload_len = sizeof(sm);
        TEST_ASSERT(dijun_sc_send(cfd, &eh, &sm, nullptr, 0) == 0, "send evt op=0x%x", op);
    }
    TEST_ASSERT(!g_vcap.WaitCall(60) && g_vcap.calls == 0 && g_vcap.null_req_calls == 0,
                "vendor.c emitted response on EVT frame: calls=%d null_req=%d",
                g_vcap.calls, g_vcap.null_req_calls);

    close(cfd);
    close(lfd);
    DijunRilVendorShutdown();

    /* 7c. g_at_mode E5GOPT 3-bit mask verification */
    FakeModemPty modem;
    TEST_ASSERT(modem.Start(), "vendor PTY");
    setenv("DIJUN_RIL_AT_DEV", modem.slave_path, 1);
    setenv("DIJUN_RIL_SOCKET", missing_sock, 1);
    ops = RilInitOps(&rep);
    TEST_ASSERT(ops && ops->networkOps, "RilInitOps at_mode");

    modem.SetReply("OK\r\n");
    g_vcap.Reset();
    ReqDataInfo ra1 {21, 430, 0, 0};
    int32_t nsa_only = 1;
    ops->networkOps->SetNrOptionMode(&ra1, &nsa_only);
    char last[128]{};
    (void)modem.GetCmdCount(last, sizeof(last));
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == 0 && strcmp(last, "AT+E5GOPT=5") == 0,
                "vendor at_mode sent '%s' want AT+E5GOPT=5", last);

    modem.SetReply("+E5GOPT: 3\r\nOK\r\n");
    g_vcap.Reset();
    ReqDataInfo ra2 {22, 431, 0, 0};
    ops->networkOps->GetNrOptionMode(&ra2);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == 0 && g_vcap.val == 2,
                "vendor at_mode get err=%d val=%d want 2", g_vcap.err, g_vcap.val);

    modem.SetReply("+E5GOPT: 9\r\nOK\r\n");
    g_vcap.Reset();
    ops->networkOps->GetNrOptionMode(&ra2);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_INVALID_RESPONSE, "vendor at_mode bad mask accepted");

    modem.SetReply("+CME ERROR: 4\r\n");
    g_vcap.Reset();
    int32_t sa_only = 2;
    ops->networkOps->SetNrOptionMode(&ra1, &sa_only);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == 13, "vendor at_mode CME4 expected 13, got %d", g_vcap.err);

    modem.SetReply("+CME ERROR: 4\r\n");
    g_vcap.Reset();
    ops->networkOps->GetNrOptionMode(&ra2);
    TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == 13, "vendor at_mode GET CME4 expected 13, got %d", g_vcap.err);

    DijunRilVendorShutdown();
    modem.Stop();

    /* 7d. Split-chunk "+CME ERROR:" + 80ms + " 4\r\n" across poll reads MUST still yield err=13 */
    {
        int smfd = posix_openpt(O_RDWR | O_NOCTTY);
        TEST_ASSERT(smfd >= 0 && grantpt(smfd) == 0 && unlockpt(smfd) == 0, "split pty");
        char spath[128]{};
        TEST_ASSERT(ptsname_r(smfd, spath, sizeof(spath)) == 0, "split ptsname");
        auto split_fn = [](void *arg) -> void * {
            int fd = *static_cast<int *>(arg);
            struct pollfd p {fd, POLLIN, 0};
            if (poll(&p, 1, 2000) > 0) {
                char tmp[128]{};
                (void)read(fd, tmp, sizeof(tmp));
                const char *a = "+CME ERROR:";
                const char *b = " 4\r\n";
                (void)write(fd, a, strlen(a));
                usleep(80000);
                (void)write(fd, b, strlen(b));
            }
            return nullptr;
        };
        pthread_t sth{};
        TEST_ASSERT(pthread_create(&sth, nullptr, split_fn, &smfd) == 0, "split thread");
        setenv("DIJUN_RIL_AT_DEV", spath, 1);
        ops = RilInitOps(&rep);
        TEST_ASSERT(ops && ops->networkOps, "RilInitOps split");
        g_vcap.Reset();
        ops->networkOps->SetNrOptionMode(&ra1, &sa_only);
        pthread_join(sth, nullptr);
        TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == 13,
                    "split-chunk CME 4 expected 13, got %d", g_vcap.err);
        DijunRilVendorShutdown();
        close(smfd);
    }

    /* 7e. Missing AT device node in g_at_mode MUST return HRIL_ERR_RADIO_NOT_AVAILABLE (10) */
    {
        char no_tty[320]{};
        snprintf(no_tty, sizeof(no_tty), "%s/no_such_tty", wdir);
        setenv("DIJUN_RIL_AT_DEV", no_tty, 1);
        ops = RilInitOps(&rep);
        TEST_ASSERT(ops && ops->networkOps, "RilInitOps missing tty");
        g_vcap.Reset();
        ops->networkOps->SetNrOptionMode(&ra1, &sa_only);
        TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_RADIO_NOT_AVAILABLE,
                    "missing tty SET err=%d want 10", g_vcap.err);
        g_vcap.Reset();
        ops->networkOps->GetNrOptionMode(&ra2);
        TEST_ASSERT(g_vcap.calls == 1 && g_vcap.err == HRIL_ERR_RADIO_NOT_AVAILABLE,
                    "missing tty GET err=%d want 10", g_vcap.err);
        DijunRilVendorShutdown();
    }

    unsetenv("DIJUN_RIL_AT_DEV");
    unsetenv("DIJUN_RIL_SOCKET");
    remove_tree_safe(wdir);
    return 0;
}

/* ============================================================================
 * 8. MockSimEngine regression & U-4 modem-gpl2 canary IPC contract
 * ============================================================================ */
int test_mock_and_u4_contract()
{
    int sv[2] = {-1, -1};
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    BridgeHub hub;
    MockSimEngine mock(&hub, false);
    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE]{};

    /* Initial pref_net == 34 on both slots (canonical T800 0x1bce0e readback) */
    for (int32_t sl : {0, 1}) {
        struct dijun_ril_req_base req {sl, 1, 410, 0};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(req), static_cast<uint32_t>(1 + sl));
        TEST_ASSERT(mock.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "mock get");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv mock get");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        TEST_ASSERT(sm.base.hril_error == 0 && sm.value0 == 34, "mock init pref_net=%d", sm.value0);
    }
    /* Slot isolation & invalid rejection */
    {
        struct dijun_ril_req_base req {0, 2, 411, 20};
        auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), 10);
        TEST_ASSERT(mock.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "mock set 20");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv");
        req.arg0 = 25;
        hdr.seq_id = 11;
        TEST_ASSERT(mock.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "mock set 25");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidParameter, "mock accepted gap mode 25");
        TEST_ASSERT(mock.slots_[0].pref_net == 20 && mock.slots_[1].pref_net == 34, "mock slot isolation");

        struct dijun_ril_req_base nreq {1, 3, 430, 0};
        hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(nreq), 12);
        TEST_ASSERT(mock.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&nreq)) == 0, "mock nr 0");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == 0 && mock.slots_[1].nr_option_mode == 0 && mock.slots_[0].nr_option_mode == 3,
                    "mock nr mode 0");
        nreq.arg0 = 4;
        hdr.seq_id = 13;
        TEST_ASSERT(mock.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&nreq)) == 0, "mock nr 4");
        TEST_ASSERT(recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf)), "recv");
        memcpy(&rb, rbuf, sizeof(rb));
        TEST_ASSERT(rb.hril_error == kHrilErrInvalidParameter && mock.slots_[1].nr_option_mode == 0, "mock nr 4");
    }
    close(sv[0]);
    close(sv[1]);

    /* U-4 canary contract: default OFF, strict "1", O_NOFOLLOW, 16B wire codec, SO_PEERCRED probe */
    char wdir[256]{};
    TEST_ASSERT(make_work_dir(wdir, sizeof(wdir)), "u4 dir");
    char flag_p[320]{}, sym_p[320]{}, sock_p[320]{};
    snprintf(flag_p, sizeof(flag_p), "%s/modem_gpl2_enable", wdir);
    snprintf(sym_p, sizeof(sym_p), "%s/flag_sym", wdir);
    snprintf(sock_p, sizeof(sock_p), "%s/u4.s", wdir);

    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(flag_p), "missing flag must be false");
    TEST_ASSERT(u4_modem_gpl2_probe_socket(sock_p, flag_p) == -EPERM, "probe while off must be -EPERM");

    auto write_flag = [&](const char *txt) {
        int fd = open(flag_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { (void)write(fd, txt, strlen(txt)); close(fd); }
    };
    write_flag("0\n");
    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(flag_p), "flag 0 must be false");
    write_flag("true\n");
    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(flag_p), "flag true must be false");
    write_flag("1\n");
    TEST_ASSERT(u4_modem_gpl2_canary_enabled(flag_p), "flag 1\\n must be true");
    write_flag("1\r\n");
    TEST_ASSERT(u4_modem_gpl2_canary_enabled(flag_p), "flag 1\\r\\n must be true");
    write_flag("1");
    TEST_ASSERT(u4_modem_gpl2_canary_enabled(flag_p), "flag 1 must be true");
    write_flag("1 ");
    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(flag_p), "flag trailing space must be false");
    write_flag("1               0");
    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(flag_p), "flag >16B padded bypass must be false");
    {
        int nfd = open(flag_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        TEST_ASSERT(nfd >= 0 && write(nfd, "1\0evil", 6) == 6, "write nul flag");
        close(nfd);
        TEST_ASSERT(!u4_modem_gpl2_canary_enabled(flag_p), "embedded NUL flag bypass must be false");
    }
    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(wdir), "directory flag must be false");
    {
        char fifo_p[320]{};
        snprintf(fifo_p, sizeof(fifo_p), "%s/flag.fifo", wdir);
        TEST_ASSERT(mkfifo(fifo_p, 0600) == 0, "mkfifo");
        TEST_ASSERT(!u4_modem_gpl2_canary_enabled(fifo_p), "FIFO flag must fail-closed without blocking");
    }
    write_flag("1\n");
    TEST_ASSERT(symlink(flag_p, sym_p) == 0, "symlink");
    TEST_ASSERT(!u4_modem_gpl2_canary_enabled(sym_p), "symlink must be rejected by O_NOFOLLOW");

    /* Unaligned 16-byte codec round-trip using openmipcd IPC magic 'OMIP' (0x4F4D4950) */
    TEST_ASSERT(kU4OpenMipcIpcMagic == 0x4F4D4950u, "openmipcd IPC magic must be 'OMIP' 0x4F4D4950");
    uint8_t raw[19]{};
    U4ModemIpcHdr h_in {kU4OpenMipcIpcMagic, 0x0001u, 0x0000u, 0x12345678u, 512u};
    u4_encode_ipc_hdr(raw + 3, h_in);
    U4ModemIpcHdr h_out {};
    TEST_ASSERT(u4_decode_ipc_hdr(raw + 3, 16u, &h_out), "u4 decode");
    TEST_ASSERT(h_out.magic == h_in.magic && h_out.opcode == h_in.opcode &&
                h_out.flags == h_in.flags && h_out.seq == h_in.seq &&
                h_out.payload_len == h_in.payload_len, "u4 hdr mismatch");
    TEST_ASSERT(!u4_decode_ipc_hdr(raw + 3, 15u, &h_out), "short hdr accepted");
    h_in.payload_len = kU4ModemIpcMaxPayload + 1u;
    u4_encode_ipc_hdr(raw + 1, h_in);
    TEST_ASSERT(!u4_decode_ipc_hdr(raw + 1, 16u, &h_out), "oversized payload accepted");

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa {};
    TEST_ASSERT(strlen(sock_p) < sizeof(sa.sun_path), "u4 sock_p too long: %s", sock_p);
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_p);
    TEST_ASSERT(bind(lfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0 && listen(lfd, 2) == 0, "u4 bind");
    TEST_ASSERT(u4_modem_gpl2_probe_socket(sock_p, flag_p) == 0, "u4 probe expected 0");
    close(lfd);
    remove_tree_safe(wdir);
    return 0;
}

/* ============================================================================
 * 9. Multi-threaded Dual-SIM concurrent stress (TSan zero race, fd_delta == 0)
 * ============================================================================ */
struct StressCtx {
    AidlRadioV3Client *aidl;
    int cli_fd;
    int32_t slot;
    std::atomic<bool> *stop_responder;
    std::atomic<int> *errors;
    std::atomic<uint32_t> *seq_gen;
};

void *aidl_auto_responder(void *arg)
{
    auto *ctx = static_cast<StressCtx *>(arg);
    size_t cursor = 0;
    while (!ctx->stop_responder->load() || cursor < mock_binder_tx_count()) {
        size_t cnt = mock_binder_tx_count();
        if (cursor >= cnt) {
            usleep(200);
            continue;
        }
        const MockTxRecord *r = mock_binder_tx_at(cursor);
        if (!r) { ++cursor; continue; }
        int sl = (strstr(r->service, "slot2") != nullptr) ? 1 : 0;
        int32_t ser = 0;
        if (read_tx_serial(cursor, &ser) == 0) {
            AParcel *p = mock_parcel_new();
            int32_t r_err = ((cursor % 11u) == 0u) ? 2 : 0;
            write_resp_info(p, 0, ser, r_err);
            transaction_code_t rcode = 0;
            if (r->tx == 27u) rcode = 27u;
            else if (r->tx == 44u) rcode = 43u;
            else if (r->tx == 15u) { rcode = 16u; (void)AParcel_writeBool(p, (cursor & 1u) != 0u); }
            else if (r->tx == 43u) { rcode = 42u; (void)AParcel_writeBool(p, (cursor & 2u) != 0u); }
            else if (r->tx == 17u) rcode = 17u;
            else if (r->tx == 1u)  { rcode = 2u; (void)AParcel_writeInt32(p, (cursor & 1u) ? 0x1bfffe : 0x1bce0e); }
            if (rcode != 0) {
                mock_parcel_rewind(p);
                (void)mock_binder_deliver_tx(ctx->aidl->slots_[sl].net_resp, rcode, p);
            }
            mock_parcel_free(p);
        }
        ++cursor;
    }
    return nullptr;
}

void *stress_worker(void *arg)
{
    auto *ctx = static_cast<StressCtx *>(arg);
    const int32_t modes[6] = {40, 41, 20, 22, 11, 1};
    for (int i = 0; i < 40; ++i) {
        uint32_t sq = ctx->seq_gen->fetch_add(1u);
        int kind = i % 4;
        if (kind == 0) {
            struct dijun_ril_req_base req {ctx->slot, static_cast<int32_t>(sq), 430, i % 4};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), sq);
            if (ctx->aidl->Dispatch(ctx->cli_fd, hdr, reinterpret_cast<const uint8_t *>(&req)) != 0) {
                ctx->errors->fetch_add(1);
            }
        } else if (kind == 1) {
            struct dijun_ril_req_base req {ctx->slot, static_cast<int32_t>(sq), 431, 0};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(req), sq);
            if (ctx->aidl->Dispatch(ctx->cli_fd, hdr, reinterpret_cast<const uint8_t *>(&req)) != 0) {
                ctx->errors->fetch_add(1);
            }
        } else if (kind == 2) {
            struct dijun_ril_req_base req {ctx->slot, static_cast<int32_t>(sq), 411, modes[i % 6]};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(req), sq);
            if (ctx->aidl->Dispatch(ctx->cli_fd, hdr, reinterpret_cast<const uint8_t *>(&req)) != 0) {
                ctx->errors->fetch_add(1);
            }
        } else {
            struct dijun_ril_req_base req {ctx->slot, static_cast<int32_t>(sq), 410, 0};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(req), sq);
            if (ctx->aidl->Dispatch(ctx->cli_fd, hdr, reinterpret_cast<const uint8_t *>(&req)) != 0) {
                ctx->errors->fetch_add(1);
            }
        }
        if ((i % 10) == 0) {
            AidlRadioV3Client::ExpiredRequest exp[4]{};
            (void)ctx->aidl->SweepTimeouts(monotonic_ms(), exp, 4);
        }
        usleep(300);
    }
    return nullptr;
}

int test_concurrent_stress()
{
    mock_binder_reset();
    register_aidl_services();
    int sv[2] = {-1, -1};
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    /* Enlarge socket buffer for bursty responses */
    int buf_sz = 262144;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

    BridgeHub hub;
    AidlRadioV3Client aidl(&hub);
    TEST_ASSERT(aidl.TryProbe(), "TryProbe stress");

    std::atomic<bool> stop_resp{false};
    std::atomic<int> errors{0};
    std::atomic<uint32_t> seq_gen{5000};
    StressCtx rctx {&aidl, sv[0], 0, &stop_resp, &errors, &seq_gen};
    pthread_t resp_th{};
    TEST_ASSERT(pthread_create(&resp_th, nullptr, aidl_auto_responder, &rctx) == 0, "resp_th");

    StressCtx wctx[2] = {
        {&aidl, sv[0], 0, &stop_resp, &errors, &seq_gen},
        {&aidl, sv[0], 1, &stop_resp, &errors, &seq_gen},
    };
    pthread_t wth[2]{};
    TEST_ASSERT(pthread_create(&wth[0], nullptr, stress_worker, &wctx[0]) == 0, "wth0");
    TEST_ASSERT(pthread_create(&wth[1], nullptr, stress_worker, &wctx[1]) == 0, "wth1");

    int received = 0;
    const int expected = 80;
    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE]{};
    int64_t deadline = monotonic_ms() + 10000LL;
    while (received < expected && monotonic_ms() < deadline) {
        if (recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf), 50)) {
            ++received;
        }
    }
    pthread_join(wth[0], nullptr);
    pthread_join(wth[1], nullptr);
    stop_resp.store(true);
    pthread_join(resp_th, nullptr);
    while (recv_wire_pkt(sv[1], &rh, rbuf, sizeof(rbuf), 20)) {
        ++received;
    }

    TEST_ASSERT(errors.load() == 0, "stress dispatch errors=%d", errors.load());
    TEST_ASSERT(received == expected, "stress responses=%d want %d", received, expected);
    for (size_t i = 0; i < AidlRadioV3Client::kMaxNrOptTxns; ++i) {
        TEST_ASSERT(!aidl.nr_opt_txns_[i].used, "stress leaked nr_opt_txns_[%zu]", i);
    }
    aidl.Shutdown();
    close(sv[0]);
    close(sv[1]);

    /* 9b. Concurrent release_slot(0) vs binder-thread handle_net_resp rollback (TSan race/UAF gate) */
    {
        int rsv[2] = {-1, -1};
        TEST_ASSERT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rsv) == 0, "rsv socketpair");
        struct RaceArg {
            AIBinder *net_resp;
            int32_t s1;
            int32_t s2;
            std::atomic<int> *go;
        };
        auto race_fn = [](void *vp) -> void * {
            auto *a = static_cast<RaceArg *>(vp);
            AParcel *p1 = mock_parcel_new();
            write_resp_info(p1, 0, a->s1, 0);
            mock_parcel_rewind(p1);
            (void)mock_binder_deliver_tx(a->net_resp, 27u, p1);
            mock_parcel_free(p1);
            AParcel *p2 = mock_parcel_new();
            write_resp_info(p2, 0, a->s2, 2);
            mock_parcel_rewind(p2);
            a->go->store(1);
            (void)mock_binder_deliver_tx(a->net_resp, 43u, p2);
            mock_parcel_free(p2);
            return nullptr;
        };
        for (int it = 0; it < 60; ++it) {
            mock_binder_reset();
            register_aidl_services();
            BridgeHub rhub;
            AidlRadioV3Client raidl(&rhub);
            TEST_ASSERT(raidl.TryProbe(), "race TryProbe");
            pthread_mutex_lock(&raidl.mu_);
            raidl.cache_nr_option_mode_[0] = 3;
            raidl.cache_nr_option_valid_[0] = true;
            pthread_mutex_unlock(&raidl.mu_);
            size_t t0 = mock_binder_tx_count();
            struct dijun_ril_req_base req {0, it + 1, 430, 2};
            auto hdr = make_ril_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(req), static_cast<uint32_t>(it + 1));
            TEST_ASSERT(raidl.Dispatch(rsv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "race disp");
            int32_t s1 = 0, s2 = 0;
            TEST_ASSERT(read_tx_serial(t0, &s1) == 0 && read_tx_serial(t0 + 1, &s2) == 0, "race ser");
            AIBinder *nr = raidl.slots_[0].net_resp;
            AIBinder_incStrong(nr); /* Simulates kernel binder strong ref held during onTransact */
            std::atomic<int> go{0};
            RaceArg ra {nr, s1, s2, &go};
            pthread_t rth{};
            TEST_ASSERT(pthread_create(&rth, nullptr, race_fn, &ra) == 0, "race th");
            while (go.load() == 0) {}
            raidl.release_slot(0);
            pthread_join(rth, nullptr);
            AIBinder_decStrong(nr);
            /* Drain exact 1 response emitted by either handle_net_resp OR release_slot (never 0, never 2!) */
            struct dijun_sc_hdr40 drh {};
            uint8_t drb[DIJUN_SC_MAX_INLINE]{};
            TEST_ASSERT(recv_wire_pkt(rsv[1], &drh, drb, sizeof(drb), 50), "race it=%d lost reply!", it);
            TEST_ASSERT(!has_pending_wire_pkt(rsv[1], 0), "race it=%d duplicate reply!", it);
        }
        close(rsv[0]);
        close(rsv[1]);
    }
    return 0;
}

} /* namespace */

int main()
{
    int fds_before = count_open_fds();
    if (test_erat_34_table_exact() != 0) return 1;
    printf("[PASS] 1. 34-entry AT+ERAT table & override (31..33) exact check\n");
    if (test_adjust_raf_rules() != 0) return 1;
    printf("[PASS] 2. mtk_adjust_raf() all 6 rules + idempotence\n");
    if (test_ohos_pref_mode_mapping() != 0) return 1;
    printf("[PASS] 3. OHOS PreferredNetworkMode 33-entry bijection + no collision/escalation\n");
    if (test_at_parsers_and_e5gopt_masks() != 0) return 1;
    printf("[PASS] 4. AT+ERAT? / AT+E5GOPT? adversarial parser & 3-bit masks\n");
    if (test_at_channel_engine_e2e() != 0) return 1;
    printf("[PASS] 5. AtChannelEngine PTY E2E (ERAT/E5GOPT/incall-54/CME4-13)\n");
    if (test_aidl_v3_state_machine() != 0) return 1;
    printf("[PASS] 6. AIDL V3 tx=17/27/44/15/43 state machine, rollback & timeout dedup\n");
    if (test_vendor_c_fail_closed() != 0) return 1;
    printf("[PASS] 7. dijun_ril_vendor.c fail-closed & g_at_mode E5GOPT\n");
    if (test_mock_and_u4_contract() != 0) return 1;
    printf("[PASS] 8. MockSimEngine regression & U-4 modem-gpl2 canary IPC contract\n");
    if (test_concurrent_stress() != 0) return 1;
    printf("[PASS] 9. Multi-threaded Dual-SIM concurrent stress\n");
    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    printf("ALL 9/9 MOD10-WS-A SUITES PASSED (fd_delta=%d)\n", fd_delta);
    if (fd_delta != 0) {
        fprintf(stderr, "FD LEAK DETECTED: before=%d after=%d delta=%d\n", fds_before, fds_after, fd_delta);
        return 1;
    }
    return 0;
}
