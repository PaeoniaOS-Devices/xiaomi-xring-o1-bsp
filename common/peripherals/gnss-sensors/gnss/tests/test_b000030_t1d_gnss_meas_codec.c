/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t1d_gnss_meas_codec.c - Track 1D GnssMeasurement ABI & codec suite
 *
 * Covers:
 *   T1: Static & runtime sizeof/offsetof verification for OHOS .130 and MTK cmd=108/106 structs
 *   T2: 34,584 B cmd=108 golden vector (GPS L1+L5, BDS B1I+B1C+B2a, GAL E1+E5a, GLO G1)
 *   T3: OS4 +5.0 dB-Hz antenna bias (pos/zero/neg, baseband_cn0 excluded)
 *   T4: Exact fieldValidflags & clock.fieldValidFlags remapping (zero leak of AOSP bits)
 *   T5: All 14 OHOS codeCategory letters (upper/lower) + unknown/non-NUL code types
 *   T6: NaN / +Inf / -Inf / negative uncertainty / invalid freq / huge ert_unc sanitization
 *   T7: count=179 -> 128 priority truncation (retains dual-band + high CN0) & strict zero tail
 *   T8: Legacy cmd=106 (7,752 B) compatibility decode + zero tail
 *   T9: Malformed, truncated, oversized, NULL, and out-of-range count rejection
 *   T10: 16-thread concurrent decode stress (TSan race-free verification)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <math.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dijun_gnss_proto.h"
#include "dijun_mtk_mnl_proto.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            g_pass++;                                                              \
        } else {                                                                   \
            g_fail++;                                                              \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));      \
        }                                                                          \
    } while (0)

#define CHECK_NEAR(a, b, eps, msg) CHECK(fabs((double)(a) - (double)(b)) <= (eps), (msg))

static void wr_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void wr_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr_u64(uint8_t *p, uint64_t v)
{
    for (size_t i = 0; i < 8U; ++i) {
        p[i] = (uint8_t)((v >> (i * 8U)) & 0xffU);
    }
}

static void wr_f32(uint8_t *p, float f)
{
    uint32_t u = 0U;
    memcpy(&u, &f, sizeof(u));
    wr_u32(p, u);
}

static void wr_f64(uint8_t *p, double d)
{
    uint64_t u = 0ULL;
    memcpy(&u, &d, sizeof(u));
    wr_u64(p, u);
}

static void fill_meas_108(uint8_t *wire, size_t idx, uint32_t flags, int16_t svid,
                          uint8_t constell, double time_off, uint32_t state,
                          int64_t rx_sv_time, int64_t rx_sv_unc, double cn0,
                          double pr_rate, double pr_rate_unc, uint16_t adr_state,
                          double adr_m, double adr_unc_m, float freq_hz,
                          int64_t cycles, double phase, double phase_unc,
                          uint8_t multipath, double snr_db, double agc_db,
                          double baseband_cn0, const char *code)
{
    uint8_t *m = wire + 0x08U + idx * 0xc0U;
    memset(m, 0, 0xc0U);
    wr_u32(m + 0x00U, flags);
    wr_u16(m + 0x04U, (uint16_t)svid);
    m[0x06U] = constell;
    wr_f64(m + 0x08U, time_off);
    wr_u32(m + 0x10U, state);
    wr_u64(m + 0x18U, (uint64_t)rx_sv_time);
    wr_u64(m + 0x20U, (uint64_t)rx_sv_unc);
    wr_f64(m + 0x28U, cn0);
    wr_f64(m + 0x30U, pr_rate);
    wr_f64(m + 0x38U, pr_rate_unc);
    wr_u16(m + 0x40U, adr_state);
    wr_f64(m + 0x48U, adr_m);
    wr_f64(m + 0x50U, adr_unc_m);
    wr_f32(m + 0x58U, freq_hz);
    wr_u64(m + 0x60U, (uint64_t)cycles);
    wr_f64(m + 0x68U, phase);
    wr_f64(m + 0x70U, phase_unc);
    m[0x78U] = multipath;
    wr_f64(m + 0x80U, snr_db);
    wr_f64(m + 0x88U, 11.5); /* full_isb (unused in OHOS) */
    wr_f64(m + 0x90U, 1.25); /* full_isb_unc */
    wr_f64(m + 0x98U, -3.5); /* sat_isb */
    wr_f64(m + 0xa0U, 0.75); /* sat_isb_unc */
    wr_f64(m + 0xa8U, agc_db);
    wr_f64(m + 0xb0U, baseband_cn0);
    if (code) {
        size_t n = strlen(code);
        if (n > 7U) n = 7U;
        memcpy(m + 0xb8U, code, n);
    }
}

static void fill_clk_108(uint8_t *wire, uint16_t flags, int16_t leap, int64_t time_ns,
                         double time_unc, int64_t full_bias, double bias_ns,
                         double bias_unc, double drift, double drift_unc,
                         uint32_t discont, int64_t ert_ns, double ert_unc)
{
    uint8_t *c = wire + 0x8648U;
    memset(c, 0, 0x48U);
    wr_u16(c + 0x00U, flags);
    wr_u16(c + 0x02U, (uint16_t)leap);
    wr_u64(c + 0x08U, (uint64_t)time_ns);
    wr_f64(c + 0x10U, time_unc);
    wr_u64(c + 0x18U, (uint64_t)full_bias);
    wr_f64(c + 0x20U, bias_ns);
    wr_f64(c + 0x28U, bias_unc);
    wr_f64(c + 0x30U, drift);
    wr_f64(c + 0x38U, drift_unc);
    wr_u32(c + 0x40U, discont);
    wr_u64(wire + 0x86a8U, (uint64_t)ert_ns);
    wr_f64(wire + 0x86b0U, ert_unc);
}

static int range_is_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0U) return 0;
    }
    return 1;
}

static void test_t1_abi_layout(void)
{
    CHECK(sizeof(OhosGnssMeasurementInfo) == 0x5c80U, "T1: Info size == 0x5c80");
    CHECK(sizeof(OhosGnssClock) == 0x60U, "T1: Clock size == 0x60");
    CHECK(sizeof(OhosGnssMeasurement) == 0xb8U, "T1: Measurement size == 0xb8");
    CHECK(offsetof(OhosGnssMeasurementInfo, gnssClock) == 0x08U, "T1: Info.gnssClock @ 0x08");
    CHECK(offsetof(OhosGnssMeasurementInfo, gnssClock) + offsetof(OhosGnssClock, clockJumpThreshold) == 0x58U,
          "T1: Info.clockJumpThreshold @ 0x58");
    CHECK(offsetof(OhosGnssMeasurementInfo, gnssClock) + offsetof(OhosGnssClock, clockHWFreBiasIndicator) == 0x60U,
          "T1: Info.clockHWFreBiasIndicator @ 0x60");
    CHECK(offsetof(OhosGnssMeasurementInfo, gnssClock) + offsetof(OhosGnssClock, clockHWFreDriftIndicator) == 0x64U,
          "T1: Info.clockHWFreDriftIndicator @ 0x64");
    CHECK(offsetof(OhosGnssMeasurementInfo, elapsedRealtime) == 0x68U, "T1: Info.elapsedRealtime @ 0x68");
    CHECK(offsetof(OhosGnssMeasurementInfo, uncertainty) == 0x70U, "T1: Info.uncertainty @ 0x70");
    CHECK(offsetof(OhosGnssMeasurementInfo, measurementCount) == 0x78U, "T1: Info.measurementCount @ 0x78");
    CHECK(offsetof(OhosGnssMeasurementInfo, measurements) == 0x80U, "T1: Info.measurements @ 0x80");
    CHECK(offsetof(OhosGnssMeasurement, agcGain) == 0x88U, "T1: Meas.agcGain @ 0x88");
    CHECK(offsetof(OhosGnssMeasurement, codeCategory) == 0x90U, "T1: Meas.codeCategory @ 0x90");
    CHECK(offsetof(OhosGnssMeasurement, ionoCorrect) == 0x98U, "T1: Meas.ionoCorrect @ 0x98");
    CHECK(offsetof(OhosGnssMeasurement, tropCorrect) == 0xa0U, "T1: Meas.tropCorrect @ 0xa0");
    CHECK(offsetof(OhosGnssMeasurement, satelliteClockBias) == 0xa8U, "T1: Meas.satelliteClockBias @ 0xa8");
    CHECK(offsetof(OhosGnssMeasurement, satelliteClockDriftBias) == 0xb0U, "T1: Meas.satelliteClockDriftBias @ 0xb0");
    CHECK(sizeof(MnlGnssMeasurementWire) == 0xc0U, "T1: MnlGnssMeasurementWire == 0xc0");
    CHECK(sizeof(MnlGnssClockWire) == 0x48U, "T1: MnlGnssClockWire == 0x48");
    CHECK(sizeof(MnlGnssDataWire) == 0x8718U, "T1: MnlGnssDataWire == 0x8718 (34584B)");
    CHECK(offsetof(MnlGnssDataWire, is_full_tracking) == 0x8710U, "T1: MnlGnssDataWire.is_full_tracking @ 0x8710");
    CHECK(sizeof(MnlGpsMeasurementWire) == 0xf0U, "T1: MnlGpsMeasurementWire == 0xf0");
    CHECK(sizeof(MnlGpsClockWire) == 0x40U, "T1: MnlGpsClockWire == 0x40");
    CHECK(sizeof(MnlGpsDataWire) == 0x1e48U, "T1: MnlGpsDataWire == 0x1e48 (7752B)");
    CHECK(MTK_MNL2HAL_GPS_MEASUREMENT == 106, "T1: MTK_MNL2HAL_GPS_MEASUREMENT == 106");
    CHECK(MTK_MNL2HAL_GNSS_MEASUREMENT == 108, "T1: MTK_MNL2HAL_GNSS_MEASUREMENT == 108");
    CHECK(MTK_MNL_MAX_MEAS == 179U, "T1: MTK_MNL_MAX_MEAS == 179");
}

static void test_t2_golden_108_vector(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    static const struct {
        int16_t svid;
        uint8_t constell;
        float freq;
        double cn0;
        double bb_cn0;
        double agc;
        const char *code;
        uint32_t exp_code_cat;
        uint8_t mp;
    } kVec[8] = {
        { 12, OHOS_GNSS_CONSTELLATION_GPS,     DIJUN_GNSS_FREQ_GPS_L1_HZ,  34.5, 29.0, -3.25, "C", OHOS_GNSS_CODE_CAT_C, 2U },
        { 12, OHOS_GNSS_CONSTELLATION_GPS,     DIJUN_GNSS_FREQ_GPS_L5_HZ,  37.0, 31.5, -2.10, "Q", OHOS_GNSS_CODE_CAT_Q, 0U },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  DIJUN_GNSS_FREQ_BDS_B1I_HZ, 36.2, 30.0, -4.00, "I", OHOS_GNSS_CODE_CAT_I, 1U },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  DIJUN_GNSS_FREQ_BDS_B1C_HZ, 33.8, 28.0, -3.75, "P", OHOS_GNSS_CODE_CAT_P, 2U },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  DIJUN_GNSS_FREQ_BDS_B2A_HZ, 38.4, 33.0, -1.90, "X", OHOS_GNSS_CODE_CAT_X, 2U },
        { 24, OHOS_GNSS_CONSTELLATION_GALILEO, DIJUN_GNSS_FREQ_GAL_E1_HZ,  31.0, 26.0, -5.10, "C", OHOS_GNSS_CODE_CAT_C, 0U },
        { 24, OHOS_GNSS_CONSTELLATION_GALILEO, DIJUN_GNSS_FREQ_GAL_E5A_HZ, 35.6, 30.4, -2.40, "Q", OHOS_GNSS_CODE_CAT_Q, 2U },
        {  7, OHOS_GNSS_CONSTELLATION_GLONASS, DIJUN_GNSS_FREQ_GLO_G1_HZ,  29.5, 24.5, -6.20, "C", OHOS_GNSS_CODE_CAT_C, 1U },
    };

    memset(wire, 0, 0x8718U);
    memset(out, 0xA5, sizeof(*out)); /* Poison output to prove unused slots are zeroed */
    wr_u64(wire + 0x00U, 8ULL);

    uint32_t all_mtk_flags = MTK_GNSS_MEAS_FLAG_HAS_SNR |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC |
                             MTK_GNSS_MEAS_FLAG_HAS_AGC;
    for (size_t i = 0; i < 8U; ++i) {
        fill_meas_108(wire, i, all_mtk_flags | (1U << 3) | (1U << 15),
                      kVec[i].svid, kVec[i].constell, 1.25 + (double)i,
                      0x0001FFFFU | 0x001E0000U,
                      123456789000LL + (int64_t)i * 1000LL, 15LL,
                      kVec[i].cn0, -250.5 + (double)i, 0.35,
                      (uint16_t)(0x0005U | 0x00F0U),
                      100.25 + (double)i, 0.02, kVec[i].freq,
                      42000LL + (int64_t)i, 0.625, 0.004,
                      kVec[i].mp, 28.0 + (double)i, kVec[i].agc,
                      kVec[i].bb_cn0, kVec[i].code);
    }
    fill_clk_108(wire, 0x00FFU, 18, 987654321012345LL, 2.5,
                 -1449000000000000000LL, -0.375, 12.5, -15.25, 0.75, 9U,
                 555666777888LL, 1234.9);
    wire[0x8710U] = 1U;

    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0, "T2: decode cmd=108 golden");
    CHECK(out->size == 0x5c80U, "T2: out->size == 0x5c80");
    CHECK(out->measurementCount == 8U, "T2: out->measurementCount == 8");
    CHECK(out->gnssClock.size == 0x60U, "T2: clock.size == 0x60");
    CHECK(out->gnssClock.fieldValidFlags == 0x007FU, "T2: clock bit 7 masked (0xFF -> 0x7F)");
    CHECK(out->gnssClock.leapSecond == 18, "T2: clock.leapSecond == 18");
    CHECK(out->gnssClock.receiverClockTime == 987654321012345LL, "T2: clock.receiverClockTime");
    CHECK_NEAR(out->gnssClock.timeUncertainty, 2.5, 1e-9, "T2: clock.timeUncertainty");
    CHECK(out->gnssClock.rcvClockFullBias == -1449000000000000000LL, "T2: clock.rcvClockFullBias");
    CHECK_NEAR(out->gnssClock.rcvClockSubBias, -0.375, 1e-9, "T2: clock.rcvClockSubBias");
    CHECK_NEAR(out->gnssClock.biasUncertainty, 12.5, 1e-9, "T2: clock.biasUncertainty");
    CHECK_NEAR(out->gnssClock.clockDrift, -15.25, 1e-9, "T2: clock.clockDrift");
    CHECK_NEAR(out->gnssClock.clockDriftUncertainty, 0.75, 1e-9, "T2: clock.clockDriftUncertainty");
    CHECK(out->gnssClock.clockInterruptCnt == 9U, "T2: clock.clockInterruptCnt == 9");
    CHECK(out->gnssClock.clockJumpThreshold == 0.0, "T2: clock.clockJumpThreshold == 0");
    CHECK(out->gnssClock.clockHWFreBiasIndicator == 0U, "T2: clock.clockHWFreBiasIndicator == 0");
    CHECK(out->gnssClock.clockHWFreDriftIndicator == 0U, "T2: clock.clockHWFreDriftIndicator == 0");
    CHECK(out->elapsedRealtime == 555666777888ULL, "T2: elapsedRealtime exact");
    CHECK(out->uncertainty == 1234ULL, "T2: elapsedRealtime uncertainty exact");

    for (size_t i = 0; i < 8U; ++i) {
        const OhosGnssMeasurement *m = &out->measurements[i];
        CHECK(m->size == 0xb8U, "T2: meas.size == 0xb8");
        CHECK(m->fieldValidflags == 0x3FU, "T2: meas.fieldValidflags == 0x3F (no bit 6..9 leak)");
        CHECK(m->satelliteId == kVec[i].svid, "T2: meas.satelliteId");
        CHECK(m->constellationCategory == (int16_t)kVec[i].constell, "T2: meas.constellationCategory");
        CHECK(m->syncState == 0x0001FFFFU, "T2: meas.syncState masked to 0x1FFFF");
        CHECK(m->accumulatedDeltaRangeFlag == 0x0005U, "T2: meas.adrFlag masked to 0x0F");
        CHECK_NEAR(m->cn0, kVec[i].cn0 + 5.0, 1e-9, "T2: meas.cn0 has OS4 +5.0 dB-Hz bias");
        CHECK_NEAR(m->carrierFrequency, kVec[i].freq, 1.0, "T2: meas.carrierFrequency");
        CHECK(m->carrierCyclesCount == 42000LL + (int64_t)i, "T2: meas.carrierCyclesCount");
        CHECK_NEAR(m->carrierPhase, 0.625, 1e-9, "T2: meas.carrierPhase");
        CHECK_NEAR(m->carrierPhaseUncertainty, 0.004, 1e-9, "T2: meas.carrierPhaseUncertainty");
        CHECK(m->multipathFlag == (uint32_t)kVec[i].mp, "T2: meas.multipathFlag");
        CHECK_NEAR(m->agcGain, kVec[i].agc, 1e-9, "T2: meas.agcGain");
        CHECK(m->codeCategory == kVec[i].exp_code_cat, "T2: meas.codeCategory");
        CHECK(m->ionoCorrect == 0.0 && m->tropCorrect == 0.0 &&
              m->satelliteClockBias == 0.0 && m->satelliteClockDriftBias == 0.0,
              "T2: OHOS correction tail fields strictly zero");
    }
    CHECK(range_is_zero((const uint8_t *)&out->measurements[8],
                        (OHOS_GNSS_MAX_MEASUREMENTS - 8U) * sizeof(OhosGnssMeasurement)),
          "T2: unused slots [8..127] strictly zeroed");
}

static void test_t3_cn0_bias_and_t4_bitmask(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    /* T3: +5.0 dB-Hz only when c_n0_dbhz > 0.0; baseband_cn0 never added */
    memset(wire, 0, 0x8718U);
    wr_u64(wire + 0x00U, 3ULL);
    fill_meas_108(wire, 0, 0U, 1, 1, 0.0, 0U, 0, 0, 20.0, 0.0, 0.0, 0U, 0.0, 0.0,
                  DIJUN_GNSS_FREQ_GPS_L1_HZ, 0, 0.0, 0.0, 0U, 0.0, 0.0, 99.0, "C");
    fill_meas_108(wire, 1, 0U, 2, 1, 0.0, 0U, 0, 0, 0.0, 0.0, 0.0, 0U, 0.0, 0.0,
                  DIJUN_GNSS_FREQ_GPS_L1_HZ, 0, 0.0, 0.0, 0U, 0.0, 0.0, 50.0, "C");
    fill_meas_108(wire, 2, 0U, 3, 1, 0.0, 0U, 0, 0, -2.5, 0.0, 0.0, 0U, 0.0, 0.0,
                  DIJUN_GNSS_FREQ_GPS_L1_HZ, 0, 0.0, 0.0, 0U, 0.0, 0.0, 50.0, "C");
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0, "T3: decode");
    CHECK_NEAR(out->measurements[0].cn0, 25.0, 1e-9, "T3: positive cn0 -> +5.0");
    CHECK_NEAR(out->measurements[1].cn0, 0.0, 1e-9, "T3: zero cn0 unchanged");
    CHECK_NEAR(out->measurements[2].cn0, -2.5, 1e-9, "T3: negative cn0 unchanged");

    /* T4: Individual bitmask remapping + rejecting AOSP-only bits */
    static const struct {
        uint32_t mtk;
        uint32_t ohos;
    } kBits[7] = {
        { MTK_GNSS_MEAS_FLAG_HAS_SNR,               OHOS_GNSS_MEAS_VALID_SNR },
        { MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ,      OHOS_GNSS_MEAS_VALID_CARRIER_FREQ },
        { MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES,    OHOS_GNSS_MEAS_VALID_CARRIER_CYCLES },
        { MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE,     OHOS_GNSS_MEAS_VALID_CARRIER_PHASE },
        { MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC, OHOS_GNSS_MEAS_VALID_CARRIER_PHASE_UNC },
        { MTK_GNSS_MEAS_FLAG_HAS_AGC,               OHOS_GNSS_MEAS_VALID_AGC },
        { 0xFFFFC1FEU,                              0U }, /* all non-mapped bits (1..8, 14..31) */
    };
    memset(wire, 0, 0x8718U);
    wr_u64(wire + 0x00U, 7ULL);
    for (size_t i = 0; i < 7U; ++i) {
        fill_meas_108(wire, i, kBits[i].mtk, (int16_t)(i + 1), 9U, 0.0, 0xFFFFFFFFU,
                      0, 0, 10.0, 0.0, 0.0, 0xFFFFU, 0.0, 0.0,
                      DIJUN_GNSS_FREQ_GPS_L5_HZ, 7LL, 0.5, 0.01,
                      9U, 20.0, -4.0, 10.0, "C");
    }
    fill_clk_108(wire, 0xFFFFU, 0, 0, 0.0, 0, 0.0, 0.0, 0.0, 0.0, 0U, -100LL, 5.0);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0, "T4: decode bitmasks");
    CHECK(out->gnssClock.fieldValidFlags == 0x007FU, "T4: clock 0xFFFF -> 0x007F");
    CHECK(out->elapsedRealtime == 0ULL, "T4: negative elapsed_realtime_ns -> 0");
    for (size_t i = 0; i < 7U; ++i) {
        CHECK(out->measurements[i].fieldValidflags == kBits[i].ohos, "T4: per-bit remap exact");
        CHECK(out->measurements[i].constellationCategory == 0, "T4: out-of-range constellation -> 0");
        CHECK(out->measurements[i].multipathFlag == 0U, "T4: out-of-range multipath -> 0");
        CHECK(out->measurements[i].syncState == 0x1FFFFU, "T4: syncState masked");
        CHECK(out->measurements[i].accumulatedDeltaRangeFlag == 0x0FU, "T4: adrFlag masked");
    }
}

static void test_t5_code_categories(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    static const struct {
        const char *code;
        uint32_t expected;
    } kCodes[] = {
        { "A", OHOS_GNSS_CODE_CAT_A }, { "b", OHOS_GNSS_CODE_CAT_B },
        { "C", OHOS_GNSS_CODE_CAT_C }, { "I", OHOS_GNSS_CODE_CAT_I },
        { "l", OHOS_GNSS_CODE_CAT_L }, { "M", OHOS_GNSS_CODE_CAT_M },
        { "N", OHOS_GNSS_CODE_CAT_N }, { "p", OHOS_GNSS_CODE_CAT_P },
        { "Q", OHOS_GNSS_CODE_CAT_Q }, { "S", OHOS_GNSS_CODE_CAT_S },
        { "w", OHOS_GNSS_CODE_CAT_W }, { "X", OHOS_GNSS_CODE_CAT_X },
        { "Y", OHOS_GNSS_CODE_CAT_Y }, { "z", OHOS_GNSS_CODE_CAT_Z },
        { "",  OHOS_GNSS_CODE_CAT_UNKNOWN }, { "D", OHOS_GNSS_CODE_CAT_UNKNOWN },
        { "?", OHOS_GNSS_CODE_CAT_UNKNOWN }, { "0", OHOS_GNSS_CODE_CAT_UNKNOWN },
    };
    memset(wire, 0, 0x8718U);
    size_t n = sizeof(kCodes) / sizeof(kCodes[0]);
    wr_u64(wire + 0x00U, (uint64_t)n);
    for (size_t i = 0; i < n; ++i) {
        fill_meas_108(wire, i, 0U, (int16_t)(i + 1), 1U, 0.0, 0U, 0, 0, 15.0,
                      0.0, 0.0, 0U, 0.0, 0.0, DIJUN_GNSS_FREQ_GPS_L1_HZ, 0, 0.0, 0.0,
                      0U, 0.0, 0.0, 0.0, kCodes[i].code);
    }
    /* Overwrite slot 0 code_type with non-NUL-terminated 8 bytes starting with 'X' */
    memset(wire + 0x08U + 0xb8U, 'X', 8U);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0, "T5: decode code categories");
    CHECK(out->measurements[0].codeCategory == OHOS_GNSS_CODE_CAT_X, "T5: non-NUL 8B code_type safe");
    for (size_t i = 1; i < n; ++i) {
        CHECK(out->measurements[i].codeCategory == kCodes[i].expected, "T5: codeCategory exact");
    }
}

static void test_t6_nonfinite_sanitization(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    memset(wire, 0, 0x8718U);
    wr_u64(wire + 0x00U, 1ULL);
    uint32_t all_mtk_flags = MTK_GNSS_MEAS_FLAG_HAS_SNR |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE |
                             MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC |
                             MTK_GNSS_MEAS_FLAG_HAS_AGC;
    fill_meas_108(wire, 0, all_mtk_flags, 5, 1U, NAN, 1U, 10, 1, INFINITY,
                  -INFINITY, -5.0, 1U, NAN, -1.0, -10.0f, 3LL, NAN, -0.5,
                  0U, NAN, INFINITY, NAN, "C");
    fill_clk_108(wire, 0x007FU, 18, 100LL, NAN, -200LL, INFINITY, -1.0, NAN, -2.0, 1U,
                 1000LL, 1e30);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0, "T6: decode NaN/Inf");
    const OhosGnssMeasurement *m = &out->measurements[0];
    /* Only CARRIER_CYCLES remains valid; SNR/FREQ/PHASE/PHASE_UNC/AGC cleared */
    CHECK(m->fieldValidflags == OHOS_GNSS_MEAS_VALID_CARRIER_CYCLES, "T6: invalid float bits cleared");
    CHECK(m->cn0 == 0.0 && m->timeOffset == 0.0 && m->pseudorangeRate == 0.0 &&
          m->pseudorangeRateUncertainty == 0.0 && m->accumulatedDeltaRange == 0.0 &&
          m->accumulatedDeltaRangeUncertainty == 0.0 && m->carrierFrequency == 0.0f &&
          m->carrierPhase == 0.0 && m->carrierPhaseUncertainty == 0.0 && m->agcGain == 0.0,
          "T6: all non-finite/negative meas fields sanitized to 0");
    CHECK(out->gnssClock.fieldValidFlags == (OHOS_GNSS_CLK_VALID_LEAP_SECOND | OHOS_GNSS_CLK_VALID_FULL_BIAS),
          "T6: non-finite clock validity bits cleared");
    CHECK(out->gnssClock.timeUncertainty == 0.0 && out->gnssClock.rcvClockSubBias == 0.0 &&
          out->gnssClock.biasUncertainty == 0.0 && out->gnssClock.clockDrift == 0.0 &&
          out->gnssClock.clockDriftUncertainty == 0.0, "T6: clock fields sanitized to 0");
    CHECK(out->uncertainty == 0ULL, "T6: huge elapsed_realtime_unc_ns clamped without UB");
}

static void test_t7_truncation_179_to_128(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    memset(wire, 0, 0x8718U);
    memset(out, 0xCC, sizeof(*out));
    wr_u64(wire + 0x00U, (uint64_t)MTK_MNL_MAX_MEAS);

    /* Slots 0..149: 150 L1 single-band satellites with CN0 10.0..45.0 */
    for (size_t i = 0; i < 150U; ++i) {
        fill_meas_108(wire, i, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ | MTK_GNSS_MEAS_FLAG_HAS_SNR,
                      (int16_t)(100 + (int)i), OHOS_GNSS_CONSTELLATION_GPS, 0.0, 1U, 0, 0,
                      10.0 + (double)(i % 36U), 0.0, 0.0, 0U, 0.0, 0.0,
                      DIJUN_GNSS_FREQ_GPS_L1_HZ, 0, 0.0, 0.0, 0U, 20.0, 0.0, 0.0, "C");
    }
    /* Slots 150..174: 25 dual-band (L5/B2a/E5a) satellites with moderate CN0=18.0 -> MUST be kept! */
    for (size_t i = 150U; i < 175U; ++i) {
        float f = (i % 3U == 0U) ? DIJUN_GNSS_FREQ_GPS_L5_HZ
                : (i % 3U == 1U) ? DIJUN_GNSS_FREQ_BDS_B2A_HZ
                                 : DIJUN_GNSS_FREQ_GAL_E5A_HZ;
        fill_meas_108(wire, i, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ | MTK_GNSS_MEAS_FLAG_HAS_SNR,
                      (int16_t)(500 + (int)(i - 150U)), OHOS_GNSS_CONSTELLATION_BEIDOU, 0.0, 1U,
                      0, 0, 18.0, 0.0, 0.0, 0U, 0.0, 0.0, f, 0, 0.0, 0.0, 0U, 20.0, 0.0, 0.0, "Q");
    }
    /* Slots 175..178: 4 dual-band satellites with CN0=0.0 -> MUST NOT displace valid L1 satellites */
    for (size_t i = 175U; i < 179U; ++i) {
        fill_meas_108(wire, i, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ,
                      (int16_t)(900 + (int)(i - 175U)), OHOS_GNSS_CONSTELLATION_GPS, 0.0, 0U,
                      0, 0, 0.0, 0.0, 0.0, 0U, 0.0, 0.0,
                      DIJUN_GNSS_FREQ_GPS_L5_HZ, 0, 0.0, 0.0, 0U, 0.0, 0.0, 0.0, "Q");
    }

    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0, "T7: decode 179 -> 128");
    CHECK(out->measurementCount == 128U, "T7: truncated to exactly 128");
    int kept_valid_dual = 0;
    int kept_zero_dual = 0;
    int kept_l1 = 0;
    double min_l1_cn0 = 999.0;
    for (size_t i = 0; i < 128U; ++i) {
        const OhosGnssMeasurement *m = &out->measurements[i];
        if (m->satelliteId >= 500 && m->satelliteId < 525) kept_valid_dual++;
        if (m->satelliteId >= 900) kept_zero_dual++;
        if (m->satelliteId >= 100 && m->satelliteId < 250) {
            kept_l1++;
            if (m->cn0 < min_l1_cn0) min_l1_cn0 = m->cn0;
        }
    }
    CHECK(kept_valid_dual == 25, "T7: all 25 valid dual-band satellites retained");
    CHECK(kept_zero_dual == 0, "T7: zero-CN0 dual-band satellites dropped");
    CHECK(kept_l1 == 103, "T7: exactly 103 L1 satellites retained");
    /* 150 = 4*36 + 6: values 11..35 give 25*4 = 100 sats, plus 3 of the 4 sats at value 10
     * -> lowest kept L1 raw CN0 = 10.0 + 10.0 = 20.0 (+5.0 bias -> 25.0). */
    CHECK_NEAR(min_l1_cn0, 25.0, 1e-9, "T7: highest-CN0 L1 satellites retained (min=25.0)");

    /* Exact 128 boundary & count=0 */
    wr_u64(wire + 0x00U, 128ULL);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0 && out->measurementCount == 128U,
          "T7: exact count=128 succeeds");
    memset(out, 0xEE, sizeof(*out));
    wr_u64(wire + 0x00U, 0ULL);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == 0 && out->measurementCount == 0U,
          "T7: count=0 succeeds");
    CHECK(range_is_zero((const uint8_t *)out->measurements, sizeof(out->measurements)),
          "T7: count=0 zeroes all 128 slots");
}

static void test_t8_legacy_106_compat(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    memset(wire, 0, 0x1e48U);
    memset(out, 0x77, sizeof(*out));
    wr_u64(wire + 0x00U, 2ULL);

    uint8_t *m0 = wire + 0x08U;
    wr_u32(m0 + 0x00U, MTK_GNSS_MEAS_FLAG_HAS_SNR | MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ |
                       MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES | MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE |
                       MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC | MTK_GNSS_MEAS_FLAG_HAS_AGC);
    m0[0x04U] = 17U;
    wr_f64(m0 + 0x08U, 2.5);
    wr_u16(m0 + 0x10U, 0x000FU);
    wr_u64(m0 + 0x18U, 400000000000ULL);
    wr_u64(m0 + 0x20U, 20ULL);
    wr_f64(m0 + 0x28U, 30.0);
    wr_f64(m0 + 0x30U, -100.0);
    wr_f64(m0 + 0x38U, 0.5);
    wr_u16(m0 + 0x40U, 0x0003U);
    wr_f64(m0 + 0x48U, 55.5);
    wr_f64(m0 + 0x50U, 0.1);
    wr_f32(m0 + 0x78U, DIJUN_GNSS_FREQ_GPS_L1_HZ);
    wr_u64(m0 + 0x80U, 12345ULL);
    wr_f64(m0 + 0x88U, 0.25);
    wr_f64(m0 + 0x90U, 0.002);
    m0[0xb8U] = 2U;
    wr_f64(m0 + 0xc0U, 27.0);

    uint8_t *m1 = wire + 0x08U + 0xf0U;
    m1[0x04U] = 22U;
    wr_f64(m1 + 0x28U, 0.0);

    uint8_t *clk = wire + 0x1e08U;
    wr_u16(clk + 0x00U, 0x00FFU);
    wr_u16(clk + 0x02U, 18U);
    wr_u64(clk + 0x08U, 999999ULL);

    CHECK(mtk_decode_gps_measurement_106(wire, 0x1e48U, out) == 0, "T8: decode cmd=106");
    CHECK(out->measurementCount == 2U, "T8: cmd=106 count == 2");
    CHECK(out->gnssClock.fieldValidFlags == 0x007FU, "T8: cmd=106 clock bit 7 masked");
    CHECK(out->gnssClock.receiverClockTime == 999999LL, "T8: cmd=106 clock time");
    CHECK(out->measurements[0].constellationCategory == (int16_t)OHOS_GNSS_CONSTELLATION_GPS,
          "T8: cmd=106 GPS constellation");
    CHECK(out->measurements[0].satelliteId == 17, "T8: cmd=106 PRN 17");
    CHECK_NEAR(out->measurements[0].cn0, 35.0, 1e-9, "T8: cmd=106 +5.0 dB-Hz bias");
    /* Legacy GpsMeasurement has no AGC -> bit 5 cleared */
    CHECK(out->measurements[0].fieldValidflags == 0x1FU, "T8: cmd=106 flags == 0x1F (no AGC)");
    CHECK(out->measurements[0].codeCategory == OHOS_GNSS_CODE_CAT_UNKNOWN, "T8: cmd=106 code UNKNOWN");
    CHECK(out->measurements[0].agcGain == 0.0, "T8: cmd=106 agcGain == 0");
    CHECK(out->measurements[1].cn0 == 0.0, "T8: cmd=106 zero cn0 unchanged");
    CHECK(range_is_zero((const uint8_t *)&out->measurements[2],
                        (OHOS_GNSS_MAX_MEASUREMENTS - 2U) * sizeof(OhosGnssMeasurement)),
          "T8: cmd=106 unused slots [2..127] strictly zeroed");
}

static void test_t9_reject_malformed(uint8_t *wire, OhosGnssMeasurementInfo *out)
{
    memset(wire, 0, 0x8718U);
    CHECK(mtk_decode_gnss_measurement_108(NULL, 0x8718U, out) == -1, "T9: 108 NULL wire");
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, NULL) == -1, "T9: 108 NULL out");
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8717U, out) == -1, "T9: 108 short len");
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8719U, out) == -1, "T9: 108 long len");
    wr_u64(wire + 0x00U, 180ULL);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == -1, "T9: 108 count=180");
    wr_u64(wire + 0x00U, UINT64_MAX);
    CHECK(mtk_decode_gnss_measurement_108(wire, 0x8718U, out) == -1, "T9: 108 count=UINT64_MAX");

    CHECK(mtk_decode_gps_measurement_106(NULL, 0x1e48U, out) == -1, "T9: 106 NULL wire");
    CHECK(mtk_decode_gps_measurement_106(wire, 0x1e48U, NULL) == -1, "T9: 106 NULL out");
    CHECK(mtk_decode_gps_measurement_106(wire, 0x1e47U, out) == -1, "T9: 106 short len");
    CHECK(mtk_decode_gps_measurement_106(wire, 0x1e49U, out) == -1, "T9: 106 long len");
    wr_u64(wire + 0x00U, 33ULL);
    CHECK(mtk_decode_gps_measurement_106(wire, 0x1e48U, out) == -1, "T9: 106 count=33");
    wr_u64(wire + 0x00U, UINT64_MAX);
    CHECK(mtk_decode_gps_measurement_106(wire, 0x1e48U, out) == -1, "T9: 106 count=UINT64_MAX");
}

typedef struct {
    const uint8_t *wire;
    int ok;
} ThrCtx;

static void *thr_decode_worker(void *arg)
{
    ThrCtx *ctx = (ThrCtx *)arg;
    OhosGnssMeasurementInfo *out = (OhosGnssMeasurementInfo *)malloc(sizeof(*out));
    if (!out) {
        ctx->ok = 0;
        return NULL;
    }
    int ok = 1;
    for (int i = 0; i < 64; ++i) {
        if (mtk_decode_gnss_measurement_108(ctx->wire, 0x8718U, out) != 0 ||
            out->measurementCount != 128U) {
            ok = 0;
            break;
        }
    }
    free(out);
    ctx->ok = ok;
    return NULL;
}

static void test_t10_concurrent_stress(uint8_t *wire)
{
    memset(wire, 0, 0x8718U);
    wr_u64(wire + 0x00U, (uint64_t)MTK_MNL_MAX_MEAS);
    for (size_t i = 0; i < MTK_MNL_MAX_MEAS; ++i) {
        float f = (i % 5U == 0U) ? DIJUN_GNSS_FREQ_GPS_L5_HZ : DIJUN_GNSS_FREQ_GPS_L1_HZ;
        fill_meas_108(wire, i, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ | MTK_GNSS_MEAS_FLAG_HAS_AGC,
                      (int16_t)(i + 1U), OHOS_GNSS_CONSTELLATION_GPS, 0.0, 1U, 0, 0,
                      20.0 + (double)(i % 25U), 0.0, 0.0, 0U, 0.0, 0.0, f, 0, 0.0, 0.0,
                      0U, 20.0, -3.0, 19.0, "C");
    }
    pthread_t th[16];
    ThrCtx ctx[16];
    for (int i = 0; i < 16; ++i) {
        ctx[i].wire = wire;
        ctx[i].ok = 0;
        CHECK(pthread_create(&th[i], NULL, thr_decode_worker, &ctx[i]) == 0, "T10: spawn thread");
    }
    int all_ok = 1;
    for (int i = 0; i < 16; ++i) {
        pthread_join(th[i], NULL);
        if (!ctx[i].ok) all_ok = 0;
    }
    CHECK(all_ok == 1, "T10: 16-thread concurrent decode 100% succeeded");
}

int main(void)
{
    uint8_t *wire = (uint8_t *)calloc(1U, 0x8718U);
    OhosGnssMeasurementInfo *out = (OhosGnssMeasurementInfo *)calloc(1U, sizeof(*out));
    if (!wire || !out) {
        free(wire);
        free(out);
        fprintf(stderr, "OOM\n");
        return 2;
    }

    test_t1_abi_layout();
    test_t2_golden_108_vector(wire, out);
    test_t3_cn0_bias_and_t4_bitmask(wire, out);
    test_t5_code_categories(wire, out);
    test_t6_nonfinite_sanitization(wire, out);
    test_t7_truncation_179_to_128(wire, out);
    test_t8_legacy_106_compat(wire, out);
    test_t9_reject_malformed(wire, out);
    test_t10_concurrent_stress(wire);

    free(wire);
    free(out);
    printf("B000030_T1D_GNSS_MEAS_CODEC pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
