/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w6_spatializer_ht_mutex.c - Comprehensive R4P10-W6 Deliverable 1 Host 5-Mode Tests:
 *   1. Isolated Spatializer engine: ro.product.brand=Xiaomi compat check (pos/neg Fail-Closed),
 *      structural libswdapaidl.so symbol-clash rejection, real dax-default-spatializer.xml parsing,
 *      dlopen mock_swspatializer.so, 5.1 & 2.0 (LDAC/LHDC V5) 256f + 960f FIFO, YPR->Q7 math,
 *      binaural rotation delta, recenter, NaN rejection.
 *   2. Universal Head Tracker (xr_head_tracker): #AndroidHeadTracker#1.0 name & 170B HID descriptor
 *      validation, 13B Android HID reports + discontinuity, 20B Xiaomi Buds frames + checksum reject,
 *      quaternion LPF smoothing, stage-orientation fusion, manual & stillness auto-recenter,
 *      headset unplug Fail-Closed (OHOS SENSOR_TYPE_ID_HEADPOSTURE = 268 returns -ENODEV).
 *   3. Full Cross-Process/UDS Acoustic Mutex E2E:
 *      dijun_ht_daemon -> dijun_spatializer_worker -> dijun_sidecar_bridge (audio.v1) + xr_spatial_dap_dap:
 *      - spatial audio effect active transforms PCM;
 *      - BT Spatializer ON sets dax3_spatial_bypass=1 -> spatial audio effect becomes bit-exact pass-through;
 *      - Head pose feeds binaural delta & OHOS posture 268;
 *      - Headset disconnect clears dax3_spatial_bypass=0 -> spatial audio effect resumes seamlessly;
 *      - Unexpected worker crash/disconnect -> SessionReaper clears dax3_spatial_bypass=0;
 *      - Route switch BT_A2DP -> SPEAKER clears dax3_spatial_bypass=0.
 *   4. dijun_audio_vdi.c SetExtraParams / GetExtraParams / UpdateAudioRoute integration (LDAC & LHDC V5).
 *   5. 8-thread TSan concurrency stress + strict fd_delta == 0.
 */
#define _GNU_SOURCE
#include "iaudio_manager_vdi.h"
#include "dijun_r4p10_contracts.h"
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"
#include "xr_spatial_dap_dap.h"
#include "xr_head_tracker.h"
#include "xr_spatializer_engine.h"

#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static void fill_5p1_center(int16_t *pcm, size_t frames, uint32_t sr)
{
    memset(pcm, 0, frames * 6u * sizeof(int16_t));
    for (size_t i = 0u; i < frames; i++) {
        double t = (double)i / (double)sr;
        double s = 0.60 * sin(2.0 * M_PI * 660.0 * t) + 0.25 * sin(2.0 * M_PI * 1980.0 * t);
        pcm[i * 6u + 2u] = (int16_t)(s * 16000.0);
    }
}

static void fill_stereo_tone(int16_t *pcm, size_t frames, uint32_t sr)
{
    for (size_t i = 0u; i < frames; i++) {
        double t = (double)i / (double)sr;
        double sl = 0.35 * sin(2.0 * M_PI * 440.0 * t) + 0.18 * sin(2.0 * M_PI * 2200.0 * t);
        double sr_s = 0.35 * sin(2.0 * M_PI * 440.0 * t) + 0.18 * sin(2.0 * M_PI * 2200.0 * t);
        pcm[i * 2u + 0u] = (int16_t)(sl * 28000.0);
        pcm[i * 2u + 1u] = (int16_t)(sr_s * 28000.0);
    }
}

static double rms_diff_s16(const int16_t *a, const int16_t *b, size_t n)
{
    double acc = 0.0;
    for (size_t i = 0u; i < n; i++) {
        double d = (double)a[i] - (double)b[i];
        acc += d * d;
    }
    return n ? sqrt(acc / (double)n) : 0.0;
}

static double measure_ild_db(const int16_t *stereo, size_t skip, size_t frames)
{
    double sl = 0.0, sr = 0.0;
    size_t n = 0u;
    for (size_t i = skip; i < frames; i++) {
        double l = (double)stereo[i * 2u + 0u];
        double r = (double)stereo[i * 2u + 1u];
        sl += l * l;
        sr += r * r;
        n++;
    }
    double rl = n ? sqrt(sl / (double)n) : 0.0;
    double rr = n ? sqrt(sr / (double)n) : 0.0;
    return 20.0 * log10((rl + 1.0) / (rr + 1.0));
}

static int uds_connect_seqpacket(const char *path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

/* --- Test 1: Spatializer Engine Isolation, XML, Compat & DSP --- */
static void test_spatializer_engine_isolation(void)
{
    const char *mock_lib = getenv("DIJUN_SPATIALIZER_LIB_PATH");
    const char *xml_path = getenv("DIJUN_SPATIALIZER_XML_PATH");
    CHECK(mock_lib != NULL && mock_lib[0] != '\0', "DIJUN_SPATIALIZER_LIB_PATH set for host test");

    /* Brand compat negative Fail-Closed */
    setenv("DIJUN_SPATIALIZER_BRAND", "GenericOther", 1);
    {
        struct xr_spat_ctx neg;
        int rc = xr_spat_init(&neg, mock_lib, xml_path);
        CHECK(rc == -EACCES, "non-Xiaomi brand rejected with -EACCES");
        CHECK(!neg.brand_verified, "brand_verified == false");
        CHECK(neg.engine_state == XR_SPAT_STATE_PASSTHROUGH_FALLBACK, "fallback state on mismatch");
        xr_spat_deinit(&neg);
    }
    setenv("DIJUN_SPATIALIZER_BRAND", "Xiaomi", 1);

    /* Structural symbol isolation: reject libswdapaidl.so / libswdap.so */
    {
        struct xr_spat_ctx iso;
        int rc1 = xr_spat_init(&iso, "/vendor/lib64/soundfx/libswdapaidl.so", xml_path);
        CHECK(rc1 == -ENOENT && iso.dl_handle == NULL, "libswdapaidl.so structurally blocked");
        xr_spat_deinit(&iso);
        int rc2 = xr_spat_init(&iso, "/tmp/fake_libswdap.so", xml_path);
        CHECK(rc2 == -ENOENT && iso.dl_handle == NULL, "libswdap.so structurally blocked");
        xr_spat_deinit(&iso);
    }

    /* YPR -> Q7 exact sign/scale verification */
    int32_t q7[3] = {0, 0, 0};
    xr_spat_ypr_rad_to_q7((float)(45.0 * M_PI / 180.0),
                          (float)(10.0 * M_PI / 180.0),
                          (float)(-20.0 * M_PI / 180.0), q7);
    CHECK(q7[0] == -5760, "yaw +45 deg -> -5760 Q7");
    CHECK(q7[1] == +1280, "pitch +10 deg -> +1280 Q7");
    CHECK(q7[2] == +2560, "roll -20 deg -> +2560 Q7");
    xr_spat_ypr_rad_to_q7(NAN, 0.0f, 0.0f, q7);
    CHECK(q7[0] == 0 && q7[1] == 0 && q7[2] == 0, "NaN YPR Fail-Closed to zero Q7");

    /* Malformed XML Fail-Closed */
    struct xr_spat_xml_cfg bad_xml;
    CHECK(xr_spat_parse_xml_buffer("<invalid/>", 10u, &bad_xml) == -EBADMSG, "malformed XML rejected");

    /* Positive init with real XML + mock_swspatializer */
    struct xr_spat_ctx ctx;
    CHECK(xr_spat_init(&ctx, mock_lib, xml_path) == 0, "xr_spat_init with mock_swspatializer");
    struct dijun_spat_state_resp st;
    xr_spat_get_state(&ctx, &st);
    CHECK(st.brand_verified == 1u && st.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL,
          "engine active after Xiaomi brand verification");
    if (xml_path && xml_path[0] != '\0') {
        CHECK(st.xml_loaded == 1u, "real dax-default-spatializer.xml loaded");
        CHECK(ctx.xml_cfg.hp_virt_mode == 2 && ctx.xml_cfg.adv_hp_lr_angle == 45,
              "real XML hp_virt_mode=2 & lr_angle=45");
    }

    /* 5.1 binaural rotation test (LHDC V5) */
    CHECK(xr_spat_configure(&ctx, 48000u, 6u, DIJUN_BT_CODEC_LHDC_V5, true, true) == 0,
          "configure 48kHz 5.1 LHDC V5");
    int16_t in51[512u * 6u], out_c[512u * 2u], out_l[512u * 2u], out_r[512u * 2u];
    fill_5p1_center(in51, 512u, 48000u);
    CHECK(xr_spat_set_head_pose(&ctx, 0.0f, 0.0f, 0.0f, true) == 0, "center pose");
    CHECK(xr_spat_process_s16(&ctx, in51, out_c, 512u, 48000u, 6u) == 0, "proc center");
    CHECK(xr_spat_set_head_pose(&ctx, +1.0472f, 0.0f, 0.0f, true) == 0, "yaw +60 deg");
    CHECK(xr_spat_process_s16(&ctx, in51, out_l, 512u, 48000u, 6u) == 0, "proc yaw+60");
    CHECK(xr_spat_set_head_pose(&ctx, -1.0472f, 0.0f, 0.0f, true) == 0, "yaw -60 deg");
    CHECK(xr_spat_process_s16(&ctx, in51, out_r, 512u, 48000u, 6u) == 0, "proc yaw-60");
    double ild_c = measure_ild_db(out_c, 0u, 512u);
    double ild_l = measure_ild_db(out_l, 0u, 512u);
    double ild_r = measure_ild_db(out_r, 0u, 512u);
    CHECK(fabs(ild_c) < 0.2, "mock center ILD symmetric");
    CHECK(fabs(ild_l - ild_r) > 4.0 && (ild_l * ild_r) < 0.0, "yaw +60 vs -60 opposite ear ILD");
    CHECK(xr_spat_set_head_pose(&ctx, NAN, 0.0f, 0.0f, true) == -EINVAL, "reject NaN head pose");

    /* 2.0 stereo LDAC + 960-frame non-256-multiple FIFO + 96kHz LHDC V5 */
    CHECK(xr_spat_configure(&ctx, 48000u, 2u, DIJUN_BT_CODEC_LDAC, true, true) == 0,
          "configure 48kHz 2ch LDAC");
    int16_t inst[960u * 2u], outst0[960u * 2u], outst1[960u * 2u];
    fill_stereo_tone(inst, 960u, 48000u);
    CHECK(xr_spat_recenter(&ctx) == 0, "recenter");
    CHECK(xr_spat_process_s16(&ctx, inst, outst0, 960u, 48000u, 2u) == 0, "960f center");
    CHECK(xr_spat_set_head_pose(&ctx, 0.9f, 0.2f, -0.15f, true) == 0, "960f rot");
    CHECK(xr_spat_process_s16(&ctx, inst, outst1, 960u, 48000u, 2u) == 0, "960f rot proc");
    CHECK(rms_diff_s16(outst0, outst1, 960u * 2u) > 300.0, "960f LDAC rotation delta");

    CHECK(xr_spat_configure(&ctx, 96000u, 2u, DIJUN_BT_CODEC_LHDC_V5, true, true) == 0,
          "configure 96kHz 2ch LHDC V5");
    CHECK(xr_spat_process_s16(&ctx, inst, outst1, 512u, 96000u, 2u) == 0, "96kHz 512f LHDC V5");
    CHECK(xr_spat_configure(&ctx, 192000u, 2u, DIJUN_BT_CODEC_LHDC_V5, true, true) == -EINVAL,
          "unsupported 192kHz rejected Fail-Closed");

    xr_spat_deinit(&ctx);
}

/* --- Test 2: Head Tracker HID/Xiaomi/Quat/LPF/Recenter/Unplug --- */
static void test_head_tracker_fusion_and_failclosed(void)
{
    CHECK(xr_ht_is_android_hid_name("#AndroidHeadTracker#1.0"), "AndroidHeadTracker prefix matched");
    CHECK(!xr_ht_is_android_hid_name("GenericMouse"), "non-HT HID rejected");

    uint8_t valid_desc[24] = {
        0x05, 0x20, /* Usage Page: Sensors */
        0x09, 0xE1, /* Usage: Custom Sensor */
        0x0A, 0x44, 0x05, /* 0x0544 rotation vector */
        0x0A, 0x45, 0x05, /* 0x0545 angular velocity */
        0x0A, 0x46, 0x05, /* 0x0546 discontinuity */
        0xC0
    };
    CHECK(xr_ht_validate_hid_descriptor(valid_desc, sizeof(valid_desc)), "valid HID sensor desc");
    uint8_t bad_desc[8] = { 0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xC0, 0x00 };
    CHECK(!xr_ht_validate_hid_descriptor(bad_desc, sizeof(bad_desc)), "mouse HID desc rejected");

    struct xr_ht_state ht;
    struct xr_ht_config cfg = {
        .lpf_alpha = 0.40f,
        .stillness_gyro_rad_s = 0.05f,
        .stillness_dwell_ms = 500u,
        .stillness_recenter_rate = 0.25f,
    };
    CHECK(xr_ht_init(&ht, &cfg) == 0, "xr_ht_init");

    /* Before connect: Fail-Closed */
    struct xr_ohos_headposture_evt evt;
    CHECK(xr_ht_get_ohos_headposture(&ht, 1000ull, &evt) == -ENODEV, "disconnected posture -ENODEV");
    CHECK(!xr_ht_is_active(&ht), "inactive before connect");

    /* Connect Android HeadTracker HID */
    CHECK(xr_ht_on_headset_connect(&ht, XR_HT_SRC_ANDROID_HID_GATT, DIJUN_BT_CODEC_LDAC) == 0,
          "connect Android HID");
    CHECK(xr_ht_is_active(&ht), "active after connect");

    /* Feed 13-byte Android HID report: rz = +pi/3 (+60 deg) */
    uint8_t hid_rpt[XR_HT_HID_REPORT_LEN];
    memset(hid_rpt, 0, sizeof(hid_rpt));
    int16_t rz_raw = (int16_t)(32767.0 / 3.0); /* +pi/3 rad */
    int16_t wz_raw = (int16_t)(1024);          /* ~1 rad/s moving */
    hid_rpt[4] = (uint8_t)(rz_raw & 0xFF);
    hid_rpt[5] = (uint8_t)((rz_raw >> 8) & 0xFF);
    hid_rpt[10] = (uint8_t)(wz_raw & 0xFF);
    hid_rpt[11] = (uint8_t)((wz_raw >> 8) & 0xFF);
    hid_rpt[12] = 1u;

    struct xr_ht_euler eu1 = {0}, eu2 = {0};
    CHECK(xr_ht_feed_android_hid_report(&ht, hid_rpt, sizeof(hid_rpt), 1000ull, &eu1) == 0,
          "feed 13B Android HID report");
    CHECK(fabsf(eu1.yaw_rad - (float)(M_PI / 3.0)) < 0.05f, "first HID report yaw ~+60 deg");

    /* LPF smoothing check: jump to 0 should smoothly converge */
    memset(hid_rpt, 0, 6u);
    hid_rpt[12] = 1u;
    CHECK(xr_ht_feed_android_hid_report(&ht, hid_rpt, sizeof(hid_rpt), 1020ull, &eu2) == 0,
          "feed zero yaw for LPF check");
    CHECK(eu2.yaw_rad > 0.25f && eu2.yaw_rad < eu1.yaw_rad, "LPF smooths step without sudden snap");

    /* Manual recenter zeros current pose */
    CHECK(xr_ht_recenter(&ht) == 0, "manual recenter");
    CHECK(xr_ht_get_ohos_headposture(&ht, 2000000ull, &evt) == 0, "OHOS posture exported");
    CHECK(evt.sensor_type_id == OHOS_SENSOR_TYPE_ID_HEADPOSTURE, "sensor_type_id == 268");
    CHECK(fabsf(evt.w) > 0.99f, "recentered quaternion is identity");

    /* Stillness auto-recenter convergence */
    struct xr_ht_quat q45 = xr_ht_rotvec_to_quat(0.0f, 0.0f, (float)(M_PI / 4.0));
    CHECK(xr_ht_feed_quaternion(&ht, q45, 0.5f, 0.0f, 0.0f, 2000ull, &eu1) == 0, "moving pose 45 deg");
    for (int k = 0; k < 20; k++) {
        CHECK(xr_ht_feed_quaternion(&ht, q45, 0.0f, 0.0f, 0.0f, 2100ull + (uint64_t)k * 100ull, &eu2) == 0,
              "stillness feed");
    }
    CHECK(fabsf(eu2.yaw_rad) < 0.15f, "stillness auto-recenter pulls residual yaw toward zero");

    /* Xiaomi Buds 20-byte frame (valid & bad checksum Fail-Closed) */
    uint8_t xm[XR_HT_XIAOMI_FRAME_LEN];
    memset(xm, 0, sizeof(xm));
    xm[0] = 0x4Du; xm[1] = 0x58u; /* LE 0x584D */
    xm[2] = 1u;    xm[3] = 0u;
    int16_t qw = 16384, qx = 0, qy = 0, qz = 0; /* identity /2 -> normalizes */
    memcpy(xm + 4, &qw, 2); memcpy(xm + 6, &qx, 2); memcpy(xm + 8, &qy, 2); memcpy(xm + 10, &qz, 2);
    uint16_t csum = 0u;
    for (size_t i = 0u; i < 18u; i++) csum = (uint16_t)(csum + xm[i]);
    xm[18] = (uint8_t)(csum & 0xFFu);
    xm[19] = (uint8_t)((csum >> 8) & 0xFFu);
    CHECK(xr_ht_feed_xiaomi_buds_frame(&ht, xm, sizeof(xm), 5000ull, &eu1) == 0, "valid Xiaomi 20B frame");
    xm[18] ^= 0xFFu;
    CHECK(xr_ht_feed_xiaomi_buds_frame(&ht, xm, sizeof(xm), 5020ull, &eu1) == -EBADMSG,
          "bad Xiaomi checksum rejected Fail-Closed");

    /* Reject NaN & zero quaternion */
    struct xr_ht_quat qbad = { 0.0f, 0.0f, 0.0f, 0.0f };
    CHECK(xr_ht_feed_quaternion(&ht, qbad, 0.0f, 0.0f, 0.0f, 6000ull, &eu1) == -EINVAL,
          "zero quaternion rejected");
    struct xr_ht_quat qnan = { NAN, 0.0f, 0.0f, 0.0f };
    CHECK(xr_ht_feed_quaternion(&ht, qnan, 0.0f, 0.0f, 0.0f, 6020ull, &eu1) == -EINVAL,
          "NaN quaternion rejected");

    /* Headset unplug auto-disable + Fail-Closed posture */
    CHECK(xr_ht_on_headset_disconnect(&ht) == 0, "headset disconnect");
    CHECK(!xr_ht_is_active(&ht), "HT disabled on unplug");
    CHECK(xr_ht_get_ohos_headposture(&ht, 7000000ull, &evt) == -ENODEV,
          "OHOS posture returns -ENODEV after unplug");

    /* W6 P1-02: BT device events + stale pose timeout -> neutral fallback & -ETIMEDOUT */
    ht.cfg.pose_stale_timeout_ms = 200ull;
    CHECK(xr_ht_on_bt_device_event(&ht, XR_HT_BT_EVT_CONNECTED, XR_HT_SRC_ANDROID_HID_GATT,
                                   DIJUN_BT_CODEC_LHDC_V5, "AA:BB:CC:DD:EE:FF") == 0,
          "W6 P1-02: BT device CONNECTED event activates HT");
    CHECK(xr_ht_is_active(&ht) && strcmp(ht.active_bt_addr, "AA:BB:CC:DD:EE:FF") == 0,
          "W6 P1-02: BT addr tracked");
    CHECK(xr_ht_feed_quaternion(&ht, q45, 0.3f, 0.0f, 0.0f, 10000ull, &eu1) == 0,
          "W6 P1-02: feed pose before stale timeout");
    bool expired_now = false;
    CHECK(xr_ht_check_pose_timeout(&ht, 10150ull, &expired_now) == 0 && !expired_now,
          "W6 P1-02: pose still fresh within 200ms");
    CHECK(xr_ht_check_pose_timeout(&ht, 10300ull, &expired_now) == 0 && expired_now,
          "W6 P1-02: stale pose expires after 200ms");
    CHECK(xr_ht_get_ohos_headposture(&ht, 10300000000ull, &evt) == -ETIMEDOUT,
          "W6 P1-02: stale pose returns -ETIMEDOUT");
    CHECK(xr_ht_on_bt_device_event(&ht, XR_HT_BT_EVT_A2DP_SUSPENDED, 0u, 0u, NULL) == 0 && !xr_ht_is_active(&ht),
          "W6 P1-02: A2DP_SUSPENDED pauses HT");
    CHECK(xr_ht_on_bt_device_event(&ht, XR_HT_BT_EVT_A2DP_ACTIVE, 0u, 0u, NULL) == 0 && xr_ht_is_active(&ht),
          "W6 P1-02: A2DP_ACTIVE resumes HT");
    CHECK(xr_ht_on_bt_device_event(&ht, XR_HT_BT_EVT_DISCONNECTED, 0u, 0u, NULL) == 0 && !xr_ht_is_active(&ht),
          "W6 P1-02: BT DISCONNECTED disables HT");

    xr_ht_deinit(&ht);
}

/* --- Test 3: Full Cross-Process UDS Mutex Chain (HT -> Spatializer -> Audio.v1 spatial audio effect) --- */
struct bridge_thr_ctx {
    struct dijun_bridge_server *srv;
    volatile int stop;
};
static void *bridge_thr_fn(void *arg)
{
    struct bridge_thr_ctx *c = (struct bridge_thr_ctx *)arg;
    while (!__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(c->srv, 10);
    }
    return NULL;
}

struct spat_thr_ctx {
    struct dijun_spat_worker *w;
    volatile int stop;
};
static void *spat_thr_fn(void *arg)
{
    struct spat_thr_ctx *c = (struct spat_thr_ctx *)arg;
    while (!__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_spat_worker_step(c->w, 10);
    }
    return NULL;
}

struct ht_thr_ctx {
    struct dijun_ht_daemon_ctx *d;
    volatile int stop;
};
static void *ht_thr_fn(void *arg)
{
    struct ht_thr_ctx *c = (struct ht_thr_ctx *)arg;
    while (!__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_ht_daemon_step(c->d, 10);
    }
    return NULL;
}

static int ht_rpc(const char *ht_sock, uint16_t op, const void *pay, uint32_t plen,
                  void *resp_buf, size_t resp_cap, uint32_t *out_rlen)
{
    int fd = uds_connect_seqpacket(ht_sock);
    if (fd < 0) return fd;
    struct dijun_ht_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_HT_IPC_MAGIC;
    hdr.version = DIJUN_HT_IPC_VER;
    hdr.opcode = op;
    hdr.req_id = 1u;
    hdr.payload_len = plen;
    uint8_t sbuf[256];
    memcpy(sbuf, &hdr, sizeof(hdr));
    if (plen > 0u && pay) memcpy(sbuf + sizeof(hdr), pay, plen);
    if (send(fd, sbuf, sizeof(hdr) + plen, MSG_NOSIGNAL) != (ssize_t)(sizeof(hdr) + plen)) {
        close(fd);
        return -EIO;
    }
    uint8_t rbuf[256];
    ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
    close(fd);
    if (rn < (ssize_t)sizeof(hdr)) return -EIO;
    struct dijun_ht_ipc_hdr rh;
    memcpy(&rh, rbuf, sizeof(rh));
    if (out_rlen) *out_rlen = rh.payload_len;
    if (resp_buf && rh.payload_len > 0u && rh.payload_len <= resp_cap) {
        memcpy(resp_buf, rbuf + sizeof(rh), rh.payload_len);
    }
    return rh.status;
}

static int spat_rpc(int fd, uint16_t op, const void *pay, uint32_t plen,
                    void *resp_buf, size_t resp_cap, uint32_t *out_rlen)
{
    struct dijun_spat_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SPAT_IPC_MAGIC;
    hdr.version = DIJUN_SPAT_IPC_VERSION;
    hdr.opcode = op;
    hdr.req_id = 42u;
    hdr.payload_len = plen;
    size_t slen = sizeof(hdr) + plen;
    uint8_t *sbuf = (uint8_t *)malloc(slen);
    if (!sbuf) return -ENOMEM;
    memcpy(sbuf, &hdr, sizeof(hdr));
    if (plen > 0u && pay) memcpy(sbuf + sizeof(hdr), pay, plen);
    ssize_t sn = send(fd, sbuf, slen, MSG_NOSIGNAL);
    free(sbuf);
    if (sn != (ssize_t)slen) return -EIO;

    size_t rmax = sizeof(hdr) + resp_cap;
    uint8_t *rbuf = (uint8_t *)malloc(rmax);
    if (!rbuf) return -ENOMEM;
    ssize_t rn = recv(fd, rbuf, rmax, 0);
    if (rn < (ssize_t)sizeof(hdr)) { free(rbuf); return -EIO; }
    struct dijun_spat_ipc_hdr rh;
    memcpy(&rh, rbuf, sizeof(rh));
    if (out_rlen) *out_rlen = rh.payload_len;
    if (resp_buf && rh.payload_len > 0u && rh.payload_len <= resp_cap) {
        memcpy(resp_buf, rbuf + sizeof(rh), rh.payload_len);
    }
    free(rbuf);
    return rh.status;
}

struct vdi_ren_race_ctx {
    struct IAudioRenderVdi *ren;
    pthread_barrier_t *bar;
    int role;
    int bad_rc;
};

static void *vdi_ren_race_worker(void *arg)
{
    struct vdi_ren_race_ctx *ctx = (struct vdi_ren_race_ctx *)arg;
    int16_t pcm[240u * 2u];
    memset(pcm, 0x11, sizeof(pcm));
    for (int iter = 0; iter < 24; iter++) {
        pthread_barrier_wait(ctx->bar);
        if (ctx->role == 0) {
            int rc = ctx->ren->Stop(ctx->ren);
            if (rc != 0) ctx->bad_rc++;
        } else if (ctx->role == 1) {
            int rc = ctx->ren->Start(ctx->ren);
            if (rc != 0 && rc != -EBUSY) ctx->bad_rc++;
        } else if (ctx->role == 2) {
            uint64_t rep = 0u;
            int rc = ctx->ren->RenderFrame(ctx->ren, (const int8_t *)pcm, sizeof(pcm), &rep);
            if (rc != 0 && rc != -EPIPE && rc != -EBUSY) ctx->bad_rc++;
        } else {
            struct AudioMmapBufferDescriptorVdi md;
            memset(&md, 0, sizeof(md));
            int rc = ctx->ren->ReqMmapBuffer(ctx->ren, 480, &md);
            if (rc == 0) {
                if (md.memoryFd >= 0) close(md.memoryFd);
            } else if (rc != -EBUSY) {
                ctx->bad_rc++;
            }
        }
    }
    return NULL;
}

struct vdi_cap_race_ctx {
    struct IAudioCaptureVdi *cap;
    pthread_barrier_t *bar;
    int role;
    int bad_rc;
};

static void *vdi_cap_race_worker(void *arg)
{
    struct vdi_cap_race_ctx *ctx = (struct vdi_cap_race_ctx *)arg;
    int16_t pcm[240u * 2u];
    for (int iter = 0; iter < 24; iter++) {
        pthread_barrier_wait(ctx->bar);
        if (ctx->role == 0) {
            int rc = ctx->cap->Stop(ctx->cap);
            if (rc != 0) ctx->bad_rc++;
        } else if (ctx->role == 1) {
            int rc = ctx->cap->Start(ctx->cap);
            if (rc != 0 && rc != -EBUSY) ctx->bad_rc++;
        } else if (ctx->role == 2) {
            uint32_t flen = sizeof(pcm);
            uint64_t rep = 0u;
            int rc = ctx->cap->CaptureFrame(ctx->cap, (int8_t *)pcm, &flen, &rep);
            if (rc != 0 && rc != -EPIPE && rc != -EBUSY && rc != -EAGAIN) ctx->bad_rc++;
        } else {
            struct AudioMmapBufferDescriptorVdi md;
            memset(&md, 0, sizeof(md));
            int rc = ctx->cap->ReqMmapBuffer(ctx->cap, 480, &md);
            if (rc == 0) {
                if (md.memoryFd >= 0) close(md.memoryFd);
            } else if (rc != -EBUSY) {
                ctx->bad_rc++;
            }
        }
    }
    return NULL;
}

static void test_cross_process_uds_dax3_mutex_chain(void)
{
    const char *base_dir = getenv("DIJUN_TEST_SOCK_DIR");
    char sock_dir[160];
    snprintf(sock_dir, sizeof(sock_dir), "%s/w6_e2e_%d",
             (base_dir && base_dir[0] != '\0') ? base_dir : ".", (int)getpid());
    (void)mkdir(sock_dir, 0750);

    char audio_sock[220], spat_sock[220], ht_sock[220];
    snprintf(audio_sock, sizeof(audio_sock), "%s/audio.v1", sock_dir);
    snprintf(spat_sock,  sizeof(spat_sock),  "%s/spatializer.v1", sock_dir);
    snprintf(ht_sock,    sizeof(ht_sock),    "%s/headtracker.v1", sock_dir);

    /* 1. Start dijun_bridge_server (audio.v1 with real xr_spatial_dap_dap mock_swdap.so) */
    char vdi_diag[220], br_diag[220], prof_path[220];
    snprintf(vdi_diag,  sizeof(vdi_diag),  "%s/w6_vdi.log", sock_dir);
    snprintf(br_diag,   sizeof(br_diag),   "%s/w6_br.log", sock_dir);
    snprintf(prof_path, sizeof(prof_path), "%s/w6_prof.conf", sock_dir);
    setenv("DIJUN_AUDIO_SOCK_PATH", audio_sock, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", vdi_diag, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", br_diag, 1);
    setenv("DIJUN_AUDIO_PROFILE_PATH", prof_path, 1);

    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1u, sizeof(*srv));
    CHECK(srv != NULL, "alloc bridge server");
    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = sock_dir;
    bcfg.stage_mask = 0x1Fu;
    bcfg.audio_only = true;
    bcfg.mock_audio = false; /* engage real xr_spatial_dap_dap dlopen of mock_swdap.so */
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = geteuid();
    bcfg.deny_endpoint_subsys = -1;
    CHECK(dijun_bridge_init(srv, &bcfg) == 0, "dijun_bridge_init(audio.v1)");

    /* Activate BT A2DP route + SpatialDap spatial audio effect inside audio.v1 */
    CHECK(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "audio route BT_A2DP");
    CHECK(xr_spatial_dap_set_mode(&srv->audio.spatial_dap, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "audio DAX3 ON");
    CHECK(xr_spatial_dap_get_engine_state(&srv->audio.spatial_dap) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL,
          "DAX3 loaded mock_swdap.so");

    /* Confirm spatial audio effect currently transforms PCM */
    int16_t ref_pcm[512u * 2u], work_pcm[512u * 2u];
    fill_stereo_tone(ref_pcm, 512u, 48000u);
    memcpy(work_pcm, ref_pcm, sizeof(ref_pcm));
    xr_spatial_dap_process_s16(&srv->audio.spatial_dap, work_pcm, 512u, 48000u, 2u, false);
    double d_pre = rms_diff_s16(ref_pcm, work_pcm, 512u * 2u);
    CHECK(d_pre > 200.0, "DAX3 transforms PCM before BT spatializer activates");

    struct bridge_thr_ctx bthr = { .srv = srv, .stop = 0 };
    pthread_t btid;
    CHECK(pthread_create(&btid, NULL, bridge_thr_fn, &bthr) == 0, "start bridge thread");

    /* 2. Start isolated dijun_spat_worker */
    struct dijun_spat_worker *sw = dijun_spat_worker_alloc();
    CHECK(sw != NULL, "alloc spatializer worker");
    CHECK(dijun_spat_worker_init(sw, spat_sock, audio_sock,
                                 getenv("DIJUN_SPATIALIZER_LIB_PATH"),
                                 getenv("DIJUN_SPATIALIZER_XML_PATH")) == 0,
          "dijun_spat_worker_init");
    struct spat_thr_ctx sthr = { .w = sw, .stop = 0 };
    pthread_t stid;
    CHECK(pthread_create(&stid, NULL, spat_thr_fn, &sthr) == 0, "start spatializer thread");

    /* 3. Start dijun_ht_daemon */
    struct dijun_ht_daemon_ctx *htd = dijun_ht_daemon_alloc();
    CHECK(htd != NULL, "alloc ht daemon");
    CHECK(dijun_ht_daemon_init(htd, ht_sock, spat_sock, NULL) == 0, "dijun_ht_daemon_init");
    struct ht_thr_ctx hthr = { .d = htd, .stop = 0 };
    pthread_t htid;
    CHECK(pthread_create(&htid, NULL, ht_thr_fn, &hthr) == 0, "start ht daemon thread");

    /* 4. Connect LHDC V5 headset via dijun_ht_daemon -> automatically activates spatializer & sets spatial audio effect bypass */
    struct dijun_ht_connect_req creq = {
        .source_kind    = XR_HT_SRC_ANDROID_HID_GATT,
        .bt_codec_type  = DIJUN_BT_CODEC_LHDC_V5,
        .sample_rate_hz = 48000u,
        .input_channels = 6u,
    };
    CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_CONNECT, &creq, sizeof(creq), NULL, 0u, NULL) == 0,
          "HT CONNECT LHDC V5 -> Spatializer -> Audio.v1 mutex");

    /* Verify spatial audio effect spatial bypass is now ON via audio.v1 GET_SPATIAL_MUTEX */
    int afd = uds_connect_seqpacket(audio_sock);
    CHECK(afd >= 0, "connect audio.v1 for mutex inspection");
    struct dijun_sc_hdr ghdr;
    memset(&ghdr, 0, sizeof(ghdr));
    ghdr.magic = DIJUN_SC_MAGIC; ghdr.version = DIJUN_SC_VERSION;
    ghdr.subsys = DIJUN_SUBSYS_AUDIO; ghdr.msg_type = DIJUN_MSG_REQ;
    ghdr.opcode = DIJUN_AUDIO_OP_GET_SPATIAL_MUTEX; ghdr.req_id = 10u;
    CHECK(dijun_sc_send_frame(afd, &ghdr, NULL, NULL, 0u) == 0, "send GET_SPATIAL_MUTEX");
    struct dijun_sc_hdr grh;
    struct dijun_audio_spatial_mutex_cfg mcfg;
    size_t out_fc = 0u;
    CHECK(dijun_sc_recv_frame(afd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0, "recv GET_SPATIAL_MUTEX");
    CHECK(grh.status == 0 && mcfg.dax3_spatial_bypass == 1u &&
          mcfg.spatial_active == 1u && mcfg.head_tracking_active == 1u &&
          mcfg.bt_codec_type == DIJUN_BT_CODEC_LHDC_V5,
          "audio.v1 confirms dax3_spatial_bypass=1 + LHDC V5 + HT active");

    /* Confirm spatial audio effect is now bit-exact pass-through (zero double virtualization!) */
    memcpy(work_pcm, ref_pcm, sizeof(ref_pcm));
    xr_spatial_dap_process_s16(&srv->audio.spatial_dap, work_pcm, 512u, 48000u, 2u, false);
    CHECK(memcmp(ref_pcm, work_pcm, sizeof(ref_pcm)) == 0,
          "DAX3 is bit-exact pass-through while BT spatializer holds mutex");

    /* 5. Feed rotated quaternion through HT daemon -> Spatializer worker renders rotated 5.1 PCM */
    struct dijun_ht_quat_req qreq = {
        .w = 0.8660254f, .x = 0.0f, .y = 0.0f, .z = 0.5f, /* +60 deg yaw */
        .wx = 0.2f, .wy = 0.0f, .wz = 0.0f, .now_ms = 1000ull
    };
    CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_FEED_QUAT, &qreq, sizeof(qreq), NULL, 0u, NULL) == 0,
          "HT FEED_QUAT +60 deg");

    struct xr_ohos_headposture_evt pevt;
    uint32_t plen = 0u;
    CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_GET_POSTURE, NULL, 0u, &pevt, sizeof(pevt), &plen) == 0 &&
          plen == sizeof(pevt) && pevt.sensor_type_id == OHOS_SENSOR_TYPE_ID_HEADPOSTURE,
          "HT GET_POSTURE returns OHOS SENSOR_TYPE_ID_HEADPOSTURE = 268");

    /* Send 5.1 PCM through spatializer.v1 IPC and verify rotated ILD */
    int sfd = uds_connect_seqpacket(spat_sock);
    CHECK(sfd >= 0, "connect spatializer.v1");
    struct {
        struct dijun_spat_pcm_req_hdr h;
        int16_t pcm[512u * 6u];
    } pcm_req;
    pcm_req.h.frames = 512u;
    pcm_req.h.sample_rate_hz = 48000u;
    pcm_req.h.input_channels = 6u;
    pcm_req.h.flags = 0u;
    fill_5p1_center(pcm_req.pcm, 512u, 48000u);

    struct {
        struct dijun_spat_pcm_resp_hdr h;
        int16_t pcm[512u * 2u];
    } pcm_resp;
    uint32_t rlen = 0u;
    CHECK(spat_rpc(sfd, DIJUN_SPAT_OP_PROCESS_PCM, &pcm_req, sizeof(pcm_req),
                   &pcm_resp, sizeof(pcm_resp), &rlen) == 0,
          "spatializer.v1 PROCESS_PCM rotated");
    CHECK(pcm_resp.h.ht_q7_yaw != 0 && fabs(measure_ild_db(pcm_resp.pcm, 0u, 512u)) > 2.0,
          "spatializer.v1 IPC rendered rotated binaural ILD with live Q7 yaw");
    close(sfd);

    /* 6. Headset disconnect via HT daemon -> clears dax3_spatial_bypass=0 & restores spatial audio effect */
    CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_DISCONNECT, NULL, 0u, NULL, 0u, NULL) == 0, "HT DISCONNECT");
    ghdr.req_id = 11u;
    CHECK(dijun_sc_send_frame(afd, &ghdr, NULL, NULL, 0u) == 0, "send GET_SPATIAL_MUTEX after unplug");
    CHECK(dijun_sc_recv_frame(afd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0, "recv GET_SPATIAL_MUTEX");
    CHECK(mcfg.dax3_spatial_bypass == 0u && mcfg.spatial_active == 0u,
          "dax3_spatial_bypass cleared to 0 on headset disconnect");

    memcpy(work_pcm, ref_pcm, sizeof(ref_pcm));
    xr_spatial_dap_process_s16(&srv->audio.spatial_dap, work_pcm, 512u, 48000u, 2u, false);
    CHECK(rms_diff_s16(ref_pcm, work_pcm, 512u * 2u) > 200.0,
          "DAX3 seamlessly resumed after BT spatializer turned off");

    /* 7. Simulate spatializer worker crash/disconnect + W6 P1-04 dual same-PID conn_token isolation */
    int crash_fd = uds_connect_seqpacket(audio_sock);
    int bystander_fd = uds_connect_seqpacket(audio_sock);
    CHECK(crash_fd >= 0 && bystander_fd >= 0, "connect owner and same-PID bystander clients");
    struct dijun_sc_hdr shdr = ghdr;
    shdr.opcode = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX;
    shdr.req_id = 12u;
    shdr.payload_len = sizeof(mcfg);
    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.dax3_spatial_bypass = 1u;
    mcfg.spatial_active = 1u;
    mcfg.bt_codec_type = DIJUN_BT_CODEC_LDAC;
    mcfg.owner_pid = (uint32_t)getpid();
    CHECK(dijun_sc_send_frame(crash_fd, &shdr, &mcfg, NULL, 0u) == 0, "set mutex from owner client");
    CHECK(dijun_sc_recv_frame(crash_fd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0 && grh.status == 0,
          "mutex acquired by owner client");
    CHECK(xr_spatial_dap_get_spatial_bypass(&srv->audio.spatial_dap) == true, "bypass ON while owner client alive");
    /* Closing same-PID bystander MUST NOT reap owner's mutex! */
    close(bystander_fd);
    usleep(30000);
    CHECK(xr_spatial_dap_get_spatial_bypass(&srv->audio.spatial_dap) == true,
          "W6 P1-04: closing same-PID non-owner connection does NOT clear owner bypass");
    close(crash_fd); /* abrupt owner crash! */

    /* Wait briefly for bridge epoll SessionReaper to reap EOF and clear bypass */
    bool reaped_clear = false;
    for (int tries = 0; tries < 50; tries++) {
        ghdr.req_id = 20u + (uint32_t)tries;
        if (dijun_sc_send_frame(afd, &ghdr, NULL, NULL, 0u) == 0 &&
            dijun_sc_recv_frame(afd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0 &&
            mcfg.dax3_spatial_bypass == 0u) {
            reaped_clear = true;
            break;
        }
        usleep(10000);
    }
    CHECK(reaped_clear, "SessionReaper auto-cleared dax3_spatial_bypass=0 on owner connection crash");

    /* 7b. W6 P1-04: SET_CALL_MODE to non-BT route (SPEAKER) also auto-clears dax3_spatial_bypass */
    mcfg.dax3_spatial_bypass = 1u; mcfg.spatial_active = 1u; mcfg.bt_codec_type = DIJUN_BT_CODEC_LDAC;
    shdr.req_id = 85u;
    CHECK(dijun_sc_send_frame(afd, &shdr, &mcfg, NULL, 0u) == 0 &&
          dijun_sc_recv_frame(afd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0 && grh.status == 0,
          "acquire mutex before call-mode route switch");
    struct dijun_sc_hdr cmhdr = ghdr;
    cmhdr.opcode = DIJUN_AUDIO_OP_SET_CALL_MODE;
    cmhdr.req_id = 86u;
    cmhdr.payload_len = sizeof(struct dijun_audio_route_req);
    struct dijun_audio_route_req cmreq = { .route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .call_mode = DIJUN_AUDIO_MODE_IN_CALL };
    CHECK(dijun_sc_send_frame(afd, &cmhdr, &cmreq, NULL, 0u) == 0 &&
          dijun_sc_recv_frame(afd, &grh, NULL, 0u, NULL, 0u, &out_fc) == 0 && grh.status == 0,
          "SET_CALL_MODE to SPEAKER ok");
    CHECK(xr_spatial_dap_get_spatial_bypass(&srv->audio.spatial_dap) == false,
          "W6 P1-04: SET_CALL_MODE(SPEAKER) unified active_out_route clears dax3_spatial_bypass=0");
    cmreq.route_id = DIJUN_AUDIO_ROUTE_BT_A2DP; cmreq.call_mode = DIJUN_AUDIO_MODE_NORMAL; cmhdr.req_id = 87u;
    CHECK(dijun_sc_send_frame(afd, &cmhdr, &cmreq, NULL, 0u) == 0 &&
          dijun_sc_recv_frame(afd, &grh, NULL, 0u, NULL, 0u, &out_fc) == 0 && grh.status == 0,
          "restore NORMAL BT_A2DP mode");

    /* 7c. W6 P1-03: Worker in PASSTHROUGH_FALLBACK (missing .so) MUST NEVER hold spatial audio effect bypass */
    {
        char fb_sock[220];
        snprintf(fb_sock, sizeof(fb_sock), "%s/spat_fb.v1", sock_dir);
        struct dijun_spat_worker *fbw = dijun_spat_worker_alloc();
        CHECK(fbw != NULL, "alloc fallback worker");
        CHECK(dijun_spat_worker_init(fbw, fb_sock, audio_sock, "/nonexistent/libswspatializeraidl.so", NULL) == 0,
              "fallback worker init succeeds in PASSTHROUGH_FALLBACK");
        struct spat_thr_ctx fbthr = { .w = fbw, .stop = 0 };
        pthread_t fbtid;
        CHECK(pthread_create(&fbtid, NULL, spat_thr_fn, &fbthr) == 0, "start fallback worker thread");
        int ffd = uds_connect_seqpacket(fb_sock);
        CHECK(ffd >= 0, "connect fallback worker");
        struct dijun_spat_cfg_req fcreq = {
            .sample_rate_hz = 48000u, .input_channels = 2u, .bt_codec_type = DIJUN_BT_CODEC_LDAC,
            .enable_spatial = 1u, .enable_head_track = 0u, .flags = 0u
        };
        struct dijun_spat_state_resp fst;
        uint32_t flen = 0u;
        (void)spat_rpc(ffd, DIJUN_SPAT_OP_CONFIGURE, &fcreq, sizeof(fcreq), &fst, sizeof(fst), &flen);
        CHECK(xr_spatial_dap_get_spatial_bypass(&srv->audio.spatial_dap) == false,
              "W6 P1-03: worker in PASSTHROUGH_FALLBACK never acquires DAX3 bypass");
        close(ffd);
        __atomic_store_n(&fbthr.stop, 1, __ATOMIC_RELEASE);
        dijun_spat_worker_request_stop(fbw);
        pthread_join(fbtid, NULL);
        dijun_spat_worker_deinit(fbw);
        dijun_spat_worker_free(fbw);
        (void)unlink(fb_sock);
    }

    /* 7d. W6 P1-02: HT daemon multi-client non-blocking poll + sensor subscriber push + BT device event */
    {
        int sub_fd = uds_connect_seqpacket(ht_sock);
        CHECK(sub_fd >= 0, "connect HT sensor subscriber");
        struct {
            struct dijun_ht_ipc_hdr h;
            uint32_t enable;
        } __attribute__((packed)) sub_pkt;
        memset(&sub_pkt, 0, sizeof(sub_pkt));
        sub_pkt.h.magic = DIJUN_HT_IPC_MAGIC;
        sub_pkt.h.version = DIJUN_HT_IPC_VER;
        sub_pkt.h.opcode = DIJUN_HT_OP_SUBSCRIBE_SENSOR;
        sub_pkt.h.req_id = 301u;
        sub_pkt.h.payload_len = sizeof(uint32_t);
        sub_pkt.enable = 1u;
        CHECK(send(sub_fd, &sub_pkt, sizeof(sub_pkt), MSG_NOSIGNAL) == (ssize_t)sizeof(sub_pkt),
              "send SUBSCRIBE_SENSOR");
        struct dijun_ht_ipc_hdr srh;
        CHECK(recv(sub_fd, &srh, sizeof(srh), 0) == (ssize_t)sizeof(srh) && srh.status == 0,
              "SUBSCRIBE_SENSOR ack ok");

        struct dijun_ht_bt_dev_event_req dev_ev;
        memset(&dev_ev, 0, sizeof(dev_ev));
        dev_ev.event_type = XR_HT_BT_EVT_CONNECTED;
        dev_ev.source_kind = XR_HT_SRC_ANDROID_HID_GATT;
        dev_ev.bt_codec_type = DIJUN_BT_CODEC_LHDC_V5;
        dev_ev.sample_rate_hz = 48000u;
        dev_ev.input_channels = 2u;
        snprintf(dev_ev.bt_addr, sizeof(dev_ev.bt_addr), "11:22:33:44:55:66");
        CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_BT_DEV_EVENT, &dev_ev, sizeof(dev_ev), NULL, 0u, NULL) == 0,
              "W6 P1-02: HT BT_DEV_EVENT(CONNECTED) ok");
        CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_FEED_QUAT, &qreq, sizeof(qreq), NULL, 0u, NULL) == 0,
              "W6 P1-02: HT FEED_QUAT triggers sensor push");

        uint8_t push_buf[sizeof(struct dijun_ht_ipc_hdr) + sizeof(struct xr_ohos_headposture_evt)];
        ssize_t pn = recv(sub_fd, push_buf, sizeof(push_buf), 0);
        struct dijun_ht_ipc_hdr ph;
        struct xr_ohos_headposture_evt pe;
        CHECK(pn == (ssize_t)sizeof(push_buf), "W6 P1-02: subscriber received real-time SENSOR_EVENT_PUSH");
        if (pn == (ssize_t)sizeof(push_buf)) {
            memcpy(&ph, push_buf, sizeof(ph));
            memcpy(&pe, push_buf + sizeof(ph), sizeof(pe));
            CHECK(ph.opcode == DIJUN_HT_OP_SENSOR_EVENT_PUSH &&
                  pe.sensor_type_id == OHOS_SENSOR_TYPE_ID_HEADPOSTURE,
                  "W6 P1-02: pushed sensor event carries OHOS HEADPOSTURE=268");
        }
        struct dijun_ht_stats_resp hst;
        uint32_t hslen = 0u;
        CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_GET_STATS, NULL, 0u, &hst, sizeof(hst), &hslen) == 0 &&
              hst.sensor_events_pushed >= 1u && hst.bt_device_events >= 1u,
              "W6 P1-02: HT GET_STATS reports pushed sensor events & BT device events");
        CHECK(ht_rpc(ht_sock, DIJUN_HT_OP_DISCONNECT, NULL, 0u, NULL, 0u, NULL) == 0, "HT disconnect cleanup");
        close(sub_fd);
    }

    /* 7e (R4P10-r2 W6 P1-03/04): Truncated spatial audio effect mutex reply rejected Fail-Closed (-EPROTO)
     *    and peer audio.v1 disconnect detected via poll() clears dax3_mutex_held immediately */
    {
        char fake_asock[220], fake_ssock[220];
        snprintf(fake_asock, sizeof(fake_asock), "%s/trunc_audio.v1", sock_dir);
        snprintf(fake_ssock, sizeof(fake_ssock), "%s/trunc_spat.v1", sock_dir);
        (void)unlink(fake_asock);
        (void)unlink(fake_ssock);

        struct sockaddr_un fa;
        memset(&fa, 0, sizeof(fa));
        fa.sun_family = AF_UNIX;
        snprintf(fa.sun_path, sizeof(fa.sun_path), "%s", fake_asock);
        int alfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(alfd >= 0 && bind(alfd, (struct sockaddr *)&fa, sizeof(fa)) == 0 && listen(alfd, 4) == 0,
              "W6 R2: start mock truncated audio.v1 server");

        struct dijun_spat_worker *tw = dijun_spat_worker_alloc();
        CHECK(tw != NULL &&
              dijun_spat_worker_init(tw, fake_ssock, fake_asock,
                                     getenv("DIJUN_SPATIALIZER_LIB_PATH"),
                                     getenv("DIJUN_SPATIALIZER_XML_PATH")) == 0,
              "W6 R2: init spatializer worker against mock truncated audio server");
        struct spat_thr_ctx tthr = { .w = tw, .stop = 0 };
        pthread_t ttid;
        CHECK(pthread_create(&ttid, NULL, spat_thr_fn, &tthr) == 0, "W6 R2: start worker thread");

        int tfd = uds_connect_seqpacket(fake_ssock);
        CHECK(tfd >= 0, "W6 R2: connect spatializer client");
        struct dijun_spat_cfg_req tcreq = {
            .sample_rate_hz = 48000u, .input_channels = 2u, .bt_codec_type = DIJUN_BT_CODEC_LDAC,
            .enable_spatial = 1u, .enable_head_track = 0u, .flags = 0u
        };
        /* Send request async-ish: send CONFIGURE frame, accept on mock audio server & reply header-only (truncated!) */
        struct dijun_spat_ipc_hdr chdr;
        memset(&chdr, 0, sizeof(chdr));
        chdr.magic = DIJUN_SPAT_IPC_MAGIC; chdr.version = DIJUN_SPAT_IPC_VERSION;
        chdr.opcode = DIJUN_SPAT_OP_CONFIGURE; chdr.req_id = 501u; chdr.payload_len = sizeof(tcreq);
        uint8_t csbuf[sizeof(chdr) + sizeof(tcreq)];
        memcpy(csbuf, &chdr, sizeof(chdr));
        memcpy(csbuf + sizeof(chdr), &tcreq, sizeof(tcreq));
        CHECK(send(tfd, csbuf, sizeof(csbuf), MSG_NOSIGNAL) == (ssize_t)sizeof(csbuf), "W6 R2: send CONFIGURE");

        int acfd = accept4(alfd, NULL, NULL, SOCK_CLOEXEC);
        CHECK(acfd >= 0, "W6 R2: mock audio server accepted spatializer connection");
        if (acfd >= 0) {
            uint8_t abuf[256];
            ssize_t an = recv(acfd, abuf, sizeof(abuf), 0);
            CHECK(an >= (ssize_t)sizeof(struct dijun_sc_hdr), "W6 R2: mock audio server received mutex req");
            struct dijun_sc_hdr ar;
            memset(&ar, 0, sizeof(ar));
            ar.magic = DIJUN_SC_MAGIC; ar.version = DIJUN_SC_VERSION;
            ar.subsys = DIJUN_SUBSYS_AUDIO; ar.msg_type = DIJUN_MSG_RESP;
            ar.opcode = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX; ar.status = 0;
            ar.payload_len = 0u; /* Truncated: missing dijun_audio_spatial_mutex_cfg! */
            (void)send(acfd, &ar, sizeof(ar), MSG_NOSIGNAL);
            close(acfd);
        }
        uint8_t crbuf[sizeof(chdr) + sizeof(struct dijun_spat_state_resp)];
        ssize_t crn = recv(tfd, crbuf, sizeof(crbuf), 0);
        struct dijun_spat_ipc_hdr crh;
        struct dijun_spat_state_resp crst;
        memset(&crh, 0, sizeof(crh));
        memset(&crst, 0, sizeof(crst));
        if (crn >= (ssize_t)(sizeof(crh) + sizeof(crst))) {
            memcpy(&crh, crbuf, sizeof(crh));
            memcpy(&crst, crbuf + sizeof(crh), sizeof(crst));
        }
        CHECK(crh.status == -EPROTO && crst.dax3_mutex_held == 0u && crst.active == 0u,
              "W6 R2 P1-03: truncated DAX3 mutex reply rejected (-EPROTO), dax3_mutex_held=0 & spatializer disabled");

        /* Now test peer HUP/EOF detection in poll(): reply valid full mutex, then close acfd -> worker detects HUP! */
        CHECK(send(tfd, csbuf, sizeof(csbuf), MSG_NOSIGNAL) == (ssize_t)sizeof(csbuf), "W6 R2: send CONFIGURE #2");
        acfd = accept4(alfd, NULL, NULL, SOCK_CLOEXEC);
        CHECK(acfd >= 0, "W6 R2: mock audio server accepted connection #2");
        if (acfd >= 0) {
            uint8_t abuf[256];
            (void)recv(acfd, abuf, sizeof(abuf), 0);
            struct {
                struct dijun_sc_hdr h;
                struct dijun_audio_spatial_mutex_cfg c;
            } full_r;
            memset(&full_r, 0, sizeof(full_r));
            full_r.h.magic = DIJUN_SC_MAGIC; full_r.h.version = DIJUN_SC_VERSION;
            full_r.h.subsys = DIJUN_SUBSYS_AUDIO; full_r.h.msg_type = DIJUN_MSG_RESP;
            full_r.h.opcode = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX; full_r.h.status = 0;
            full_r.h.payload_len = sizeof(full_r.c);
            full_r.c.dax3_spatial_bypass = 1u; full_r.c.spatial_active = 1u;
            (void)send(acfd, &full_r, sizeof(full_r), MSG_NOSIGNAL);
        }
        crn = recv(tfd, crbuf, sizeof(crbuf), 0);
        if (crn >= (ssize_t)(sizeof(crh) + sizeof(crst))) {
            memcpy(&crh, crbuf, sizeof(crh));
            memcpy(&crst, crbuf + sizeof(crh), sizeof(crst));
        }
        CHECK(crh.status == 0 && crst.dax3_mutex_held == 1u && crst.active == 1u,
              "W6 R2 P1-04: valid full DAX3 mutex reply acquires dax3_mutex_held=1");
        /* Drop audio.v1 server completely (close listening + peer fd) -> worker poll() MUST detect HUP & clear mutex! */
        if (acfd >= 0) close(acfd);
        close(alfd);
        (void)unlink(fake_asock);
        bool cleared_on_hup = false;
        for (int tries = 0; tries < 40; tries++) {
            uint32_t gl = 0u;
            memset(&crst, 0, sizeof(crst));
            if (spat_rpc(tfd, DIJUN_SPAT_OP_GET_STATE, NULL, 0u, &crst, sizeof(crst), &gl) == 0 &&
                crst.dax3_mutex_held == 0u && crst.active == 0u) {
                cleared_on_hup = true;
                break;
            }
            usleep(10000);
        }
        CHECK(cleared_on_hup,
              "W6 R2 P1-04: poll() detected audio.v1 peer disconnect, cleared dax3_mutex_held=0 & disabled spatializer");

        close(tfd);
        __atomic_store_n(&tthr.stop, 1, __ATOMIC_RELEASE);
        dijun_spat_worker_request_stop(tw);
        pthread_join(ttid, NULL);
        dijun_spat_worker_deinit(tw);
        dijun_spat_worker_free(tw);
        (void)unlink(fake_ssock);
    }

    /* 7f (R4P10-r3 P1-1): Disabling spatializer (SET_BYPASS=1 & CONFIGURE enable=0) when spatial audio effect
     *    mutex release fails MUST keep spatializer safely disabled (active==0) & return error! */
    {
        char rel_asock[220], rel_ssock[220];
        snprintf(rel_asock, sizeof(rel_asock), "%s/relfail_audio.v1", sock_dir);
        snprintf(rel_ssock, sizeof(rel_ssock), "%s/relfail_spat.v1", sock_dir);
        (void)unlink(rel_asock);
        (void)unlink(rel_ssock);

        struct sockaddr_un ra;
        memset(&ra, 0, sizeof(ra));
        ra.sun_family = AF_UNIX;
        snprintf(ra.sun_path, sizeof(ra.sun_path), "%s", rel_asock);
        int ralfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(ralfd >= 0 && bind(ralfd, (struct sockaddr *)&ra, sizeof(ra)) == 0 && listen(ralfd, 4) == 0,
              "W6 R3 P1-1: start mock release-fail audio.v1 server");

        struct dijun_spat_worker *rw = dijun_spat_worker_alloc();
        CHECK(rw != NULL &&
              dijun_spat_worker_init(rw, rel_ssock, rel_asock,
                                     getenv("DIJUN_SPATIALIZER_LIB_PATH"),
                                     getenv("DIJUN_SPATIALIZER_XML_PATH")) == 0,
              "W6 R3 P1-1: init worker against release-fail audio server");
        struct spat_thr_ctx rthr = { .w = rw, .stop = 0 };
        pthread_t rtid;
        CHECK(pthread_create(&rtid, NULL, spat_thr_fn, &rthr) == 0, "W6 R3 P1-1: start worker thread");

        int rfd = uds_connect_seqpacket(rel_ssock);
        CHECK(rfd >= 0, "W6 R3 P1-1: connect spatializer client");

        /* Step 1: Enable spatializer & acquire spatial audio effect mutex cleanly */
        struct dijun_spat_cfg_req e_req = {
            .sample_rate_hz = 48000u, .input_channels = 2u, .bt_codec_type = DIJUN_BT_CODEC_LDAC,
            .enable_spatial = 1u, .enable_head_track = 0u, .flags = 0u
        };
        struct dijun_spat_ipc_hdr rh;
        memset(&rh, 0, sizeof(rh));
        rh.magic = DIJUN_SPAT_IPC_MAGIC; rh.version = DIJUN_SPAT_IPC_VERSION;
        rh.opcode = DIJUN_SPAT_OP_CONFIGURE; rh.req_id = 601u; rh.payload_len = sizeof(e_req);
        uint8_t sbuf[sizeof(rh) + sizeof(e_req)];
        memcpy(sbuf, &rh, sizeof(rh));
        memcpy(sbuf + sizeof(rh), &e_req, sizeof(e_req));
        CHECK(send(rfd, sbuf, sizeof(sbuf), MSG_NOSIGNAL) == (ssize_t)sizeof(sbuf), "W6 R3 P1-1: send enable CONFIGURE");

        int racfd = accept4(ralfd, NULL, NULL, SOCK_CLOEXEC);
        CHECK(racfd >= 0, "W6 R3 P1-1: accept worker audio link");
        if (racfd >= 0) {
            uint8_t abuf[256];
            (void)recv(racfd, abuf, sizeof(abuf), 0);
            struct { struct dijun_sc_hdr h; struct dijun_audio_spatial_mutex_cfg c; } ok_r;
            memset(&ok_r, 0, sizeof(ok_r));
            ok_r.h.magic = DIJUN_SC_MAGIC; ok_r.h.version = DIJUN_SC_VERSION;
            ok_r.h.subsys = DIJUN_SUBSYS_AUDIO; ok_r.h.msg_type = DIJUN_MSG_RESP;
            ok_r.h.opcode = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX; ok_r.h.status = 0;
            ok_r.h.payload_len = sizeof(ok_r.c);
            ok_r.c.dax3_spatial_bypass = 1u; ok_r.c.spatial_active = 1u;
            (void)send(racfd, &ok_r, sizeof(ok_r), MSG_NOSIGNAL);
        }
        uint8_t crbuf[sizeof(rh) + sizeof(struct dijun_spat_state_resp)];
        struct dijun_spat_ipc_hdr crh;
        struct dijun_spat_state_resp crst;
        memset(&crh, 0, sizeof(crh)); memset(&crst, 0, sizeof(crst));
        ssize_t crn = recv(rfd, crbuf, sizeof(crbuf), 0);
        if (crn >= (ssize_t)(sizeof(crh) + sizeof(crst))) {
            memcpy(&crh, crbuf, sizeof(crh));
            memcpy(&crst, crbuf + sizeof(crh), sizeof(crst));
        }
        CHECK(crh.status == 0 && crst.active == 1u && crst.dax3_mutex_held == 1u,
              "W6 R3 P1-1: spatializer enabled & DAX3 mutex acquired");

        /* Step 2: Send SET_BYPASS(1) (disable spatializer), mock audio refuses release (-EIO)! */
        uint32_t bypass_on = 1u;
        rh.opcode = DIJUN_SPAT_OP_SET_BYPASS; rh.req_id = 602u; rh.payload_len = sizeof(bypass_on);
        uint8_t bbuf[sizeof(rh) + sizeof(bypass_on)];
        memcpy(bbuf, &rh, sizeof(rh));
        memcpy(bbuf + sizeof(rh), &bypass_on, sizeof(bypass_on));
        CHECK(send(rfd, bbuf, sizeof(bbuf), MSG_NOSIGNAL) == (ssize_t)sizeof(bbuf), "W6 R3 P1-1: send SET_BYPASS(1)");
        if (racfd >= 0) {
            uint8_t abuf[256];
            (void)recv(racfd, abuf, sizeof(abuf), 0);
            struct dijun_sc_hdr err_r;
            memset(&err_r, 0, sizeof(err_r));
            err_r.magic = DIJUN_SC_MAGIC; err_r.version = DIJUN_SC_VERSION;
            err_r.subsys = DIJUN_SUBSYS_AUDIO; err_r.msg_type = DIJUN_MSG_RESP;
            err_r.opcode = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX; err_r.status = -EIO;
            err_r.payload_len = 0u;
            (void)send(racfd, &err_r, sizeof(err_r), MSG_NOSIGNAL);
            close(racfd);
            racfd = -1;
        }
        memset(&crh, 0, sizeof(crh));
        CHECK(recv(rfd, &crh, sizeof(crh), 0) == (ssize_t)sizeof(crh) && crh.status == -EIO,
              "W6 R3 P1-1: SET_BYPASS(1) propagates -EIO on DAX3 release failure");
        uint32_t gl = 0u;
        memset(&crst, 0, sizeof(crst));
        CHECK(spat_rpc(rfd, DIJUN_SPAT_OP_GET_STATE, NULL, 0u, &crst, sizeof(crst), &gl) == 0 &&
              crst.active == 0u,
              "W6 R3 P1-1: spatializer stays safely disabled (active==0) after SET_BYPASS release failure");

        /* Step 3: Send CONFIGURE(enable=0) while mock audio returns dax3_spatial_bypass=1 (refuses clear -> -EBUSY) */
        e_req.enable_spatial = 0u;
        rh.opcode = DIJUN_SPAT_OP_CONFIGURE; rh.req_id = 603u; rh.payload_len = sizeof(e_req);
        memcpy(sbuf, &rh, sizeof(rh));
        memcpy(sbuf + sizeof(rh), &e_req, sizeof(e_req));
        CHECK(send(rfd, sbuf, sizeof(sbuf), MSG_NOSIGNAL) == (ssize_t)sizeof(sbuf), "W6 R3 P1-1: send CONFIGURE(0)");
        racfd = accept4(ralfd, NULL, NULL, SOCK_CLOEXEC);
        if (racfd >= 0) {
            uint8_t abuf[256];
            (void)recv(racfd, abuf, sizeof(abuf), 0);
            struct { struct dijun_sc_hdr h; struct dijun_audio_spatial_mutex_cfg c; } stuck_r;
            memset(&stuck_r, 0, sizeof(stuck_r));
            stuck_r.h.magic = DIJUN_SC_MAGIC; stuck_r.h.version = DIJUN_SC_VERSION;
            stuck_r.h.subsys = DIJUN_SUBSYS_AUDIO; stuck_r.h.msg_type = DIJUN_MSG_RESP;
            stuck_r.h.opcode = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX; stuck_r.h.status = 0;
            stuck_r.h.payload_len = sizeof(stuck_r.c);
            stuck_r.c.dax3_spatial_bypass = 1u; /* Refused to release! */
            (void)send(racfd, &stuck_r, sizeof(stuck_r), MSG_NOSIGNAL);
            close(racfd);
            racfd = -1;
        }
        memset(&crh, 0, sizeof(crh)); memset(&crst, 0, sizeof(crst));
        crn = recv(rfd, crbuf, sizeof(crbuf), 0);
        if (crn >= (ssize_t)(sizeof(crh) + sizeof(crst))) {
            memcpy(&crh, crbuf, sizeof(crh));
            memcpy(&crst, crbuf + sizeof(crh), sizeof(crst));
        }
        CHECK(crh.status == -EBUSY && crst.active == 0u,
              "W6 R3 P1-1: CONFIGURE(enable=0) propagates -EBUSY when DAX3 bypass stays stuck & keeps active==0");

        close(rfd);
        close(ralfd);
        (void)unlink(rel_asock);
        __atomic_store_n(&rthr.stop, 1, __ATOMIC_RELEASE);
        dijun_spat_worker_request_stop(rw);
        pthread_join(rtid, NULL);
        dijun_spat_worker_deinit(rw);
        dijun_spat_worker_free(rw);
        (void)unlink(rel_ssock);
    }

    /* 8. Route switch back to SPEAKER auto-clears dax3_spatial_bypass */
    mcfg.dax3_spatial_bypass = 1u; mcfg.spatial_active = 1u; mcfg.bt_codec_type = DIJUN_BT_CODEC_LDAC;
    shdr.req_id = 90u;
    CHECK(dijun_sc_send_frame(afd, &shdr, &mcfg, NULL, 0u) == 0 &&
          dijun_sc_recv_frame(afd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0 && grh.status == 0,
          "re-acquire mutex on BT route");
    struct dijun_sc_hdr rhdr = ghdr;
    rhdr.opcode = DIJUN_AUDIO_OP_SET_ROUTE;
    rhdr.req_id = 91u;
    rhdr.payload_len = sizeof(struct dijun_audio_route_req);
    struct dijun_audio_route_req rreq = { .route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .call_mode = 0u };
    CHECK(dijun_sc_send_frame(afd, &rhdr, &rreq, NULL, 0u) == 0 &&
          dijun_sc_recv_frame(afd, &grh, NULL, 0u, NULL, 0u, &out_fc) == 0 && grh.status == 0,
          "switch audio route back to SPEAKER");
    ghdr.req_id = 92u;
    CHECK(dijun_sc_send_frame(afd, &ghdr, NULL, NULL, 0u) == 0 &&
          dijun_sc_recv_frame(afd, &grh, &mcfg, sizeof(mcfg), NULL, 0u, &out_fc) == 0 &&
          mcfg.dax3_spatial_bypass == 0u,
          "switching route back to SPEAKER auto-clears dax3_spatial_bypass=0");
    close(afd);

    /* 9. dijun_audio_vdi.c ExtraParams & Route Mutex Telemetry while audio.v1 bridge is live */
    {
        struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
        CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
        struct AudioAdapterDescriptorVdi desc;
        memset(&desc, 0, sizeof(desc));
        uint32_t cnt = 1u;
        CHECK(mgr->GetAllAdapters(mgr, &desc, &cnt) == 0 && cnt >= 1u, "GetAllAdapters");
        struct IAudioAdapterVdi *adapter = NULL;
        CHECK(mgr->LoadAdapter(mgr, &desc, &adapter) == 0 && adapter != NULL, "LoadAdapter primary");
        if (adapter) {
            struct AudioRouteNodeVdi src = { .portId = 1, .role = AUDIO_VDI_PORT_SOURCE_ROLE, .type = AUDIO_VDI_PORT_MIX_TYPE };
            struct AudioRouteNodeVdi dst_bt = { .portId = 2, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE };
            dst_bt.ext.device.type = PIN_VDI_OUT_BLUETOOTH_A2DP;
            struct AudioRouteVdi route_bt = { .sources = &src, .sourcesLen = 1, .sinks = &dst_bt, .sinksLen = 1 };
            int32_t rh = 0;
            CHECK(adapter->UpdateAudioRoute(adapter, &route_bt, &rh) == 0, "VDI route BT A2DP");

            /* Deprecated keys MUST be rejected with -EINVAL */
            CHECK(adapter->SetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                                          "dijun_bt_spatial=1;") == -EINVAL,
                  "W6 P1-05: deprecated dijun_bt_spatial rejected (-EINVAL)");
            CHECK(adapter->SetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                                          "dijun_bt_head_track=1;") == -EINVAL,
                  "W6 P1-05: deprecated dijun_bt_head_track rejected (-EINVAL)");

            /* Contract B keys: bt_spatial_audio_enable / bt_head_tracker_enable / recenter_seq */
            CHECK(adapter->SetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                                          "bt_spatial_audio_enable=1;bt_head_tracker_enable=1;dijun_bt_spatial_codec=lhdcv5") == 0,
                  "VDI Contract B SetExtraParams spatial=1 ht=1 lhdcv5");
            char out_kv[512] = {0};
            CHECK(adapter->GetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", out_kv, sizeof(out_kv)) == 0,
                  "VDI GetExtraParams");
            char expect_lhdc[64], expect_ldac[64];
            snprintf(expect_lhdc, sizeof(expect_lhdc), "bt_spatial_codec=%u;", (unsigned)DIJUN_BT_CODEC_LHDC_V5);
            snprintf(expect_ldac, sizeof(expect_ldac), "bt_spatial_codec=%u;", (unsigned)DIJUN_BT_CODEC_LDAC);
            CHECK(strstr(out_kv, "dax3_spatial_bypass=1;") != NULL &&
                  strstr(out_kv, "bt_spatial_audio_enable=1;") != NULL &&
                  strstr(out_kv, "bt_head_tracker_enable=1;") != NULL &&
                  strstr(out_kv, expect_lhdc) != NULL,
                  "VDI telemetry reports Contract B spatial=1 + ht=1 + dax3_spatial_bypass=1 + LHDC V5");

            CHECK(adapter->SetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                                          "bt_head_tracker_recenter_seq=1;") == 0,
                  "VDI Contract B bt_head_tracker_recenter_seq=1");
            memset(out_kv, 0, sizeof(out_kv));
            CHECK(adapter->GetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", out_kv, sizeof(out_kv)) == 0 &&
                  strstr(out_kv, "bt_head_tracker_recenter_seq=1;") != NULL &&
                  strstr(out_kv, "bt_ht_recenter_cnt=1;") != NULL,
                  "VDI Contract B recenter_seq acknowledged & read back");

            /* W6 P1-01 + Prev-2 P1-09/10: Run CreateRender/RenderFrame/ReqMmapBuffer against mock_audio=true + matching spatializer */
            {
                char m_dir[192], m_sock[240], m_spat_sock[240];
                snprintf(m_dir, sizeof(m_dir), "%s/m", sock_dir);
                (void)mkdir(m_dir, 0750);
                snprintf(m_sock, sizeof(m_sock), "%s/audio.v1", m_dir);
                snprintf(m_spat_sock, sizeof(m_spat_sock), "%s/spatializer.v1", m_dir);

                struct dijun_bridge_server *msrv = (struct dijun_bridge_server *)calloc(1u, sizeof(*msrv));
                struct dijun_bridge_cfg mcfg_b;
                memset(&mcfg_b, 0, sizeof(mcfg_b));
                mcfg_b.sock_dir = m_dir;
                mcfg_b.stage_mask = 0x1Fu;
                mcfg_b.audio_only = true;
                mcfg_b.mock_audio = true;
                mcfg_b.enable_extra_uid = true;
                mcfg_b.extra_allowed_uid = geteuid();
                mcfg_b.deny_endpoint_subsys = -1;
                CHECK(msrv != NULL && dijun_bridge_init(msrv, &mcfg_b) == 0, "mock_audio bridge init for VDI PCM/mmap");
                struct bridge_thr_ctx mthr = { .srv = msrv, .stop = 0 };
                pthread_t mtid;
                CHECK(pthread_create(&mtid, NULL, bridge_thr_fn, &mthr) == 0, "start mock_audio bridge thread");

                struct dijun_spat_worker *msw = dijun_spat_worker_alloc();
                CHECK(msw != NULL &&
                      dijun_spat_worker_init(msw, m_spat_sock, m_sock,
                                             getenv("DIJUN_SPATIALIZER_LIB_PATH"),
                                             getenv("DIJUN_SPATIALIZER_XML_PATH")) == 0,
                      "matching spatializer worker init for mock_audio VDI PCM");
                struct spat_thr_ctx msthr = { .w = msw, .stop = 0 };
                pthread_t mstid;
                CHECK(pthread_create(&mstid, NULL, spat_thr_fn, &msthr) == 0, "start matching spatializer thread");

                setenv("DIJUN_AUDIO_SOCK_PATH", m_sock, 1);
                setenv("DIJUN_SPATIALIZER_SOCK_PATH", m_spat_sock, 1);
                setenv("DIJUN_HT_SOCK_PATH", ht_sock, 1);
                struct AudioAdapterDescriptorVdi mdesc_adp;
                memset(&mdesc_adp, 0, sizeof(mdesc_adp));
                uint32_t mcnt = 1u;
                struct IAudioAdapterVdi *madp = NULL;
                CHECK(mgr->GetAllAdapters(mgr, &mdesc_adp, &mcnt) == 0 &&
                      mgr->LoadAdapter(mgr, &mdesc_adp, &madp) == 0 && madp != NULL,
                      "LoadAdapter primary against mock_audio bridge");
                if (madp) {
                    int32_t mrh = 0;
                    CHECK(madp->UpdateAudioRoute(madp, &route_bt, &mrh) == 0, "mock VDI route BT_A2DP");
                    CHECK(madp->SetExtraParams(madp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                                               "bt_spatial_audio_enable=1;bt_head_tracker_enable=1;") == 0,
                          "mock VDI enable BT spatial audio");

                    struct AudioDeviceDescriptorVdi rdev;
                    memset(&rdev, 0, sizeof(rdev));
                    rdev.portId = 0u;
                    rdev.pins = PIN_VDI_OUT_BLUETOOTH_A2DP;
                    struct AudioSampleAttributesVdi rattr;
                    memset(&rattr, 0, sizeof(rattr));
                    rattr.type = AUDIO_VDI_IN_MEDIA;
                    rattr.interleaved = true;
                    rattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
                    rattr.sampleRate = 48000u;
                    rattr.channelCount = 2u;
                    rattr.period = 480u;
                    struct IAudioRenderVdi *ren = NULL;
                    CHECK(madp->CreateRender(madp, &rdev, &rattr, &ren) == 0 && ren != NULL,
                          "W6 P1-01: CreateRender BT_A2DP S16LE");
                    if (ren) {
                        int16_t bt_pcm[480u * 2u];
                        fill_stereo_tone(bt_pcm, 480u, 48000u);
                        uint64_t reply_bytes = 0u;
                        CHECK(ren->Start(ren) == 0, "W6 P1-01: Start BT render");
                        CHECK(ren->RenderFrame(ren, (const int8_t *)bt_pcm, sizeof(bt_pcm), &reply_bytes) == 0 &&
                              reply_bytes == sizeof(bt_pcm),
                              "W6 P1-01: RenderFrame submits 480f S16LE PCM to spatializer.v1 cleanly");

                        /* Prev-2 P1-09 & P1-10: mmap active rejects ReqMmapBuffer (-EBUSY), Stop/Start clean */
                        CHECK(ren->Stop(ren) == 0, "Stop BT render before mmap");
                        struct AudioMmapBufferDescriptorVdi mdesc;
                        memset(&mdesc, 0, sizeof(mdesc));
                        CHECK(ren->ReqMmapBuffer(ren, 480, &mdesc) == 0 && mdesc.memoryFd >= 0,
                              "Prev-2 P1-09: initial ReqMmapBuffer while IDLE succeeds");
                        if (mdesc.memoryFd >= 0) close(mdesc.memoryFd);
                        CHECK(ren->Start(ren) == 0, "Prev-2 P1-09: Start with active mmap");
                        struct AudioMmapBufferDescriptorVdi mdesc2;
                        memset(&mdesc2, 0, sizeof(mdesc2));
                        CHECK(ren->ReqMmapBuffer(ren, 480, &mdesc2) == -EBUSY,
                              "Prev-2 P1-09: ReqMmapBuffer while RUNNING strictly rejected (-EBUSY)");
                        CHECK(ren->Stop(ren) == 0, "Prev-2 P1-10: Stop cleanly joins mmap worker");
                        CHECK(ren->Start(ren) == 0 && ren->Stop(ren) == 0,
                              "Prev-2 P1-10: sequential Start/Stop after STOPPING->IDLE succeeds");

                        /* R2 P1-10: 4-thread barrier race on Render Stop/Start/RenderFrame/ReqMmapBuffer */
                        {
                            CHECK(ren->Start(ren) == 0, "R2 P1-10: start render before barrier race");
                            pthread_barrier_t rbar;
                            pthread_barrier_init(&rbar, NULL, 4u);
                            pthread_t rths[4];
                            struct vdi_ren_race_ctx rctxs[4];
                            for (int k = 0; k < 4; k++) {
                                rctxs[k].ren = ren;
                                rctxs[k].bar = &rbar;
                                rctxs[k].role = k;
                                rctxs[k].bad_rc = 0;
                                CHECK(pthread_create(&rths[k], NULL, vdi_ren_race_worker, &rctxs[k]) == 0,
                                      "R2 P1-10: spawn render barrier worker");
                            }
                            int r_bad = 0;
                            for (int k = 0; k < 4; k++) {
                                pthread_join(rths[k], NULL);
                                r_bad += rctxs[k].bad_rc;
                            }
                            pthread_barrier_destroy(&rbar);
                            CHECK(r_bad == 0, "R2 P1-10: render 4t Stop/Start/Frame/ReqMmap barrier zero bad rc");
                            CHECK(ren->Stop(ren) == 0, "R2 P1-10: final render Stop clean");
                            struct AudioMmapBufferDescriptorVdi mdesc_post;
                            memset(&mdesc_post, 0, sizeof(mdesc_post));
                            CHECK(ren->ReqMmapBuffer(ren, 480, &mdesc_post) == 0 && mdesc_post.memoryFd >= 0,
                                  "R2 P1-10: render ReqMmapBuffer succeeds cleanly after final Stop");
                            if (mdesc_post.memoryFd >= 0) close(mdesc_post.memoryFd);
                        }
                        CHECK(madp->DestroyRender(madp, ren) == 0, "DestroyRender BT S16LE");
                    }

                    /* R2 P1-09 + P1-10: Capture mmap active -EBUSY negative + 4t Stop/Start/Frame/ReqMmap barrier */
                    {
                        struct AudioDeviceDescriptorVdi cdev;
                        memset(&cdev, 0, sizeof(cdev));
                        cdev.portId = 1u;
                        cdev.pins = PIN_VDI_IN_MIC;
                        struct AudioSampleAttributesVdi cattr;
                        memset(&cattr, 0, sizeof(cattr));
                        cattr.type = AUDIO_VDI_IN_MEDIA;
                        cattr.interleaved = true;
                        cattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
                        cattr.sampleRate = 48000u;
                        cattr.channelCount = 2u;
                        cattr.period = 480u;
                        struct IAudioCaptureVdi *cap = NULL;
                        CHECK(madp->CreateCapture(madp, &cdev, &cattr, &cap) == 0 && cap != NULL,
                              "R2 P1-09/10: CreateCapture mock_audio");
                        if (cap) {
                            struct AudioMmapBufferDescriptorVdi cmdesc;
                            memset(&cmdesc, 0, sizeof(cmdesc));
                            CHECK(cap->ReqMmapBuffer(cap, 480, &cmdesc) == 0 && cmdesc.memoryFd >= 0,
                                  "R2 P1-09: capture initial ReqMmapBuffer while IDLE succeeds");
                            if (cmdesc.memoryFd >= 0) close(cmdesc.memoryFd);
                            CHECK(cap->Start(cap) == 0, "R2 P1-09: capture Start with active mmap");
                            struct AudioMmapBufferDescriptorVdi cmdesc2;
                            memset(&cmdesc2, 0, sizeof(cmdesc2));
                            CHECK(cap->ReqMmapBuffer(cap, 480, &cmdesc2) == -EBUSY,
                                  "R2 P1-09: capture ReqMmapBuffer while RUNNING strictly rejected (-EBUSY)");

                            pthread_barrier_t cbar;
                            pthread_barrier_init(&cbar, NULL, 4u);
                            pthread_t cths[4];
                            struct vdi_cap_race_ctx cctxs[4];
                            for (int k = 0; k < 4; k++) {
                                cctxs[k].cap = cap;
                                cctxs[k].bar = &cbar;
                                cctxs[k].role = k;
                                cctxs[k].bad_rc = 0;
                                CHECK(pthread_create(&cths[k], NULL, vdi_cap_race_worker, &cctxs[k]) == 0,
                                      "R2 P1-10: spawn capture barrier worker");
                            }
                            int c_bad = 0;
                            for (int k = 0; k < 4; k++) {
                                pthread_join(cths[k], NULL);
                                c_bad += cctxs[k].bad_rc;
                            }
                            pthread_barrier_destroy(&cbar);
                            CHECK(c_bad == 0, "R2 P1-10: capture 4t Stop/Start/Frame/ReqMmap barrier zero bad rc");
                            CHECK(cap->Stop(cap) == 0, "R2 P1-10: final capture Stop clean");
                            struct AudioMmapBufferDescriptorVdi cmdesc_post;
                            memset(&cmdesc_post, 0, sizeof(cmdesc_post));
                            CHECK(cap->ReqMmapBuffer(cap, 480, &cmdesc_post) == 0 && cmdesc_post.memoryFd >= 0,
                                  "R2 P1-10: capture ReqMmapBuffer succeeds cleanly after final Stop");
                            if (cmdesc_post.memoryFd >= 0) close(cmdesc_post.memoryFd);
                            CHECK(madp->DestroyCapture(madp, cap) == 0, "R2 P1-09/10: DestroyCapture");
                        }
                    }

                    /* Also test S24LE packed-3B BT spatializer submission */
                    rattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT;
                    ren = NULL;
                    CHECK(madp->CreateRender(madp, &rdev, &rattr, &ren) == 0 && ren != NULL,
                          "W6 P1-01: CreateRender BT_A2DP S24LE");
                    if (ren) {
                        uint8_t s24_pcm[480u * 2u * 3u];
                        memset(s24_pcm, 0x12, sizeof(s24_pcm));
                        uint64_t reply_bytes = 0u;
                        CHECK(ren->Start(ren) == 0, "Start BT S24LE render");
                        CHECK(ren->RenderFrame(ren, (const int8_t *)s24_pcm, sizeof(s24_pcm), &reply_bytes) == 0 &&
                              reply_bytes == sizeof(s24_pcm),
                              "W6 P1-01: RenderFrame S24LE submits to spatializer.v1 cleanly");
                        CHECK(ren->Stop(ren) == 0 && madp->DestroyRender(madp, ren) == 0,
                              "DestroyRender BT S24LE");
                    }

                    /* Verify spatializer worker actually processed >= 960 PCM frames from VDI RenderFrame */
                    int msfd = uds_connect_seqpacket(m_spat_sock);
                    struct dijun_spat_state_resp ms_st;
                    uint32_t ms_rlen = 0u;
                    memset(&ms_st, 0, sizeof(ms_st));
                    CHECK(msfd >= 0 &&
                          spat_rpc(msfd, DIJUN_SPAT_OP_GET_STATE, NULL, 0u, &ms_st, sizeof(ms_st), &ms_rlen) == 0 &&
                          ms_st.frames_rendered >= 960u,
                          "W6 P1-01: spatializer.v1 processed >= 960 frames submitted by VDI RenderFrame");
                    if (msfd >= 0) close(msfd);

                    CHECK(mgr->UnloadAdapter(mgr, madp) == 0, "UnloadAdapter mock primary");
                }
                free(mdesc_adp.adapterName);
                for (uint32_t p = 0u; p < mdesc_adp.portsLen; p++) free(mdesc_adp.ports[p].portName);
                free(mdesc_adp.ports);

                setenv("DIJUN_AUDIO_SOCK_PATH", audio_sock, 1);
                unsetenv("DIJUN_SPATIALIZER_SOCK_PATH");
                unsetenv("DIJUN_HT_SOCK_PATH");

                __atomic_store_n(&msthr.stop, 1, __ATOMIC_RELEASE);
                dijun_spat_worker_request_stop(msw);
                pthread_join(mstid, NULL);
                dijun_spat_worker_deinit(msw);
                dijun_spat_worker_free(msw);

                __atomic_store_n(&mthr.stop, 1, __ATOMIC_RELEASE);
                pthread_join(mtid, NULL);
                dijun_bridge_shutdown(msrv);
                free(msrv);
                (void)unlink(m_spat_sock);
                (void)unlink(m_sock);
                (void)rmdir(m_dir);
            }

            CHECK(adapter->SetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                                          "dijun_bt_spatial_codec=ldac") == 0, "VDI codec switch to ldac");
            memset(out_kv, 0, sizeof(out_kv));
            CHECK(adapter->GetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", out_kv, sizeof(out_kv)) == 0 &&
                  strstr(out_kv, expect_ldac) != NULL &&
                  strstr(out_kv, "dax3_spatial_bypass=1;") != NULL,
                  "VDI codec LDAC coexists with active spatial mutex");

            struct AudioRouteNodeVdi dst_spk = dst_bt;
            dst_spk.ext.device.type = PIN_VDI_OUT_SPEAKER;
            struct AudioRouteVdi route_spk = { .sources = &src, .sourcesLen = 1, .sinks = &dst_spk, .sinksLen = 1 };
            CHECK(adapter->UpdateAudioRoute(adapter, &route_spk, &rh) == 0, "VDI route SPEAKER");
            memset(out_kv, 0, sizeof(out_kv));
            CHECK(adapter->GetExtraParams(adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", out_kv, sizeof(out_kv)) == 0 &&
                  strstr(out_kv, "dax3_spatial_bypass=0;") != NULL &&
                  strstr(out_kv, "bt_spatial_audio_enable=0;") != NULL,
                  "VDI route switch to SPEAKER auto-clears dax3_spatial_bypass=0");

            CHECK(mgr->UnloadAdapter(mgr, adapter) == 0, "UnloadAdapter primary");
        }
        free(desc.adapterName);
        for (uint32_t p = 0u; p < desc.portsLen; p++) {
            free(desc.ports[p].portName);
        }
        free(desc.ports);
    }

    /* Clean shutdown all 3 servers */
    __atomic_store_n(&hthr.stop, 1, __ATOMIC_RELEASE);
    dijun_ht_daemon_request_stop(htd);
    pthread_join(htid, NULL);
    dijun_ht_daemon_deinit(htd);
    dijun_ht_daemon_free(htd);

    __atomic_store_n(&sthr.stop, 1, __ATOMIC_RELEASE);
    dijun_spat_worker_request_stop(sw);
    pthread_join(stid, NULL);
    dijun_spat_worker_deinit(sw);
    dijun_spat_worker_free(sw);

    __atomic_store_n(&bthr.stop, 1, __ATOMIC_RELEASE);
    pthread_join(btid, NULL);
    dijun_bridge_shutdown(srv);
    free(srv);

    (void)unlink(audio_sock);
    (void)unlink(spat_sock);
    (void)unlink(ht_sock);
    (void)unlink(vdi_diag);
    (void)unlink(br_diag);
    (void)unlink(prof_path);
    (void)rmdir(sock_dir);
}

/* --- Test 5: 8-Thread TSan Concurrency Stress --- */
struct stress_ctx {
    struct xr_spat_ctx  *spat;
    struct xr_ht_state  *ht;
    struct xr_spatial_dap_ctx *dap;
    int tid;
    int err_cnt;
};

static void *stress_worker(void *arg)
{
    struct stress_ctx *s = (struct stress_ctx *)arg;
    int16_t pcm[256u * 2u], out[256u * 2u];
    fill_stereo_tone(pcm, 256u, 48000u);
    for (int i = 0; i < 60; i++) {
        float ang = 0.05f * (float)((i + s->tid * 7) % 24 - 12);
        if ((s->tid & 3) == 0) {
            struct xr_ht_quat q = xr_ht_rotvec_to_quat(0.0f, 0.0f, ang);
            struct xr_ht_euler eu;
            if (xr_ht_feed_quaternion(s->ht, q, 0.2f, 0.0f, 0.0f, 10000ull + (uint64_t)i * 20ull, &eu) == 0) {
                (void)xr_spat_set_head_pose(s->spat, eu.yaw_rad, eu.pitch_rad, eu.roll_rad, true);
            }
        } else if ((s->tid & 3) == 1) {
            if (xr_spat_process_s16(s->spat, pcm, out, 256u, 48000u, 2u) != 0) s->err_cnt++;
        } else if ((s->tid & 3) == 2) {
            xr_spatial_dap_set_spatial_bypass(s->dap, (i & 1) != 0);
            struct dijun_spat_state_resp st;
            xr_spat_get_state(s->spat, &st);
        } else {
            memcpy(out, pcm, sizeof(pcm));
            xr_spatial_dap_process_s16(s->dap, out, 256u, 48000u, 2u, false);
            struct xr_ohos_headposture_evt evt;
            (void)xr_ht_get_ohos_headposture(s->ht, 1000000ull + (uint64_t)i, &evt);
        }
    }
    return NULL;
}

static void test_8thread_concurrency(void)
{
    struct xr_spat_ctx spat;
    struct xr_ht_state ht;
    struct xr_spatial_dap_ctx dap;
    CHECK(xr_spat_init(&spat, getenv("DIJUN_SPATIALIZER_LIB_PATH"), getenv("DIJUN_SPATIALIZER_XML_PATH")) == 0,
          "stress spat init");
    CHECK(xr_spat_configure(&spat, 48000u, 2u, DIJUN_BT_CODEC_LHDC_V5, true, true) == 0, "stress spat cfg");
    CHECK(xr_ht_init(&ht, NULL) == 0 &&
          xr_ht_on_headset_connect(&ht, XR_HT_SRC_DIRECT_QUAT, DIJUN_BT_CODEC_LHDC_V5) == 0, "stress ht init");
    CHECK(xr_spatial_dap_init(&dap, false) == 0 &&
          xr_spatial_dap_set_mode(&dap, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "stress dap init");

    pthread_t th[8];
    struct stress_ctx sc[8];
    for (int i = 0; i < 8; i++) {
        sc[i].spat = &spat; sc[i].ht = &ht; sc[i].dap = &dap; sc[i].tid = i; sc[i].err_cnt = 0;
        CHECK(pthread_create(&th[i], NULL, stress_worker, &sc[i]) == 0, "create stress thread");
    }
    int total_errs = 0;
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], NULL);
        total_errs += sc[i].err_cnt;
    }
    CHECK(total_errs == 0, "8-thread concurrency zero DSP/mutex errors");

    xr_spatial_dap_deinit(&dap);
    xr_ht_deinit(&ht);
    xr_spat_deinit(&spat);
}

int main(void)
{
    setenv("DIJUN_SPATIALIZER_BRAND", "Xiaomi", 1);
    int fd_start = count_open_fds();

    test_spatializer_engine_isolation();
    test_head_tracker_fusion_and_failclosed();
    test_cross_process_uds_dax3_mutex_chain();
    test_8thread_concurrency();

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_start;
    CHECK(fd_delta == 0, "fd_delta == 0 across all Deliverable 1 tests");

    printf("TEST_R4P10_W6_SPATIALIZER_HT_MUTEX pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
