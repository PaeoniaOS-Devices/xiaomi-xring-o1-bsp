/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r8r10_3a_socperf_forward.c -- Comprehensive 3-mode host sanitizer test
 * suite (normal / ASan+UBSan+LSan / TSan) for R8-r10 Stage 3A (R10-P1-1):
 *   1. Donor <inf> ABI (libc++ vector<int/long> & basic_string SSO/long)
 *   2. Wire framing, CRC32 integrity, malformed/stale/unauthorized UID rejection
 *   3. 8-thread concurrent flood rate-limiting, dedup, emergency lane, non-blocking
 *   4. perf_daemon disconnect / restart silent backoff & seamless self-recovery
 *   5. End-to-end arbitration state machine: APP_START, FLING, CAMERA, GAME,
 *      timeout auto-fallback, PowerSave clamp, thermd hard ceiling & WARN/CRIT
 *      clamping, and screen-off STANDBY zero-lift / zero-wakeup invariants
 *   6. Optional live subprocess epoll test (pass perf_daemon binary in argv[1])
 *   7. Strict fd_delta == 0 check
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1
#define DIJUN_SOCPERF_FWD_TEST 1

#include "../src/perf/dijun_xring_perf_daemon.c"
#include "../src/perf/dijun_socperf_forward.c"

#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return n;
}

static uint64_t test_mono_ms(void)
{
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int64_t test_rt_ms(void)
{
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

static void mk_dir_p(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_str(const char *path, const char *s)
{
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        mk_dir_p(dir);
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return;
    }
    fputs(s, fp);
    fclose(fp);
}

static bool read_file_str(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    size_t n = fread(buf, 1, cap - 1U, fp);
    fclose(fp);
    buf[n] = '\0';
    return true;
}

static uint64_t read_file_u64(const char *path)
{
    char buf[64];
    if (!read_file_str(path, buf, sizeof(buf))) {
        return 0ULL;
    }
    return strtoull(buf, NULL, 10);
}

static void make_libcxx_short_str(dijun_libcxx_string_t *out, const char *s)
{
    memset(out, 0, sizeof(*out));
    size_t n = strlen(s);
    if (n > 22U) n = 22U;
    out->u.s.size_tag = (uint8_t)(n << 1U);
    memcpy(out->u.s.data, s, n);
    out->u.s.data[n] = '\0';
}

static void make_libcxx_long_str(dijun_libcxx_string_t *out, const char *s)
{
    memset(out, 0, sizeof(*out));
    size_t n = strlen(s);
    out->u.l.cap_tag = ((uint64_t)(n + 16U) & ~1ULL) | 1ULL;
    out->u.l.size = (uint64_t)n;
    out->u.l.data = s;
}

static void make_synthetic_sysroot(const char *root)
{
    char p[PATH_MAX];
    const struct {
        int id;
        const char *opps;
        const char *min_f;
        const char *max_f;
    } cl[4] = {
        { 0, "334230 643200 835200 1228800 1411200 1603200 1795200\n", "334230\n", "1795200\n" },
        { 2, "417790 844800 1017600 1363200 1536000 1718400 1891200\n", "417790\n", "1891200\n" },
        { 4, "691200 940800 1555200 1900800 2083200 2236800 2544000 2812800 3398400\n", "691200\n", "3398400\n" },
        { 8, "1891200 2198400 2400000 2592000 2793600 3148800 3897600\n", "1891200\n", "3897600\n" },
    };
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", root, cl[i].id);
        write_file_str(p, cl[i].opps);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", root, cl[i].id);
        write_file_str(p, cl[i].min_f);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", root, cl[i].id);
        write_file_str(p, cl[i].max_f);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", root, cl[i].id);
        write_file_str(p, cl[i].min_f);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", root, cl[i].id);
        write_file_str(p, cl[i].max_f);
    }

    /* Devfreq GPU, DDR, L3 */
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/gpufreq/available_frequencies", root);
    write_file_str(p, "52225000 208900000 334230000 441600000 556800000 672000000 806400000 960000000 1200000000 1392000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/gpufreq/min_freq", root);
    write_file_str(p, "52225000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/gpufreq/max_freq", root);
    write_file_str(p, "1392000000\n");

    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/available_frequencies", root);
    write_file_str(p, "836000000 1672000000 2133000000 2750000000 3608000000 4200000000 5472000000 6400000000 8533000000 9600000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/min_freq", root);
    write_file_str(p, "836000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/max_freq", root);
    write_file_str(p, "9600000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/available_governors", root);
    write_file_str(p, "powersave userspace\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/governor", root);
    write_file_str(p, "powersave\n");

    snprintf(p, sizeof(p), "%s/sys/class/devfreq/l3_devfreq/available_frequencies", root);
    write_file_str(p, "335000000 600000000 864000000 1152000000 1380000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/l3_devfreq/min_freq", root);
    write_file_str(p, "335000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/l3_devfreq/max_freq", root);
    write_file_str(p, "1380000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/l3_devfreq/available_governors", root);
    write_file_str(p, "powersave\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/l3_devfreq/governor", root);
    write_file_str(p, "powersave\n");

    /* Cgroups */
    const char *cgs[4] = { "vip", "top-app", "foreground", "background" };
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "%s/dev/cpuset/%s/cpus", root, cgs[i]);
        write_file_str(p, "0-9\n");
    }
    snprintf(p, sizeof(p), "%s/dev/cpuctl/top-app/cpu.uclamp.min", root);
    write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/dev/cpuctl/top-app/cpu.uclamp.max", root);
    write_file_str(p, "100\n");
    snprintf(p, sizeof(p), "%s/dev/cpuctl/foreground/cpu.uclamp.min", root);
    write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/dev/cpuctl/background/cpu.uclamp.max", root);
    write_file_str(p, "40\n");

    /* Display ON, boot completed, cool skin/soc thermal */
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);
    write_file_str(p, "2000\n");
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/bl_power", root);
    write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/sys/class/drm/card0-DSI-1/enabled", root);
    write_file_str(p, "enabled\n");
    snprintf(p, sizeof(p), "%s/sys/class/drm/card0-DSI-1/dpms", root);
    write_file_str(p, "On\n");

    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/type", root);
    write_file_str(p, "quiet_therm\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/temp", root);
    write_file_str(p, "32000\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/type", root);
    write_file_str(p, "cpu_x925_tz\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/temp", root);
    write_file_str(p, "40000\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone2/type", root);
    write_file_str(p, "battery\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone2/temp", root);
    write_file_str(p, "30000\n");

    /* Mark boot completed via proc/uptime > 120s so boot_guard doesn't mask state transitions */
    snprintf(p, sizeof(p), "%s/proc/uptime", root);
    write_file_str(p, "180.00 100.00\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", root);
    write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/sys/power/wake_lock", root);
    write_file_str(p, "\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/perf_mode.conf", root);
    write_file_str(p, "balance\n");
}

/* ---------- T1: Donor ABI & Packet Validation ---------- */
static void test_abi_and_validation(void)
{
    CHECK(sizeof(dijun_sp_res_item_t) == 24U, "T1: res_item size == 24");
    CHECK(offsetof(dijun_socperf_pkt_t, u) == 32U, "T1: pkt header == 32");
    CHECK(sizeof(dijun_libcxx_vec_i32_t) == 24U, "T1: libc++ vec<i32> == 24");
    CHECK(sizeof(dijun_libcxx_vec_i64_t) == 24U, "T1: libc++ vec<i64> == 24");
    CHECK(sizeof(dijun_libcxx_string_t) == 24U, "T1: libc++ string == 24");

    /* libc++ SSO & long string extraction + control char sanitization */
    dijun_libcxx_string_t s_short, s_long, s_bad_sso, s_ctrl;
    char buf[64];
    make_libcxx_short_str(&s_short, "powerStatus:perfMode");
    CHECK(dijun_libcxx_string_extract(&s_short, buf, sizeof(buf)) == 20U &&
          strcmp(buf, "powerStatus:perfMode") == 0, "T1: SSO string exact");

    const char *long_lit = "cameraScenario:supernight_mode_high_precision";
    make_libcxx_long_str(&s_long, long_lit);
    CHECK(dijun_libcxx_string_extract(&s_long, buf, sizeof(buf)) == strlen(long_lit) &&
          strcmp(buf, long_lit) == 0, "T1: long string exact");

    memset(&s_bad_sso, 0, sizeof(s_bad_sso));
    s_bad_sso.u.s.size_tag = (uint8_t)(23U << 1U); /* illegal SSO len > 22 */
    CHECK(dijun_libcxx_string_extract(&s_bad_sso, buf, sizeof(buf)) == 0U, "T1: reject invalid SSO len");

    make_libcxx_short_str(&s_ctrl, "game\x01\x0a:on");
    CHECK(dijun_libcxx_string_extract(&s_ctrl, buf, sizeof(buf)) == 7U &&
          strcmp(buf, "game:on") == 0, "T1: strip control chars");

    /* Malformed packet rejection matrix */
    dijun_socperf_rx_t rx;
    memset(&rx, 0, sizeof(rx));
    rx.fd = -1;
    rx.allow_self_uid = false;

    dijun_socperf_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.magic = DIJUN_SOCPERF_PROTO_MAGIC;
    pkt.version = DIJUN_SOCPERF_PROTO_VERSION;
    pkt.msg_type = DIJUN_SP_MSG_RES_BATCH;
    pkt.seq = 1U;
    pkt.sent_mono_ms = 50000ULL;
    pkt.item_count = 1U;
    pkt.u.items[0].res_id = DIJUN_SP_RES_BIG_CPU_MIN;
    pkt.u.items[0].value = 2544000LL;
    pkt.u.items[0].ttl_ms = 1000LL;
    size_t wlen = dijun_socperf_pkt_wire_len(&pkt);
    pkt.crc32 = dijun_socperf_pkt_compute_crc32(&pkt, wlen);
    CHECK(dijun_socperf_pkt_validate(&pkt, wlen), "T1: valid packet passes");

    /* Reject unauthorized UIDs (shell 2000, app 20010042) */
    bool ch = false;
    CHECK(!dijun_socperf_rx_ingest_packet(&rx, &pkt, wlen, 2000U, 50000ULL, &ch), "T1: reject shell uid=2000");
    CHECK(!dijun_socperf_rx_ingest_packet(&rx, &pkt, wlen, 20010042U, 50000ULL, &ch), "T1: reject app uid");
    CHECK(rx.rx_rejected_uid == 2U, "T1: rejected_uid count == 2");

    /* Reject stale (>5s old) and future (>5s ahead) timestamps */
    CHECK(!dijun_socperf_rx_ingest_packet(&rx, &pkt, wlen, 1096U, 56000ULL, &ch), "T1: reject stale pkt");
    CHECK(!dijun_socperf_rx_ingest_packet(&rx, &pkt, wlen, 1096U, 44000ULL, &ch), "T1: reject future pkt");
    CHECK(rx.rx_rejected_stale == 2U, "T1: rejected_stale == 2");

    /* Accept ressched uid=1096 and root uid=0 */
    CHECK(dijun_socperf_rx_ingest_packet(&rx, &pkt, wlen, 1096U, 50010ULL, &ch) && ch, "T1: accept uid=1096");
    CHECK(dijun_socperf_rx_ingest_packet(&rx, &pkt, wlen, 0U, 50020ULL, &ch), "T1: accept uid=0");

    /* Corrupted CRC, wrong magic, wrong version, truncated len, bad res_id, bad ttl, non-zero reserved */
    dijun_socperf_pkt_t bad = pkt;
    bad.u.items[0].value ^= 1LL;
    CHECK(!dijun_socperf_pkt_validate(&bad, wlen), "T1: CRC detects 1-bit flip");

    bad = pkt;
    bad.magic = 0xDEADBEEFU;
    bad.crc32 = dijun_socperf_pkt_compute_crc32(&bad, wlen);
    CHECK(!dijun_socperf_pkt_validate(&bad, wlen), "T1: reject bad magic");

    bad = pkt;
    bad.version = 2U;
    bad.crc32 = dijun_socperf_pkt_compute_crc32(&bad, wlen);
    CHECK(!dijun_socperf_pkt_validate(&bad, wlen), "T1: reject bad version");

    CHECK(!dijun_socperf_pkt_validate(&pkt, wlen - 1U), "T1: reject truncated length");
    CHECK(!dijun_socperf_pkt_validate(&pkt, 8U), "T1: reject runt packet");

    bad = pkt;
    bad.u.items[0].ttl_ms = DIJUN_SOCPERF_MAX_TTL_MS + 1LL;
    bad.crc32 = dijun_socperf_pkt_compute_crc32(&bad, wlen);
    CHECK(!dijun_socperf_pkt_validate(&bad, wlen), "T1: reject oversized TTL");

    bad = pkt;
    bad.u.items[0].reserved = 1;
    bad.crc32 = dijun_socperf_pkt_compute_crc32(&bad, wlen);
    CHECK(!dijun_socperf_pkt_validate(&bad, wlen), "T1: reject non-zero reserved");

    /* Bad scenario packet (non-printable / missing NUL) */
    dijun_socperf_pkt_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.magic = DIJUN_SOCPERF_PROTO_MAGIC;
    sp.version = DIJUN_SOCPERF_PROTO_VERSION;
    sp.msg_type = DIJUN_SP_MSG_SCENARIO;
    sp.sent_mono_ms = 50000ULL;
    sp.scene_len = 5U;
    memcpy(sp.u.scene, "ab\x07" "cd", 6U);
    size_t swlen = dijun_socperf_pkt_wire_len(&sp);
    sp.crc32 = dijun_socperf_pkt_compute_crc32(&sp, swlen);
    CHECK(!dijun_socperf_pkt_validate(&sp, swlen), "T1: reject non-printable scenario");

    /* Verify ReportDataToPerfSo never mutates 4th arg (empty SSO std::string) */
    char sock_t1[64];
    snprintf(sock_t1, sizeof(sock_t1), "dijun_sp_ut_t1_%u", (unsigned)getpid());
    dijun_socperf_fwd_test_reset(sock_t1);
    dijun_socperf_rx_t rx_live;
    CHECK(dijun_socperf_rx_open(&rx_live, sock_t1, true) == 0, "T1: open rx socket");

    int32_t ids[36];
    int64_t vals[36], ends[36];
    int64_t rt_now = test_rt_ms();
    for (int i = 0; i < 36; i++) {
        ids[i] = 3000 + i;
        vals[i] = 110;
        ends[i] = rt_now + 1000LL;
    }
    ids[33] = DIJUN_SP_RES_NPU_MIN;
    vals[33] = 538000000LL;
    ids[34] = DIJUN_SP_RES_BIG2_CPU_MIN;
    vals[34] = 2793600LL;
    ids[35] = DIJUN_SP_RES_APPSTART_NOTIFY;
    vals[35] = 1LL;

    dijun_libcxx_vec_i32_t vid = { ids, ids + 36, ids + 36 };
    dijun_libcxx_vec_i64_t vval = { vals, vals + 36, vals + 36 };
    dijun_libcxx_vec_i64_t vend = { ends, ends + 36, ends + 36 };
    uint8_t msg_guard[24];
    memset(msg_guard, 0, sizeof(msg_guard));
    msg_guard[23] = 0xA5U;
    ReportDataToPerfSo(&vid, &vval, &vend, msg_guard);
    CHECK(msg_guard[0] == 0U && msg_guard[1] == 0U && msg_guard[23] == 0xA5U,
          "T1: 4th arg std::string SSO untouched");

    bool drained_ch = false;
    uint32_t dn = dijun_socperf_rx_drain(&rx_live, test_mono_ms(), 16U, &drained_ch);
    CHECK(dn == 1U && drained_ch && rx_live.rx_packets_ok == 1U, "T1: >32 item batch prioritized & received");
    /* Verify high-priority tail items (1026, 1101 & 5899) survived Pass-1 truncation */
    bool found_npu = false, found_big2 = false, found_appstart = false;
    for (size_t i = 0; i < DIJUN_SP_RX_MAX_SLOTS; i++) {
        if (rx_live.votes[i].active && rx_live.votes[i].res_id == DIJUN_SP_RES_NPU_MIN) found_npu = true;
        if (rx_live.votes[i].active && rx_live.votes[i].res_id == DIJUN_SP_RES_BIG2_CPU_MIN) found_big2 = true;
        if (rx_live.votes[i].active && rx_live.votes[i].res_id == DIJUN_SP_RES_APPSTART_NOTIFY) found_appstart = true;
    }
    CHECK(found_npu && found_big2 && found_appstart,
          "T1: Pass-1 preserved high-priority res IDs (1026/1101/5899) when >32 items");

    /* T1b: Persistent duration=0 (endTime == INT64_MAX, positive val) vs release (val <= 0 / -1) */
    int32_t p_ids[3] = {
        DIJUN_SP_RES_UCLAMP_TOP_APP, DIJUN_SP_RES_UCLAMP_SELF_RENDER, DIJUN_SP_RES_UCLAMP_FG
    };
    int64_t p_vals[3] = { 20LL, 20LL, 0LL };
    int64_t p_ends[3] = { INT64_MAX, INT64_MAX, INT64_MAX };
    dijun_libcxx_vec_i32_t pv_id = { p_ids, p_ids + 3, p_ids + 3 };
    dijun_libcxx_vec_i64_t pv_val = { p_vals, p_vals + 3, p_vals + 3 };
    dijun_libcxx_vec_i64_t pv_end = { p_ends, p_ends + 3, p_ends + 3 };
    ReportDataToPerfSo(&pv_id, &pv_val, &pv_end, NULL);
    bool p_ch = false;
    uint32_t p_dn = dijun_socperf_rx_drain(&rx_live, test_mono_ms(), 16U, &p_ch);
    CHECK(p_dn == 1U && p_ch, "T1b: persistent duration=0 (endTime=INT64_MAX, val>0) forwarded & accepted");
    bool p_top_ok = false, p_sr_ok = false, p_fg_active = false;
    for (size_t i = 0; i < DIJUN_SP_RX_MAX_SLOTS; i++) {
        if (!rx_live.votes[i].active) continue;
        if (rx_live.votes[i].res_id == DIJUN_SP_RES_UCLAMP_TOP_APP &&
            rx_live.votes[i].value == 20LL &&
            rx_live.votes[i].ttl_orig_ms == (uint64_t)DIJUN_SOCPERF_PERSIST_TTL_MS) {
            p_top_ok = true;
        }
        if (rx_live.votes[i].res_id == DIJUN_SP_RES_UCLAMP_SELF_RENDER &&
            rx_live.votes[i].value == 20LL &&
            rx_live.votes[i].ttl_orig_ms == (uint64_t)DIJUN_SOCPERF_PERSIST_TTL_MS) {
            p_sr_ok = true;
        }
        if (rx_live.votes[i].res_id == DIJUN_SP_RES_UCLAMP_FG) {
            p_fg_active = true;
        }
    }
    CHECK(p_top_ok && p_sr_ok && !p_fg_active,
          "T1b: persistent boost bounded to PERSIST_TTL_MS (15s) and val==0 treated as release");

    int64_t p_rel_vals[3] = { -1LL, -1LL, -1LL };
    dijun_libcxx_vec_i64_t pv_rel = { p_rel_vals, p_rel_vals + 3, p_rel_vals + 3 };
    ReportDataToPerfSo(&pv_id, &pv_rel, &pv_end, NULL);
    (void)dijun_socperf_rx_drain(&rx_live, test_mono_ms(), 16U, &p_ch);
    bool any_p_left = false;
    for (size_t i = 0; i < DIJUN_SP_RX_MAX_SLOTS; i++) {
        if (rx_live.votes[i].active &&
            (rx_live.votes[i].res_id == DIJUN_SP_RES_UCLAMP_TOP_APP ||
             rx_live.votes[i].res_id == DIJUN_SP_RES_UCLAMP_SELF_RENDER)) {
            any_p_left = true;
        }
    }
    CHECK(!any_p_left, "T1b: explicit -1/INT64_MAX release clears persistent votes");

    /* Null/empty/invalid vector robustness */
    ReportDataToPerfSo(NULL, NULL, NULL, NULL);
    dijun_libcxx_vec_i32_t bad_v = { ids + 5, ids + 1, ids + 5 };
    ReportDataToPerfSo(&bad_v, &vval, &vend, NULL);
    ReportScenarioToPerfSo(NULL);
    dijun_socperf_fwd_stats_t st;
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.dropped_invalid >= 3U, "T1: invalid ABI inputs safely dropped");

    dijun_socperf_rx_close(&rx_live);
    dijun_socperf_fwd_test_reset(sock_t1);
}

/* ---------- T2: 8-Thread Flood Rate-Limit, Dedup & Non-Blocking ---------- */
typedef struct {
    int tid;
    uint64_t max_call_us;
} flood_arg_t;

static void *flood_worker(void *arg)
{
    flood_arg_t *fa = (flood_arg_t *)arg;
    int64_t rt = test_rt_ms();
    for (int i = 0; i < 250; i++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if ((i % 50) == 49) {
            dijun_libcxx_string_t sc;
            make_libcxx_short_str(&sc, (fa->tid & 1) ? "powerStatus:perfMode" : "powerStatus:normalMode");
            ReportScenarioToPerfSo(&sc);
        } else {
            int32_t id = DIJUN_SP_RES_MID_CPU_MIN;
            int64_t val = 1536000LL + (int64_t)((i + fa->tid) % 7) * 1000LL;
            int64_t et = rt + 500LL;
            dijun_libcxx_vec_i32_t vid = { &id, &id + 1, &id + 1 };
            dijun_libcxx_vec_i64_t vval = { &val, &val + 1, &val + 1 };
            dijun_libcxx_vec_i64_t vend = { &et, &et + 1, &et + 1 };
            ReportDataToPerfSo(&vid, &vval, &vend, NULL);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        uint64_t us = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000ULL +
                      (uint64_t)(t1.tv_nsec - t0.tv_nsec) / 1000ULL;
        if (us > fa->max_call_us) {
            fa->max_call_us = us;
        }
    }
    return NULL;
}

static void test_flood_concurrency_and_restart(void)
{
    char sock_t2[64];
    snprintf(sock_t2, sizeof(sock_t2), "dijun_sp_ut_t2_%u", (unsigned)getpid());
    dijun_socperf_fwd_test_reset(sock_t2);

    dijun_socperf_rx_t rx;
    CHECK(dijun_socperf_rx_open(&rx, sock_t2, true) == 0, "T2: open rx");

    /* Duplicate suppression within 15ms */
    int32_t id = DIJUN_SP_RES_LIT_CPU_MIN;
    int64_t val = 1411200LL;
    int64_t et = test_rt_ms() + 1000LL;
    dijun_libcxx_vec_i32_t vid = { &id, &id + 1, &id + 1 };
    dijun_libcxx_vec_i64_t vval = { &val, &val + 1, &val + 1 };
    dijun_libcxx_vec_i64_t vend = { &et, &et + 1, &et + 1 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    dijun_socperf_fwd_stats_t st;
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.sent_ok == 1U && st.dropped_dedup == 2U, "T2: 15ms duplicate suppression");

    /* 8-thread concurrent flood */
    uint64_t t_start = test_mono_ms();
    pthread_t th[8];
    flood_arg_t args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tid = i;
        args[i].max_call_us = 0ULL;
        CHECK(pthread_create(&th[i], NULL, flood_worker, &args[i]) == 0, "T2: pthread_create");
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], NULL);
    }
    uint64_t elapsed_ms = test_mono_ms() - t_start;
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.calls_data + st.calls_scenario >= 2003U, "T2: all 2000 flood calls returned");
    CHECK(st.dropped_ratelimit > 1000U, "T2: token bucket rate-limited flood");
    CHECK(st.sent_ok < 200U, "T2: bounded datagrams emitted during burst");
    CHECK(elapsed_ms < 2000ULL, "T2: zero blocking under 8-thread flood");

    bool ch = false;
    (void)dijun_socperf_rx_drain(&rx, test_mono_ms(), 64U, &ch);
    CHECK(rx.rx_packets_ok > 0U && rx.rx_rejected_malformed == 0U, "T2: received valid packets, 0 malformed");

    /* P2-1: Active thermal hard/force limit (4218/4240) bypasses both 15ms dedup and depleted token bucket */
    dijun_socperf_fwd_test_reset(sock_t2);
    int64_t th_et = test_rt_ms() + 1000LL;
    for (int i = 0; i < 20; i++) {
        int32_t bid = DIJUN_SP_RES_LIT_CPU_MIN;
        int64_t bval = 1228800LL + (int64_t)i * 1000LL;
        dijun_libcxx_vec_i32_t bvid = { &bid, &bid + 1, &bid + 1 };
        dijun_libcxx_vec_i64_t bvval = { &bval, &bval + 1, &bval + 1 };
        dijun_libcxx_vec_i64_t bvend = { &th_et, &th_et + 1, &th_et + 1 };
        ReportDataToPerfSo(&bvid, &bvval, &bvend, NULL);
    }
    dijun_socperf_fwd_test_get_stats(&st);
    uint64_t sent_before_th = st.sent_ok;
    uint64_t dedup_before_th = st.dropped_dedup;
    int32_t th_id = DIJUN_SP_RES_THERM_HARD_LIMIT;
    int64_t th_val = 1LL;
    dijun_libcxx_vec_i32_t tvid = { &th_id, &th_id + 1, &th_id + 1 };
    dijun_libcxx_vec_i64_t tvval = { &th_val, &th_val + 1, &th_val + 1 };
    dijun_libcxx_vec_i64_t tvend = { &th_et, &th_et + 1, &th_et + 1 };
    ReportDataToPerfSo(&tvid, &tvval, &tvend, NULL);
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.sent_ok == sent_before_th + 1U && st.dropped_dedup == dedup_before_th,
          "T2: P2-1 thermal_hard_limit bypasses depleted token bucket via emergency lane");
    /* Verify identical 4218/4240 within 15ms skips dedup when tokens available */
    dijun_socperf_fwd_test_reset(sock_t2);
    int32_t tf_id = DIJUN_SP_RES_THERM_FORCE_LIMIT;
    dijun_libcxx_vec_i32_t fvid = { &tf_id, &tf_id + 1, &tf_id + 1 };
    ReportDataToPerfSo(&fvid, &tvval, &tvend, NULL);
    ReportDataToPerfSo(&fvid, &tvval, &tvend, NULL);
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.sent_ok == 2U && st.dropped_dedup == 0U,
          "T2: P2-1 thermal_force_limit skips 15ms duplicate suppression");
    (void)dijun_socperf_rx_drain(&rx, test_mono_ms(), 64U, &ch);

    /* Disconnect & restart self-recovery */
    dijun_socperf_rx_close(&rx);
    dijun_socperf_fwd_test_reset(sock_t2);

    /* Send while daemon offline -> silent backoff, zero crash */
    for (int i = 0; i < 5; i++) {
        val = 1228800LL + (int64_t)i * 10000LL;
        ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    }
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.send_offline == 1U && st.dropped_backoff == 4U && st.sent_ok == 0U,
          "T2: offline exponential backoff triggered silently");

    /* Daemon comes back online; wait past 50ms initial backoff and retry the EXACT SAME
     * failing payload (verifies send failure did NOT poison 15ms duplicate suppression). */
    CHECK(dijun_socperf_rx_open(&rx, sock_t2, true) == 0, "T2: reopen rx (restart)");
    struct timespec slp = { 0, 70 * 1000000L };
    nanosleep(&slp, NULL);
    val = 1228800LL;
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    dijun_socperf_fwd_test_get_stats(&st);
    CHECK(st.sent_ok == 1U && st.dropped_dedup == 0U,
          "T2: seamless self-recovery after daemon restart without dedup poisoning");
    uint32_t got = dijun_socperf_rx_drain(&rx, test_mono_ms(), 16U, &ch);
    CHECK(got == 1U && rx.rx_packets_ok == 1U, "T2: reopened daemon received post-restart packet");

    dijun_socperf_rx_close(&rx);
    dijun_socperf_fwd_test_reset(sock_t2);
}

/* ---------- T3: End-to-End perf_daemon Arbitration State Machine ---------- */
static void test_perf_daemon_arbitration(const char *root)
{
    make_synthetic_sysroot(root);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK(ctx != NULL, "T3: alloc ctx");
    CHECK(dijun_perf_daemon_init(ctx, root) == 0, "T3: perf_daemon_init");
    CHECK(ctx->socperf_rx.fd >= 0, "T3: socperf_rx socket bound");

    /* Point forward plugin to this isolated test daemon socket */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);

    uint64_t t = test_mono_ms();
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "T3: initial IDLE");
    CHECK(ctx->clusters[2].last_written_min_khz == 691200ULL, "T3: baseline P4 min");
    CHECK(ctx->clusters[3].last_written_min_khz == 1891200ULL, "T3: baseline P8 min");
    CHECK(ctx->last_top_uclamp_min == 5, "T3: baseline top-app uclamp.min == 5");

    /* 3a: APP_START via real ReportDataToPerfSo -> socket -> perf_daemon */
    int64_t rt = test_rt_ms();
    int32_t start_ids[6] = {
        DIJUN_SP_RES_LIT_CPU_MIN, DIJUN_SP_RES_MID_CPU_MIN, DIJUN_SP_RES_BIG_CPU_MIN,
        DIJUN_SP_RES_BIG2_CPU_MIN, DIJUN_SP_RES_DDR_MIN, DIJUN_SP_RES_APPSTART_NOTIFY
    };
    int64_t start_vals[6] = { 1603200LL, 1891200LL, 2678400LL, 2793600LL, 2750000000LL, 1LL };
    int64_t start_ends[6] = { rt + 1000LL, rt + 1000LL, rt + 1000LL, rt + 1000LL, rt + 1000LL, rt + 1000LL };
    dijun_libcxx_vec_i32_t vid = { start_ids, start_ids + 6, start_ids + 6 };
    dijun_libcxx_vec_i64_t vval = { start_vals, start_vals + 6, start_vals + 6 };
    dijun_libcxx_vec_i64_t vend = { start_ends, start_ends + 6, start_ends + 6 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);

    t = test_mono_ms();
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION, "T3a: APP_START enters INTERACTION");
    CHECK(ctx->socperf_target_valid && ctx->socperf_target.scene == DIJUN_SP_SCENE_APP_START,
          "T3a: scene classified as APP_START");
    CHECK(ctx->clusters[2].last_written_min_khz >= 2544000ULL, "T3a: P4 lifted for APP_START");
    CHECK(ctx->clusters[3].last_written_min_khz >= 2793600ULL, "T3a: P8 X925 lifted for APP_START");
    CHECK(ctx->last_top_uclamp_min >= 55, "T3a: top-app uclamp.min lifted >= 55");

    /* 3b: Timeout automatic fallback to power-saving IDLE baseline */
    CHECK(dijun_perf_daemon_step(ctx, t + 1200ULL, false) == PERF_STATE_IDLE,
          "T3b: APP_START expired -> smooth fallback to IDLE");
    CHECK(!ctx->socperf_target.active && ctx->socperf_target.scene == DIJUN_SP_SCENE_NONE,
          "T3b: scene reset to NONE");
    CHECK(ctx->clusters[2].last_written_min_khz == 691200ULL &&
          ctx->clusters[3].last_written_min_khz == 1891200ULL &&
          ctx->last_top_uclamp_min == 5, "T3b: CPU & uclamp restored to baseline");

    /* 3c: Off-screen inertial FLING (no touch input!) + explicit release reset */
    rt = test_rt_ms();
    int32_t fling_ids[3] = { DIJUN_SP_RES_UCLAMP_TOP_APP, DIJUN_SP_RES_UCLAMP_FG, DIJUN_SP_RES_UCLAMP_BOOST };
    int64_t fling_vals[3] = { 40LL, 20LL, 40LL };
    int64_t fling_ends[3] = { rt + 4000LL, rt + 4000LL, rt + 4000LL };
    vid = (dijun_libcxx_vec_i32_t){ fling_ids, fling_ids + 3, fling_ids + 3 };
    vval = (dijun_libcxx_vec_i64_t){ fling_vals, fling_vals + 3, fling_vals + 3 };
    vend = (dijun_libcxx_vec_i64_t){ fling_ends, fling_ends + 3, fling_ends + 3 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);

    t = test_mono_ms();
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION, "T3c: inertial FLING keeps INTERACTION");
    CHECK(ctx->socperf_target.scene == DIJUN_SP_SCENE_FLING, "T3c: scene classified as FLING");
    CHECK(ctx->clusters[2].last_written_min_khz >= 1900800ULL, "T3c: P4 >= 1900.8 MHz for smooth FLING");
    CHECK(ctx->last_top_uclamp_min >= 40 && ctx->last_fg_uclamp_min >= 20, "T3c: FLING uclamp applied");

    /* Release packet (-1 / INT64_MAX) immediately drops back to IDLE */
    int64_t rel_vals[3] = { -1LL, -1LL, -1LL };
    int64_t rel_ends[3] = { INT64_MAX, INT64_MAX, INT64_MAX };
    vval = (dijun_libcxx_vec_i64_t){ rel_vals, rel_vals + 3, rel_vals + 3 };
    vend = (dijun_libcxx_vec_i64_t){ rel_ends, rel_ends + 3, rel_ends + 3 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t = test_mono_ms();
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "T3c: release packet immediately exits FLING");

    /* 3d: CAMERA scenario */
    rt = test_rt_ms();
    int32_t cam_ids[3] = { DIJUN_SP_RES_BIG2_CPU_MIN, DIJUN_SP_RES_DDR_MIN, DIJUN_SP_RES_IPA_POWER };
    int64_t cam_vals[3] = { 2592000LL, 3608000000LL, 10000LL };
    int64_t cam_ends[3] = { rt + 6000LL, rt + 6000LL, rt + 6000LL };
    vid = (dijun_libcxx_vec_i32_t){ cam_ids, cam_ids + 3, cam_ids + 3 };
    vval = (dijun_libcxx_vec_i64_t){ cam_vals, cam_vals + 3, cam_vals + 3 };
    vend = (dijun_libcxx_vec_i64_t){ cam_ends, cam_ends + 3, cam_ends + 3 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t = test_mono_ms();
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION, "T3d: CAMERA active");
    CHECK(ctx->socperf_target.scene == DIJUN_SP_SCENE_CAMERA, "T3d: scene classified as CAMERA");
    CHECK(ctx->clusters[3].last_written_min_khz >= 2592000ULL, "T3d: P8 lifted for CAMERA");

    /* 3e: GAME scenario via ReportScenarioToPerfSo("powerStatus:perfMode") + thermd hard ceiling */
    dijun_libcxx_string_t sc_perf, sc_norm;
    make_libcxx_short_str(&sc_perf, "powerStatus:perfMode");
    ReportScenarioToPerfSo(&sc_perf);

    /* Inject strict thermd ceiling BELOW game target to prove hard thermal clamping! */
    char ceil_p[PATH_MAX];
    snprintf(ceil_p, sizeof(ceil_p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    write_file_str(ceil_p,
                   "proto_version=1\n"
                   "thermd_alive=1\n"
                   "thermd_pid=4242\n"
                   "seq=10\n"
                   "overall_level=2\n"
                   "policy0_ceiling_khz=1411200\n"
                   "policy2_ceiling_khz=1536000\n"
                   "policy4_ceiling_khz=1900800\n"
                   "policy8_ceiling_khz=2198400\n"
                   "gpu_ceiling_hz=441600000\n"
                   "ddr_ceiling_hz=2133000000\n");

    t = test_mono_ms() + 500ULL; /* > CONF_BOOST_RECHECK_MS */
    ctx->socperf_rx.ignore_clock_skew_for_test = true;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION, "T3e: GAME active under thermd");
    CHECK(ctx->socperf_target.scene == DIJUN_SP_SCENE_GAME, "T3e: scene classified as GAME");
    CHECK(ctx->thermd_online, "T3e: thermd_online == true");
    /* Hard ceiling invariant: min_freq <= max_freq <= thermd_ceiling */
    char p4_min[PATH_MAX], p4_max[PATH_MAX], p8_min[PATH_MAX], p8_max[PATH_MAX], g_min[PATH_MAX], g_max[PATH_MAX];
    snprintf(p4_min, sizeof(p4_min), "%s/sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq", root);
    snprintf(p4_max, sizeof(p4_max), "%s/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq", root);
    snprintf(p8_min, sizeof(p8_min), "%s/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", root);
    snprintf(p8_max, sizeof(p8_max), "%s/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", root);
    snprintf(g_min, sizeof(g_min), "%s/sys/class/devfreq/gpufreq/min_freq", root);
    snprintf(g_max, sizeof(g_max), "%s/sys/class/devfreq/gpufreq/max_freq", root);
    CHECK(read_file_u64(p4_max) <= 1900800ULL && read_file_u64(p4_min) <= 1900800ULL,
          "T3e: P4 strictly clamped <= thermd ceiling 1900.8 MHz");
    CHECK(read_file_u64(p8_max) <= 2198400ULL && read_file_u64(p8_min) <= 2198400ULL,
          "T3e: P8 strictly clamped <= thermd ceiling 2198.4 MHz");
    CHECK(read_file_u64(g_max) <= 441600000ULL && read_file_u64(g_min) <= 441600000ULL,
          "T3e: GPU strictly clamped <= thermd ceiling 441.6 MHz");

    /* 3f: Thermal WARN & CRIT clamping inside socperf_hint_rx */
    char tz0[PATH_MAX], tz1[PATH_MAX];
    snprintf(tz0, sizeof(tz0), "%s/sys/class/thermal/thermal_zone0/temp", root);
    snprintf(tz1, sizeof(tz1), "%s/sys/class/thermal/thermal_zone1/temp", root);
    write_file_str(tz0, "46000\n"); /* skin 46C -> THERM_WARN */
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->therm >= THERM_WARN && ctx->socperf_target.therm_clamped,
          "T3f: skin 46C activates WARN attenuation");
    CHECK(ctx->socperf_target.cpu_min_khz[3] == 0ULL && ctx->socperf_target.top_uclamp_min <= 30,
          "T3f: WARN disables X925 lift and caps uclamp <= 30");

    write_file_str(tz1, "97000\n"); /* SoC 97C -> THERM_EMERG -> THERMAL_GUARD */
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD,
          "T3f: SoC 97C enters THERMAL_GUARD");
    CHECK(!ctx->socperf_target.active && ctx->last_top_uclamp_min == 0,
          "T3f: THERMAL_GUARD zeroes all SocPerf lifts");

    /* Cool back down & exit scenario */
    write_file_str(tz0, "32000\n");
    write_file_str(tz1, "40000\n");
    unlink(ceil_p);
    make_libcxx_short_str(&sc_norm, "powerStatus:normalMode");
    ReportScenarioToPerfSo(&sc_norm);
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(!ctx->socperf_rx.scenario_perf_mode, "T3f: normalMode clears perfMode latch");

    /* 3g: PowerSave mode clamp */
    char pm_p[PATH_MAX];
    snprintf(pm_p, sizeof(pm_p), "%s/data/vendor/dijun/perf_mode.conf", root);
    write_file_str(pm_p, "powersave\n");
    make_libcxx_short_str(&sc_perf, "powerStatus:perfMode");
    ReportScenarioToPerfSo(&sc_perf);
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->perf_mode == PERF_MODE_POWERSAVE, "T3g: PowerSave mode active");
    CHECK(ctx->socperf_target.scene == DIJUN_SP_SCENE_FLING &&
          ctx->socperf_target.cpu_min_khz[3] == 0ULL &&
          ctx->socperf_target.top_uclamp_min <= 20,
          "T3g: PowerSave downgrades GAME & caps uclamp <= 20");

    /* 3h: Screen-off STANDBY immediately clears hints & keeps s2idle -1 timeout */
    char bl_p[PATH_MAX], dpms_p[PATH_MAX], en_p[PATH_MAX];
    snprintf(bl_p, sizeof(bl_p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);
    snprintf(dpms_p, sizeof(dpms_p), "%s/sys/class/drm/card0-DSI-1/dpms", root);
    snprintf(en_p, sizeof(en_p), "%s/sys/class/drm/card0-DSI-1/enabled", root);
    write_file_str(bl_p, "0\n");
    write_file_str(dpms_p, "Off\n");
    write_file_str(en_p, "disabled\n");
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY, "T3h: screen-off enters STANDBY");
    CHECK(!ctx->socperf_target.active && ctx->socperf_rx.last_scene == DIJUN_SP_SCENE_NONE,
          "T3h: screen-off cleared active SocPerf hints");
    CHECK(dijun_perf_daemon_compute_poll_timeout_ms(ctx, PERF_STATE_STANDBY) == -1,
          "T3h: screen-off preserves s2idle infinite (-1) timeout");

    /* Verify status file contains new socperf telemetry fields */
    char st_txt[6144];
    CHECK(read_file_str(ctx->status_path, st_txt, sizeof(st_txt)) &&
          strstr(st_txt, "socperf_rx_rev=r8r10-3a-socperf-20261218") != NULL &&
          strstr(st_txt, "socperf_packets_ok=") != NULL &&
          strstr(st_txt, "socperf_therm_clamps=") != NULL,
          "T3h: perf_daemon.status exports socperf telemetry");

    /* 3i: Screen-off queued stale packet MUST be flushed BEFORE drain on screen-on resume */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t stale_ids[2] = { DIJUN_SP_RES_BIG2_CPU_MIN, DIJUN_SP_RES_APPSTART_NOTIFY };
    int64_t stale_vals[2] = { 2793600LL, 1LL };
    int64_t stale_ends[2] = { rt + 1500LL, rt + 1500LL };
    vid = (dijun_libcxx_vec_i32_t){ stale_ids, stale_ids + 2, stale_ids + 2 };
    vval = (dijun_libcxx_vec_i64_t){ stale_vals, stale_vals + 2, stale_vals + 2 };
    vend = (dijun_libcxx_vec_i64_t){ stale_ends, stale_ends + 2, stale_ends + 2 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);

    /* Restore screen ON + balance mode; first step() MUST flush stale packet & stay IDLE */
    write_file_str(pm_p, "balance\n");
    write_file_str(bl_p, "2000\n");
    write_file_str(dpms_p, "On\n");
    write_file_str(en_p, "enabled\n");
    uint64_t fl_before = ctx->socperf_rx.rx_flushed_screen_off;
    uint64_t ok_before = ctx->socperf_rx.rx_packets_ok;
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE,
          "T3i: screen-on resume flushes stale screen-off packet & stays IDLE");
    CHECK(ctx->socperf_rx.rx_flushed_screen_off == fl_before + 1U &&
          ctx->socperf_rx.rx_packets_ok == ok_before &&
          !ctx->socperf_target.active,
          "T3i: stale screen-off packet flushed before drain (zero false lift)");

    /* Fresh packet sent AFTER screen-on resume MUST be processed normally */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_APP_START,
          "T3i: post-wake fresh packet accepted cleanly");
    /* Let APP_START expire */
    t += 2000ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "T3i: returned to IDLE");

    /* 3j: Real HMOS 7.0.0.130 SP10 socperf_boost_config_ext.xml semantic classification matrix */
    /* 3j-1: cmd=10008 list_fling (has big=2380800 & big2=2592000 & 5000ms) -> MUST be FLING, NOT CAMERA */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t lf_ids[7] = {
        DIJUN_SP_RES_UCLAMP_TOP_APP, DIJUN_SP_RES_UCLAMP_FG, DIJUN_SP_RES_UCLAMP_BOOST,
        DIJUN_SP_RES_IPA_POWER, DIJUN_SP_RES_BIG_CPU_MIN, DIJUN_SP_RES_BIG2_CPU_MIN,
        DIJUN_SP_RES_UCLAMP_GFX_HIGH
    };
    int64_t lf_vals[7] = { 40LL, 20LL, 40LL, 10000LL, 2380800LL, 2592000LL, 40LL };
    int64_t lf_ends[7] = { rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL };
    vid = (dijun_libcxx_vec_i32_t){ lf_ids, lf_ids + 7, lf_ids + 7 };
    vval = (dijun_libcxx_vec_i64_t){ lf_vals, lf_vals + 7, lf_vals + 7 };
    vend = (dijun_libcxx_vec_i64_t){ lf_ends, lf_ends + 7, lf_ends + 7 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_FLING &&
          ctx->socperf_target.cpu_min_khz[3] == 1891200ULL,
          "T3j: real cmd=10008 list_fling classified as FLING (not CAMERA)");

    /* Keepalive renewal of identical FLING must cause ZERO extra sysfs writes */
    uint64_t writes_before_renew = ctx->sysfs_writes;
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->sysfs_writes == writes_before_renew,
          "T3j: identical keepalive renewal causes zero redundant sysfs writes");
    t += 5500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "T3j: list_fling expired");

    /* 3j-2: cmd=1004 list_fling_cust using 4021..4027 *_cust resources -> FLING */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t lfc_ids[4] = {
        DIJUN_SP_RES_UCLAMP_TOP_APP_CUST, DIJUN_SP_RES_UCLAMP_FG_CUST,
        DIJUN_SP_RES_UCLAMP_BOOST_CUST, DIJUN_SP_RES_UCLAMP_GFX_HIGH_CUST
    };
    int64_t lfc_vals[4] = { 40LL, 20LL, 40LL, 40LL };
    int64_t lfc_ends[4] = { rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL };
    vid = (dijun_libcxx_vec_i32_t){ lfc_ids, lfc_ids + 4, lfc_ids + 4 };
    vval = (dijun_libcxx_vec_i64_t){ lfc_vals, lfc_vals + 4, lfc_vals + 4 };
    vend = (dijun_libcxx_vec_i64_t){ lfc_ends, lfc_ends + 4, lfc_ends + 4 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_FLING,
          "T3j: cmd=1004 *_cust list_fling classified as FLING");
    t += 5500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* 3j-3: cmd=1002 app_start_cust (has global_boost=110) -> APP_START, NOT GAME */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t asc_ids[6] = {
        DIJUN_SP_RES_MID_CPU_MIN, DIJUN_SP_RES_BIG_CPU_MIN, DIJUN_SP_RES_GPU_MIN,
        DIJUN_SP_RES_DDR_MIN, DIJUN_SP_RES_UCLAMP_TOP_APP_CUST, DIJUN_SP_RES_GLOBAL_BOOST
    };
    int64_t asc_vals[6] = { 1891200LL, 2236800LL, 441600000LL, 1672000000LL, 40LL, 110LL };
    int64_t asc_ends[6] = { rt + 1000LL, rt + 1000LL, rt + 1500LL, rt + 1500LL, rt + 1500LL, rt + 1500LL };
    vid = (dijun_libcxx_vec_i32_t){ asc_ids, asc_ids + 6, asc_ids + 6 };
    vval = (dijun_libcxx_vec_i64_t){ asc_vals, asc_vals + 6, asc_vals + 6 };
    vend = (dijun_libcxx_vec_i64_t){ asc_ends, asc_ends + 6, asc_ends + 6 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_APP_START,
          "T3j: real cmd=1002 app_start_cust (global_boost=110) classified as APP_START (not GAME)");
    t += 2000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* 3j-4: cmd=10034 status_bar (has global_boost=110 + uclamp=40, no CPU min) -> FLING, NOT GAME */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t sb_ids[5] = {
        DIJUN_SP_RES_UCLAMP_TOP_APP, DIJUN_SP_RES_UCLAMP_FG, DIJUN_SP_RES_UCLAMP_BOOST,
        DIJUN_SP_RES_GLOBAL_BOOST, DIJUN_SP_RES_IPA_POWER
    };
    int64_t sb_vals[5] = { 40LL, 40LL, 40LL, 110LL, 10000LL };
    int64_t sb_ends[5] = { rt + 1000LL, rt + 1000LL, rt + 1000LL, rt + 1000LL, rt + 1000LL };
    vid = (dijun_libcxx_vec_i32_t){ sb_ids, sb_ids + 5, sb_ids + 5 };
    vval = (dijun_libcxx_vec_i64_t){ sb_vals, sb_vals + 5, sb_vals + 5 };
    vend = (dijun_libcxx_vec_i64_t){ sb_ends, sb_ends + 5, sb_ends + 5 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_FLING,
          "T3j: real cmd=10034 status_bar classified as FLING (not GAME)");
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* 3j-5: cmd=10111 camera_slowmotion_boost -> CAMERA */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t cs_ids[6] = {
        DIJUN_SP_RES_MID_CPU_MIN, DIJUN_SP_RES_BIG_CPU_MIN, DIJUN_SP_RES_BIG2_CPU_MIN,
        DIJUN_SP_RES_GPU_MIN, DIJUN_SP_RES_DDR_MIN, DIJUN_SP_RES_IPA_POWER
    };
    int64_t cs_vals[6] = { 1891200LL, 2236800LL, 2400000LL, 556800000LL, 2133000000LL, 10000LL };
    int64_t cs_ends[6] = { rt + 10000LL, rt + 10000LL, rt + 10000LL, rt + 10000LL, rt + 10000LL, rt + 10000LL };
    vid = (dijun_libcxx_vec_i32_t){ cs_ids, cs_ids + 6, cs_ids + 6 };
    vval = (dijun_libcxx_vec_i64_t){ cs_vals, cs_vals + 6, cs_vals + 6 };
    vend = (dijun_libcxx_vec_i64_t){ cs_ends, cs_ends + 6, cs_ends + 6 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_CAMERA,
          "T3j: real cmd=10111 camera_slowmotion_boost classified as CAMERA");
    t += 10500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* 3j-6: cmd=10226 scene_game_cold_start & cmd=10244 game_mid_boost -> GAME */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t gc_ids[2] = { DIJUN_SP_RES_UCLAMP_TOP_APP, DIJUN_SP_RES_GLOBAL_BOOST };
    int64_t gc_vals[2] = { 30LL, 110LL };
    int64_t gc_ends[2] = { rt + 60000LL, rt + 60000LL };
    vid = (dijun_libcxx_vec_i32_t){ gc_ids, gc_ids + 2, gc_ids + 2 };
    vval = (dijun_libcxx_vec_i64_t){ gc_vals, gc_vals + 2, gc_vals + 2 };
    vend = (dijun_libcxx_vec_i64_t){ gc_ends, gc_ends + 2, gc_ends + 2 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_GAME,
          "T3j: real cmd=10226 scene_game_cold_start classified as GAME");
    t += 61000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* 3j-7: cmd=10010 touch_down_up (20ms) & cmd=10232 perf_hint_common (60s uclamp=20) -> TOUCH_RENDER */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t td_ids[4] = {
        DIJUN_SP_RES_UCLAMP_TOP_APP, DIJUN_SP_RES_BIG_CPU_MIN,
        DIJUN_SP_RES_BIG2_CPU_MIN, DIJUN_SP_RES_UCLAMP_GFX_HIGH
    };
    int64_t td_vals[4] = { 50LL, 2380800LL, 2592000LL, 40LL };
    int64_t td_ends[4] = { rt + 20LL, rt + 20LL, rt + 20LL, rt + 20LL };
    vid = (dijun_libcxx_vec_i32_t){ td_ids, td_ids + 4, td_ids + 4 };
    vval = (dijun_libcxx_vec_i64_t){ td_vals, td_vals + 4, td_vals + 4 };
    vend = (dijun_libcxx_vec_i64_t){ td_ends, td_ends + 4, td_ends + 4 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 10ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_TOUCH_RENDER,
          "T3j: real cmd=10010 touch_down_up classified as TOUCH_RENDER (not APP_START)");
    t += 200ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t ph_id = DIJUN_SP_RES_UCLAMP_TOP_APP;
    int64_t ph_val = 20LL;
    int64_t ph_end = rt + 60000LL;
    vid = (dijun_libcxx_vec_i32_t){ &ph_id, &ph_id + 1, &ph_id + 1 };
    vval = (dijun_libcxx_vec_i64_t){ &ph_val, &ph_val + 1, &ph_val + 1 };
    vend = (dijun_libcxx_vec_i64_t){ &ph_end, &ph_end + 1, &ph_end + 1 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_TOUCH_RENDER &&
          ctx->socperf_target.cpu_min_khz[1] == 0ULL &&
          ctx->socperf_target.cpu_min_khz[2] == 0ULL &&
          ctx->socperf_target.cpu_min_khz[3] == 0ULL &&
          ctx->socperf_target.top_uclamp_min == 20 &&
          ctx->socperf_target.fg_uclamp_min == 0,
          "T3j: cmd=10232 perf_hint_common applies light top=20 without locking P2/P4/P8 or lifting fg");
    t += 61000ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "T3j: perf_hint_common expired");

    /* P2-4: light_long_uclamp_only lifts fg_uclamp_min ONLY when req_fg_uc > 0 */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t fg_id = DIJUN_SP_RES_UCLAMP_FG;
    int64_t fg_val = 12LL;
    int64_t fg_end = rt + 60000LL;
    vid = (dijun_libcxx_vec_i32_t){ &fg_id, &fg_id + 1, &fg_id + 1 };
    vval = (dijun_libcxx_vec_i64_t){ &fg_val, &fg_val + 1, &fg_val + 1 };
    vend = (dijun_libcxx_vec_i64_t){ &fg_end, &fg_end + 1, &fg_end + 1 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_TOUCH_RENDER &&
          ctx->socperf_target.top_uclamp_min == 0 &&
          ctx->socperf_target.fg_uclamp_min == 12,
          "T3j: P2-4 light_long_uclamp_only lifts fg_uclamp_min when req_fg_uc > 0");
    t += 61000ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "T3j: light fg uclamp expired");

    /* 3j-8: Non-boost max_freq limits (cmd=4001), weak-interaction idle (cmd=9101), & hard thermal limit (4218) */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    rt = test_rt_ms();
    int32_t nb_ids[7] = {
        DIJUN_SP_RES_LIT_CPU_MAX, DIJUN_SP_RES_MID_CPU_MAX, DIJUN_SP_RES_BIG_CPU_MAX,
        DIJUN_SP_RES_BIG2_CPU_MAX, DIJUN_SP_RES_GPU_MAX, DIJUN_SP_RES_THERM_SOFT_LIMIT, 4320
    };
    int64_t nb_vals[7] = { 1795200LL, 1891200LL, 2083200LL, 2400000LL, 672000000LL, 105LL, 110LL };
    int64_t nb_ends[7] = { rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL, rt + 5000LL };
    vid = (dijun_libcxx_vec_i32_t){ nb_ids, nb_ids + 7, nb_ids + 7 };
    vval = (dijun_libcxx_vec_i64_t){ nb_vals, nb_vals + 7, nb_vals + 7 };
    vend = (dijun_libcxx_vec_i64_t){ nb_ends, nb_ends + 7, nb_ends + 7 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE &&
          !ctx->socperf_target.active && ctx->socperf_target.scene == DIJUN_SP_SCENE_NONE,
          "T3j: thermal max_freq & weak-interaction cmd=9101 stay IDLE (zero false boost)");

    /* Hard thermal limit (4218) overrides concurrent boost and drops to IDLE */
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    int32_t hl_ids[2] = { DIJUN_SP_RES_BIG2_CPU_MIN, DIJUN_SP_RES_THERM_HARD_LIMIT };
    int64_t hl_vals[2] = { 2793600LL, 1LL };
    int64_t hl_ends[2] = { rt + 2000LL, rt + 2000LL };
    vid = (dijun_libcxx_vec_i32_t){ hl_ids, hl_ids + 2, hl_ids + 2 };
    vval = (dijun_libcxx_vec_i64_t){ hl_vals, hl_vals + 2, hl_vals + 2 };
    vend = (dijun_libcxx_vec_i64_t){ hl_ends, hl_ends + 2, hl_ends + 2 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE &&
          !ctx->socperf_target.active && ctx->socperf_target.therm_clamped,
          "T3j: 4218 thermal_hard_limit zeroes concurrent boost");
    t += 2500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* 3j-9: Scenario precedence: perfMode -> camera:open -> camera:exit -> power:powerMode */
    dijun_libcxx_string_t sc_cam_open, sc_cam_exit, sc_pwrmode;
    make_libcxx_short_str(&sc_perf, "powerStatus:perfMode");
    make_libcxx_short_str(&sc_cam_open, "camera:open");
    make_libcxx_short_str(&sc_cam_exit, "camera:exit");
    make_libcxx_short_str(&sc_pwrmode, "power:powerMode");
    dijun_socperf_fwd_test_reset(ctx->socperf_sock_name);
    ReportScenarioToPerfSo(&sc_perf);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_GAME,
          "T3j: perfMode activates GAME");
    ReportScenarioToPerfSo(&sc_cam_open);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_CAMERA,
          "T3j: camera:open takes precedence over perfMode");
    ReportScenarioToPerfSo(&sc_cam_exit);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_INTERACTION &&
          ctx->socperf_target.scene == DIJUN_SP_SCENE_GAME,
          "T3j: camera:exit restores underlying perfMode");
    ReportScenarioToPerfSo(&sc_pwrmode);
    t += 50ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE &&
          !ctx->socperf_rx.scenario_perf_mode && !ctx->socperf_target.active,
          "T3j: power:powerMode clears perfMode latch");

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    dijun_socperf_fwd_test_reset("dijun_sp_ut_cleanup");
}

/* ---------- T4: Live Subprocess Epoll Wakeup & Screen-Off Zero-Wakeup ---------- */
static uint64_t parse_u64_field(const char *txt, const char *key)
{
    const char *p = strstr(txt, key);
    if (!p) return 0ULL;
    return strtoull(p + strlen(key), NULL, 10);
}

static void test_live_epoll_subprocess(const char *daemon_bin, const char *root)
{
    make_synthetic_sysroot(root);
    char sock_t4[64];
    snprintf(sock_t4, sizeof(sock_t4), "dijun_sp_ut_ep_%u", (unsigned)getpid());
    char st_p[PATH_MAX], log_p[PATH_MAX], met_p[PATH_MAX];
    snprintf(st_p, sizeof(st_p), "%s/perf_daemon.status", root);
    snprintf(log_p, sizeof(log_p), "%s/perf_daemon.log", root);
    snprintf(met_p, sizeof(met_p), "%s/perf_daemon.metrics", root);

    pid_t pid = fork();
    CHECK(pid >= 0, "T4: fork perf_daemon");
    if (pid == 0) {
        execl(daemon_bin, daemon_bin,
              "--sys-root", root,
              "--log", log_p,
              "--status", st_p,
              "--metrics-out", met_p,
              "--socperf-sock", sock_t4,
              "--standby-ms", "5000",
              "--poll-ms", "200",
              "--no-wifi-ps",
              (char *)NULL);
        _exit(127);
    }

    /* Wait until daemon creates status file & binds abstract socket */
    char st_txt[6144];
    bool ready = false;
    for (int i = 0; i < 60; i++) {
        struct timespec slp = { 0, 25 * 1000000L };
        nanosleep(&slp, NULL);
        if (read_file_str(st_p, st_txt, sizeof(st_txt)) && strstr(st_txt, "state=IDLE") != NULL) {
            ready = true;
            break;
        }
    }
    CHECK(ready, "T4: live perf_daemon reached IDLE");

    /* Screen ON: send APP_START datagram -> epoll wakes daemon immediately */
    dijun_socperf_fwd_test_reset(sock_t4);
    int64_t rt = test_rt_ms();
    int32_t ids[2] = { DIJUN_SP_RES_BIG2_CPU_MIN, DIJUN_SP_RES_APPSTART_NOTIFY };
    int64_t vals[2] = { 2793600LL, 1LL };
    int64_t ends[2] = { rt + 1500LL, rt + 1500LL };
    dijun_libcxx_vec_i32_t vid = { ids, ids + 2, ids + 2 };
    dijun_libcxx_vec_i64_t vval = { vals, vals + 2, vals + 2 };
    dijun_libcxx_vec_i64_t vend = { ends, ends + 2, ends + 2 };
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);

    bool woke_app_start = false;
    for (int i = 0; i < 40; i++) {
        struct timespec slp = { 0, 25 * 1000000L };
        nanosleep(&slp, NULL);
        if (read_file_str(st_p, st_txt, sizeof(st_txt)) &&
            strstr(st_txt, "socperf_scene=APP_START") != NULL &&
            parse_u64_field(st_txt, "socperf_epoll_wakeups=") >= 1ULL) {
            woke_app_start = true;
            break;
        }
    }
    CHECK(woke_app_start, "T4: screen-on epoll woke on APP_START datagram");

    /* Transition to screen-off STANDBY and trigger inotify so daemon observes screen-off quickly */
    char bl_p[PATH_MAX], dpms_p[PATH_MAX], en_p[PATH_MAX], pm_p[PATH_MAX];
    snprintf(bl_p, sizeof(bl_p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);
    snprintf(dpms_p, sizeof(dpms_p), "%s/sys/class/drm/card0-DSI-1/dpms", root);
    snprintf(en_p, sizeof(en_p), "%s/sys/class/drm/card0-DSI-1/enabled", root);
    snprintf(pm_p, sizeof(pm_p), "%s/data/vendor/dijun/perf_mode.conf", root);
    write_file_str(bl_p, "0\n");
    write_file_str(dpms_p, "Off\n");
    write_file_str(en_p, "disabled\n");
    write_file_str(pm_p, "balance\n");

    bool in_standby = false;
    for (int i = 0; i < 60; i++) {
        struct timespec slp = { 0, 40 * 1000000L };
        nanosleep(&slp, NULL);
        if (read_file_str(st_p, st_txt, sizeof(st_txt)) && strstr(st_txt, "state=STANDBY") != NULL) {
            in_standby = true;
            break;
        }
    }
    CHECK(in_standby, "T4: live perf_daemon entered screen-off STANDBY");

    uint64_t wakes_before = parse_u64_field(st_txt, "socperf_epoll_wakeups=");
    uint64_t pkts_before = parse_u64_field(st_txt, "socperf_packets_ok=");

    /* Blast 10 distinct datagrams during screen-off STANDBY -> ZERO epoll wakeups! */
    for (int i = 0; i < 10; i++) {
        vals[0] = 2400000LL + (int64_t)i * 10000LL;
        ReportDataToPerfSo(&vid, &vval, &vend, NULL);
        struct timespec slp = { 0, 20 * 1000000L };
        nanosleep(&slp, NULL);
    }
    struct timespec hold = { 0, 250 * 1000000L };
    nanosleep(&hold, NULL);

    CHECK(read_file_str(st_p, st_txt, sizeof(st_txt)), "T4: reread status during standby");
    uint64_t wakes_after = parse_u64_field(st_txt, "socperf_epoll_wakeups=");
    uint64_t pkts_after = parse_u64_field(st_txt, "socperf_packets_ok=");
    CHECK(wakes_after == wakes_before && pkts_after == pkts_before &&
          strstr(st_txt, "state=STANDBY") != NULL,
          "T4: screen-off STANDBY achieved ZERO epoll wakeups on incoming SocPerf bursts");

    /* Wake screen back ON -> queued screen-off bursts MUST be flushed BEFORE drain (zero false boost) */
    write_file_str(bl_p, "2000\n");
    write_file_str(dpms_p, "On\n");
    write_file_str(en_p, "enabled\n");
    write_file_str(pm_p, "balance\n");

    bool woke_idle = false;
    for (int i = 0; i < 60; i++) {
        struct timespec slp = { 0, 40 * 1000000L };
        nanosleep(&slp, NULL);
        if (read_file_str(st_p, st_txt, sizeof(st_txt)) &&
            strstr(st_txt, "state=IDLE") != NULL &&
            parse_u64_field(st_txt, "socperf_flushed_screen_off=") >= 10ULL) {
            woke_idle = true;
            break;
        }
    }
    CHECK(woke_idle &&
          parse_u64_field(st_txt, "socperf_packets_ok=") == pkts_before &&
          strstr(st_txt, "socperf_scene=NONE") != NULL,
          "T4: screen-on resume flushed all 10 queued screen-off datagrams with zero false lift");

    /* Send fresh post-wake APP_START -> epoll re-armed and wakes daemon immediately */
    dijun_socperf_fwd_test_reset(sock_t4);
    rt = test_rt_ms();
    vals[0] = 2793600LL;
    ends[0] = rt + 1500LL;
    ends[1] = rt + 1500LL;
    ReportDataToPerfSo(&vid, &vval, &vend, NULL);
    bool post_wake_ok = false;
    for (int i = 0; i < 40; i++) {
        struct timespec slp = { 0, 25 * 1000000L };
        nanosleep(&slp, NULL);
        if (read_file_str(st_p, st_txt, sizeof(st_txt)) &&
            strstr(st_txt, "socperf_scene=APP_START") != NULL &&
            parse_u64_field(st_txt, "socperf_epoll_wakeups=") > wakes_after) {
            post_wake_ok = true;
            break;
        }
    }
    CHECK(post_wake_ok, "T4: epoll cleanly re-armed after screen-on and accepted fresh APP_START");

    /* Cleanly stop daemon and check metrics */
    kill(pid, SIGTERM);
    int wstatus = 0;
    waitpid(pid, &wstatus, 0);
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0, "T4: live perf_daemon exited cleanly on SIGTERM");
    dijun_socperf_fwd_test_reset("dijun_sp_ut_done");
}

int main(int argc, char **argv)
{
    int fd0 = count_open_fds();
    const char *tmp_base = getenv("DIJUN_TEST_TMPDIR");
    if (!tmp_base || tmp_base[0] == '\0') {
        tmp_base = "/tmp";
    }
    char root3[PATH_MAX], root4[PATH_MAX];
    snprintf(root3, sizeof(root3), "%s/sp3a_t3_%u", tmp_base, (unsigned)getpid());
    snprintf(root4, sizeof(root4), "%s/sp3a_t4_%u", tmp_base, (unsigned)getpid());

    test_abi_and_validation();
    test_flood_concurrency_and_restart();
    test_perf_daemon_arbitration(root3);
    if (argc >= 2 && argv[1][0] != '\0') {
        test_live_epoll_subprocess(argv[1], root4);
    }

    /* Close forwarder socket cleanly before fd_delta verification */
    dijun_socperf_fwd_test_reset("dijun_sp_ut_end");
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    CHECK(fd_delta == 0, "FD_LEAK: fd_delta == 0");

    printf("TEST_R8R10_3A_SOCPERF_FORWARD: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
