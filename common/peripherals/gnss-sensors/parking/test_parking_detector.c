/* SPDX-License-Identifier: Apache-2.0
 * test_parking_detector.c - Comprehensive Host 5-Mode Unit & Concurrency Tests
 * for dijun Offline Underground Parking Memory Engine + AF_UNIX IPC Daemon.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_parking_core.h"
#include "dijun_parking_daemon.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int g_checks = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
    atomic_fetch_add(&g_checks, 1); \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static void test_coord_transforms(void) {
    /* Mainland cities: Beijing, Shanghai, Shenzhen */
    const double pts[3][2] = {
        {39.908823, 116.397470},
        {31.230416, 121.473701},
        {22.543099, 114.057868},
    };
    for (int i = 0; i < 3; ++i) {
        double glat = 0, glon = 0, wlat = 0, wlon = 0;
        dijun_coord_wgs84_to_gcj02(pts[i][0], pts[i][1], &glat, &glon);
        double shift_m = dijun_coord_haversine_m(pts[i][0], pts[i][1], glat, glon);
        CHECK(shift_m > 100.0 && shift_m < 800.0);
        dijun_coord_gcj02_to_wgs84(glat, glon, &wlat, &wlon);
        double err_m = dijun_coord_haversine_m(pts[i][0], pts[i][1], wlat, wlon);
        CHECK(err_m < 0.001); /* < 1 mm round-trip error */
    }
    /* Overseas (Singapore, Tokyo) & Taipei -> zero GCJ-02 distortion */
    const double overseas[3][2] = {
        {1.352083, 103.819836},
        {35.676192, 139.650311},
        {25.033964, 121.564472},
    };
    for (int i = 0; i < 3; ++i) {
        double glat = 0, glon = 0;
        dijun_coord_wgs84_to_gcj02(overseas[i][0], overseas[i][1], &glat, &glon);
        CHECK(fabs(glat - overseas[i][0]) < 1e-12);
        CHECK(fabs(glon - overseas[i][1]) < 1e-12);
    }
    /* NaN / Inf guard */
    double a = 0, b = 0;
    dijun_coord_wgs84_to_gcj02(NAN, 116.0, &a, &b);
    CHECK(isnan(a));
    CHECK(dijun_coord_haversine_m(NAN, 0, 0, 0) == 0.0);
}

static void test_barometer_floors(void) {
    /* 1012.00 hPa reference -> +0.78 hPa (~ -6.5m) => B2 */
    float dh_b2 = dijun_park_baro_delta_m(1012.00f, 1012.78f);
    CHECK(dh_b2 < -5.8f && dh_b2 > -7.2f);
    char lbl[16];
    int32_t fl = dijun_park_height_to_floor(dh_b2, 3.2f, lbl, sizeof(lbl));
    CHECK(fl == -2);
    CHECK(strcmp(lbl, "B2") == 0);

    /* -3.2m => B1 */
    fl = dijun_park_height_to_floor(-3.2f, 3.2f, lbl, sizeof(lbl));
    CHECK(fl == -1 && strcmp(lbl, "B1") == 0);

    /* -9.6m => B3 */
    fl = dijun_park_height_to_floor(-9.6f, 3.2f, lbl, sizeof(lbl));
    CHECK(fl == -3 && strcmp(lbl, "B3") == 0);

    /* Dead-zone +/- 1.5m => G */
    fl = dijun_park_height_to_floor(-1.2f, 3.2f, lbl, sizeof(lbl));
    CHECK(fl == 0 && strcmp(lbl, "G") == 0);

    /* Above ground +3.3m => F2 */
    fl = dijun_park_height_to_floor(3.3f, 3.2f, lbl, sizeof(lbl));
    CHECK(fl == 2 && strcmp(lbl, "F2") == 0);

    /* Invalid pressure */
    CHECK(dijun_park_baro_delta_m(0.0f, 1012.0f) == 0.0f);
    CHECK(dijun_park_baro_delta_m(1012.0f, 5000.0f) == 0.0f);
}

static void test_underground_bt_elevator_and_matcher(void) {
    dijun_park_engine_t eng;
    dijun_park_config_t cfg;
    dijun_park_config_defaults(&cfg);
    dijun_park_engine_init(&eng, &cfg);

    CHECK(eng.state == DIJUN_PARK_STATE_IDLE);
    CHECK(eng.sensors_requested == false);

    CHECK(dijun_park_add_car(&eng, "aa:bb:cc:dd:ee:33", "SU7_CarBT") == 0);
    int64_t t = 1765160000000LL;

    /* 1. Car BT connects -> DRIVING, sensors enabled */
    dijun_park_on_bt_event(&eng, true, "AA:BB:CC:DD:EE:33", "SU7_CarBT", t);
    CHECK(eng.state == DIJUN_PARK_STATE_DRIVING);
    CHECK(eng.sensors_requested == true);

    /* 2. Driving outdoors with solid GNSS & 1012.00 hPa surface pressure */
    for (int i = 0; i < 6; ++i) {
        t += 2000;
        dijun_park_gnss_t g = {39.980000 + i * 0.0001, 116.310000, 48.0, 12.0f, 6.0f, t, true};
        dijun_park_on_gnss(&eng, &g);
        dijun_park_on_barometer(&eng, 1012.00f, t);
    }
    CHECK(eng.has_surface_pressure == true);
    CHECK(fabsf(eng.surface_pressure_hpa - 1012.00f) < 0.05f);

    /* 3. High-speed BT glitch disconnect at 12 m/s MUST be ignored! */
    dijun_park_on_bt_event(&eng, false, "AA:BB:CC:DD:EE:33", NULL, t + 1000);
    CHECK(eng.state == DIJUN_PARK_STATE_DRIVING);
    CHECK(eng.spot.active == false);

    /* Reconnect BT, slow down at garage ramp entrance */
    t += 2000;
    dijun_park_on_bt_event(&eng, true, "AA:BB:CC:DD:EE:33", NULL, t);
    dijun_park_gnss_t entry_g = {39.981234, 116.311234, 48.0, 3.0f, 8.0f, t, true};
    dijun_park_on_gnss(&eng, &entry_g);
    dijun_park_on_barometer(&eng, 1012.00f, t);

    /* 4. Descend ramp into B2 (GNSS lost for 10s, pressure rises +0.78 hPa) */
    t += 10000;
    dijun_park_on_barometer(&eng, 1012.78f, t);
    CHECK(eng.state == DIJUN_PARK_STATE_GARAGE_ENTRY);

    /* 5. Park in B2 & turn off engine -> Car BT disconnects */
    t += 5000;
    dijun_park_on_bt_event(&eng, false, "AA:BB:CC:DD:EE:33", NULL, t);
    CHECK(eng.state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING);
    CHECK(eng.spot.active == true);
    CHECK(eng.spot.source == DIJUN_PARK_SRC_BT_DISCONN);
    CHECK(fabs(eng.spot.lat_wgs84 - 39.981234) < 1e-6);

    /* 6. Stationary barometer samples + Garage Wi-Fi fingerprint capture */
    for (int i = 0; i < 5; ++i) {
        t += 1000;
        dijun_park_on_barometer(&eng, 1012.78f + (i == 2 ? 0.01f : 0.0f), t);
    }
    dijun_park_ap_t b2_aps[4] = {
        {"11:22:33:44:55:01", -58, 5180},
        {"11:22:33:44:55:02", -67, 2412},
        {"11:22:33:44:55:03", -74, 5745},
        {"11:22:33:44:55:04", -81, 2437},
    };
    dijun_park_on_wifi_scan(&eng, b2_aps, 4, t);
    CHECK(eng.spot.ap_count == 4U);
    CHECK(eng.spot.floor_index == -2);
    CHECK(strcmp(eng.spot.floor_label, "B2") == 0);
    CHECK(eng.spot.is_underground == true);

    /* 7. User takes elevator to ground (1012.02 hPa) & outdoor GNSS returns */
    t += 20000;
    dijun_park_on_barometer(&eng, 1012.02f, t);
    dijun_park_gnss_t exit_g = {39.981300, 116.311300, 48.0, 1.2f, 7.0f, t + 1000, true};
    dijun_park_on_gnss(&eng, &exit_g);
    CHECK(eng.state == DIJUN_PARK_STATE_PARKED);
    CHECK(eng.sensors_requested == false); /* Zero deep-sleep battery drain! */
    CHECK(eng.spot.floor_index == -2);
    CHECK(eng.spot.floor_confidence >= 0.90f);

    /* 8. Return-to-car matcher tests */
    dijun_park_match_t m;
    /* 8a: Same B2 floor + matching APs */
    dijun_park_ap_t near_aps[3] = {
        {"11:22:33:44:55:01", -60, 5180},
        {"11:22:33:44:55:02", -65, 2412},
        {"11:22:33:44:55:03", -76, 5745},
    };
    CHECK(dijun_park_match_current(&eng, near_aps, 3, 1012.77f, true, &m) == 0);
    CHECK(m.floor_delta == 0);
    CHECK(m.matched_aps == 3);
    CHECK(m.match_score >= 0.80f);
    CHECK(strstr(m.guidance, "NEAR_CAR_SAME_FLOOR_B2") != NULL);

    /* 8b: User mistakenly went to B1 (+3.2m higher, -0.39 hPa lower pressure) */
    CHECK(dijun_park_match_current(&eng, near_aps, 1, 1012.39f, true, &m) == 0);
    CHECK(m.floor_delta == 1);
    CHECK(strstr(m.guidance, "GO_DOWN_1_FLOORS_TO_B2") != NULL);

    /* 8c: User mistakenly went to B3 (-3.2m lower, +0.39 hPa higher pressure) */
    CHECK(dijun_park_match_current(&eng, near_aps, 1, 1013.17f, true, &m) == 0);
    CHECK(m.floor_delta == -1);
    CHECK(strstr(m.guidance, "GO_UP_1_FLOORS_TO_B2") != NULL);

    /* 9. Navigation URI output */
    char uris[1024];
    CHECK(dijun_park_format_nav_uris(&eng.spot, uris, sizeof(uris)) > 0);
    CHECK(strstr(uris, "geo:39.981234,116.311234") != NULL);
    CHECK(strstr(uris, "androidamap://route/plan/") != NULL);
    CHECK(strstr(uris, "maps://navigation") != NULL);

    /* 10. Auto-clear when driving away (>= 5 m/s for >= 10s) */
    t += 3600000;
    dijun_park_gnss_t d1 = {39.9820, 116.3120, 48.0, 9.0f, 8.0f, t, true};
    dijun_park_on_gnss(&eng, &d1);
    CHECK(eng.state == DIJUN_PARK_STATE_PARKED);
    dijun_park_gnss_t d2 = {39.9830, 116.3130, 48.0, 10.0f, 8.0f, t + 11000, true};
    dijun_park_on_gnss(&eng, &d2);
    CHECK(eng.state == DIJUN_PARK_STATE_DRIVING);
    CHECK(eng.spot.active == false);
    CHECK(eng.history_count == 1U);
}

static void test_imu_walk_fallback_without_bt(void) {
    dijun_park_engine_t eng;
    dijun_park_engine_init(&eng, NULL);
    int64_t t = 1765170000000LL;

    /* Sustain driving >= 7.5 m/s for 11s without any BT car paired */
    dijun_park_gnss_t g1 = {31.2300, 121.4700, 10.0, 11.0f, 8.0f, t, true};
    dijun_park_on_gnss(&eng, &g1);
    dijun_park_on_barometer(&eng, 1015.00f, t);
    CHECK(eng.state == DIJUN_PARK_STATE_IDLE);

    t += 11000;
    dijun_park_gnss_t g2 = {31.2310, 121.4710, 10.0, 10.5f, 8.0f, t, true};
    dijun_park_on_gnss(&eng, &g2);
    CHECK(eng.state == DIJUN_PARK_STATE_DRIVING);

    /* Pocket-shake steps at 10.5 m/s MUST be ignored */
    dijun_park_on_steps(&eng, 20, t + 1000);
    CHECK(eng.state == DIJUN_PARK_STATE_DRIVING);

    /* Stop car -> walk 12 steps -> triggers IMU_WALK parking */
    t += 5000;
    dijun_park_gnss_t g3 = {31.2315, 121.4715, 10.0, 0.3f, 8.0f, t, true};
    dijun_park_on_gnss(&eng, &g3);
    dijun_park_on_steps(&eng, 6, t + 2000);
    CHECK(eng.state == DIJUN_PARK_STATE_DRIVING);
    dijun_park_on_steps(&eng, 6, t + 6000);
    CHECK(eng.state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING);
    CHECK(eng.spot.source == DIJUN_PARK_SRC_IMU_WALK);

    /* Timeout 180s auto-finalizes & shuts down sensors */
    dijun_park_on_tick(&eng, t + 6000 + DIJUN_PARK_LEAVE_WINDOW_MS + 100);
    CHECK(eng.state == DIJUN_PARK_STATE_PARKED);
    CHECK(eng.sensors_requested == false);
}

static void test_atomic_persistence(const char *tmp_dir) {
    char state_file[256];
    snprintf(state_file, sizeof(state_file), "%s/parking_spot.json", tmp_dir);

    dijun_park_config_t cfg;
    dijun_park_config_defaults(&cfg);
    snprintf(cfg.state_path, sizeof(cfg.state_path), "%s", state_file);

    dijun_park_engine_t e1;
    dijun_park_engine_init(&e1, &cfg);
    CHECK(dijun_park_add_car(&e1, "AA:BB:CC:DD:EE:01", "MyEV") == 0);
    dijun_park_ap_t aps[2] = {
        {"AA:BB:CC:DD:EE:55", -61, 5180},
        {"00:11:22:33:44:66", -72, 2412},
    };
    dijun_park_on_wifi_scan(&e1, aps, 2, 1765180000000LL);
    CHECK(dijun_park_manual_pin(&e1, 22.543099, 114.057868, -2, "B2-ZoneC-042", 1765180005000LL) == 0);
    CHECK(dijun_park_save_atomic(&e1) == 0);

    /* Verify strict 0600 mode (umask-created, ZERO chmod/fchmod) */
    struct stat st;
    CHECK(stat(state_file, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    /* Reload into brand new engine instance */
    dijun_park_engine_t e2;
    dijun_park_engine_init(&e2, &cfg);
    CHECK(dijun_park_load_state(&e2) == 0);
    CHECK(e2.state == DIJUN_PARK_STATE_PARKED);
    CHECK(e2.spot.active == true);
    CHECK(e2.spot.floor_index == -2);
    CHECK(strcmp(e2.spot.floor_label, "B2") == 0);
    CHECK(strcmp(e2.spot.pillar_note, "B2-ZoneC-042") == 0);
    CHECK(e2.spot.ap_count == 2U);
    CHECK(e2.car_count == 1U);
    CHECK(fabs(e2.spot.lat_wgs84 - 22.543099) < 1e-6);
}

typedef struct {
    const char *sock_path;
    int         tid;
} client_arg_t;

static int send_unix_cmd(const char *sock_path, const char *cmd, char *rsp, size_t cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    size_t len = strlen(cmd);
    ssize_t w = send(fd, cmd, len, 0);
    if (w != (ssize_t)len) { close(fd); return -EIO; }
    ssize_t r = recv(fd, rsp, cap - 1U, 0);
    close(fd);
    if (r <= 0) return -EIO;
    rsp[r] = '\0';
    return (int)r;
}

static void *srv_thread_fn(void *arg) {
    dijun_park_server_run((dijun_park_server_t *)arg);
    return NULL;
}

static void *client_worker_fn(void *arg) {
    client_arg_t *ca = (client_arg_t *)arg;
    char rsp[2048];
    for (int i = 0; i < 8; ++i) {
        CHECK(send_unix_cmd(ca->sock_path, "PING\n", rsp, sizeof(rsp)) > 0);
        CHECK(strstr(rsp, "\"ok\":true") != NULL);
        CHECK(send_unix_cmd(ca->sock_path, "STATUS\n", rsp, sizeof(rsp)) > 0);
        CHECK(strstr(rsp, "\"ok\":true") != NULL);
    }
    return NULL;
}

static void *noop_thread_fn(void *arg) { (void)arg; return NULL; }

static void test_ipc_daemon_concurrency(const char *tmp_dir) {
    /* Warm up runtime/TSan lazy thread metadata FDs before measuring fd_delta */
    pthread_t warm;
    CHECK(pthread_create(&warm, NULL, noop_thread_fn, NULL) == 0);
    pthread_join(warm, NULL);
    int fds_before = count_open_fds();

    dijun_park_daemon_cfg_t dcfg;
    dijun_park_daemon_cfg_defaults(&dcfg);
    snprintf(dcfg.sock_path, sizeof(dcfg.sock_path), "%s/parking.sock", tmp_dir);
    snprintf(dcfg.core_cfg.state_path, sizeof(dcfg.core_cfg.state_path), "%s/daemon_spot.json", tmp_dir);

    int lfd = dijun_park_bind_unix_socket(dcfg.sock_path, 0660);
    CHECK(lfd >= 0);

    dijun_park_server_t *srv = dijun_park_server_create(&dcfg, lfd, 1);
    CHECK(srv != NULL);

    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, srv_thread_fn, srv) == 0);

    char rsp[2048];
    CHECK(send_unix_cmd(dcfg.sock_path, "ADD_CAR_BT id=AA:BB:CC:DD:EE:FF name=TestCar\n", rsp, sizeof(rsp)) > 0);
    CHECK(strstr(rsp, "\"known_cars\":1") != NULL);

    CHECK(send_unix_cmd(dcfg.sock_path, "MANUAL_PARK lat=39.908823 lon=116.397470 floor=-2 note=B2-A09\n", rsp, sizeof(rsp)) > 0);
    CHECK(strstr(rsp, "\"floor\":\"B2\"") != NULL);

    CHECK(send_unix_cmd(dcfg.sock_path, "NAV_URI\n", rsp, sizeof(rsp)) > 0);
    CHECK(strstr(rsp, "androidamap://") != NULL);

    CHECK(send_unix_cmd(dcfg.sock_path, "BAD_UNKNOWN_CMD foo=bar\n", rsp, sizeof(rsp)) > 0);
    CHECK(strstr(rsp, "unknown_cmd") != NULL);

    /* Concurrent multi-client storm (TSan stress) */
    pthread_t cths[8];
    client_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].sock_path = dcfg.sock_path;
        args[i].tid = i;
        CHECK(pthread_create(&cths[i], NULL, client_worker_fn, &args[i]) == 0);
    }
    for (int i = 0; i < 8; ++i) pthread_join(cths[i], NULL);

    CHECK(send_unix_cmd(dcfg.sock_path, "CLEAR_PARK\n", rsp, sizeof(rsp)) > 0);
    CHECK(strstr(rsp, "\"active\":false") != NULL);

    dijun_park_server_stop(srv);
    pthread_join(sth, NULL);
    dijun_park_server_destroy(srv);
    (void)unlink(dcfg.sock_path);

    int fds_after = count_open_fds();
    CHECK(fds_before == fds_after);
}

int main(void) {
    const char *base_tmp = getenv("DIJUN_TEST_TMP");
    char tmp_tmpl[256];
    snprintf(tmp_tmpl, sizeof(tmp_tmpl), "%s/dijun_park_test_XXXXXX",
             (base_tmp && base_tmp[0]) ? base_tmp : ".build_tmp");
    char *tmp_dir = mkdtemp(tmp_tmpl);
    CHECK(tmp_dir != NULL);

    test_coord_transforms();
    test_barometer_floors();
    test_underground_bt_elevator_and_matcher();
    test_imu_walk_fallback_without_bt();
    test_atomic_persistence(tmp_dir);
    test_ipc_daemon_concurrency(tmp_dir);

    /* Clean up test files without recursive-remove */
    char p[320];
    snprintf(p, sizeof(p), "%s/parking_spot.json", tmp_dir); (void)unlink(p);
    snprintf(p, sizeof(p), "%s/daemon_spot.json", tmp_dir); (void)unlink(p);
    (void)rmdir(tmp_dir);

    printf("PARKING_ALL_PASS checks=%d\n", atomic_load(&g_checks));
    return 0;
}
